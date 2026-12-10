package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/queue"
	"github.com/ampere207/uploadguard/internal/storage"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Runner drives the pipeline from the queue (spec §8.3) and bridges presigned
// uploads (MinIO object-created events) into jobs (spec §7.3 flow B).
type Runner struct {
	P             *Pipeline
	Q             *queue.Queue
	RDB           *redis.Client
	MaxConcurrent int
}

// Done is published on the per-file completion channel.
type Done struct {
	FileID string          `json:"file_id"`
	Status verdict.Verdict `json:"status"`
}

// Consume processes jobs until ctx is cancelled, with at most MaxConcurrent at once.
// While the self-test is not passing, nothing is read (jobs stay queued).
func (r *Runner) Consume(ctx context.Context) {
	sem := make(chan struct{}, max(1, r.MaxConcurrent))
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		if !r.P.ready.Load() {
			sleep(ctx, 2*time.Second)
			continue
		}
		sem <- struct{}{}
		m, err := r.Q.Next(ctx, 2*time.Second, func(m Message) { r.dead(ctx, m) })
		if err != nil || m == nil {
			<-sem
			if err != nil {
				r.P.log.Error("queue read failed", "err", err)
				sleep(ctx, time.Second)
			}
			continue
		}
		wg.Add(1)
		go func(m *queue.Message) {
			defer func() { <-sem; wg.Done() }()
			r.handle(ctx, m)
		}(m)
	}
}

// Message aliases queue.Message for the dead-letter callback.
type Message = queue.Message

func (r *Runner) handle(ctx context.Context, m *queue.Message) {
	var job Job
	dec := json.NewDecoder(io.LimitReader(bytes.NewReader(m.Payload), 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&job); err != nil || job.validate() != nil {
		r.P.log.Error("dropping malformed job message", "id", m.ID)
		_ = r.Q.Ack(ctx, m.ID)
		return
	}
	if m.Deliveries > 1 {
		// A previous consumer died mid-job: sandbox kills are never retried, and a
		// half-processed file must not be retried silently. Fail it closed.
		r.P.FailStuck(ctx, job)
		r.publish(ctx, job, verdict.Rejected)
		_ = r.Q.Ack(ctx, m.ID)
		return
	}
	out, err := r.P.Process(ctx, job)
	if errors.Is(err, ErrNotReady) {
		return // leave pending; redelivered once healthy
	}
	if err == nil || out.Status != "" {
		r.publish(ctx, job, out.Status)
	}
	_ = r.Q.Ack(ctx, m.ID)
}

func (r *Runner) dead(ctx context.Context, m queue.Message) {
	var job Job
	if json.Unmarshal(m.Payload, &job) == nil && job.validate() == nil {
		r.P.FailStuck(ctx, job)
		r.publish(ctx, job, verdict.Rejected)
	}
}

func (r *Runner) publish(ctx context.Context, job Job, st verdict.Verdict) {
	b, _ := json.Marshal(Done{FileID: job.FileID, Status: st})
	_ = queue.PublishDone(ctx, r.RDB, job.TenantID, job.FileID, b)
}

// FailStuck marks a file still QUEUED/PROCESSING as REJECTED UG-SYS-001.
func (p *Pipeline) FailStuck(ctx context.Context, job Job) {
	_, err := p.db.Exec(ctx, `WITH f AS (
		UPDATE files SET status='REJECTED', updated_at=now()
		WHERE id=$1 AND tenant_id=$2 AND status IN ('QUEUED','PROCESSING') RETURNING id, tenant_id)
		INSERT INTO verdicts (file_id, tenant_id, verdict, reasons, policy_version, handler, handler_version)
		SELECT id, tenant_id, 'REJECTED', ARRAY['UG-SYS-001'], 0, 'none', '-' FROM f`, job.FileID, job.TenantID)
	if err != nil {
		p.log.Error("fail stuck job", "job_id", job.JobID, "err", err)
	}
}

var originalKeyRe = regexp.MustCompile(`^t/([A-Za-z0-9_-]{1,64})/([0-9a-f-]{36})/original$`)

type s3Event struct {
	Event []s3Record `json:"Event"`
}

// Bridge turns MinIO object-created events for presigned uploads into queued jobs.
// Only files in AWAITING_UPLOAD whose exact quarantine key matches are queued, so
// sync uploads (already QUEUED) and late or forged events are ignored.
func (r *Runner) Bridge(ctx context.Context) {
	for ctx.Err() == nil {
		res, err := r.RDB.BLPop(ctx, 2*time.Second, queue.S3Events).Result()
		if errors.Is(err, redis.Nil) || ctx.Err() != nil {
			continue
		}
		if err != nil {
			r.P.log.Error("event read failed", "err", err)
			sleep(ctx, time.Second)
			continue
		}
		if len(res) != 2 || len(res[1]) > 64<<10 {
			continue
		}
		// MinIO's access format pushes a JSON array of event envelopes.
		var evs []s3Event
		if json.Unmarshal([]byte(res[1]), &evs) != nil {
			var one s3Event
			if json.Unmarshal([]byte(res[1]), &one) != nil {
				continue
			}
			evs = []s3Event{one}
		}
		for _, e := range flatten(evs) {
			if e.S3.Bucket.Name != storage.BucketQuarantine {
				continue
			}
			key, err := url.QueryUnescape(e.S3.Object.Key)
			if err != nil {
				continue
			}
			m := originalKeyRe.FindStringSubmatch(key)
			if m == nil {
				continue
			}
			if err := r.queuePresigned(ctx, m[1], m[2], key, e.S3.Object.Size); err != nil {
				r.P.log.Error("bridge", "file_id", m[2], "tenant_id", m[1], "err", err)
			}
		}
	}
}

type s3Record = struct {
	EventName string `json:"eventName"`
	S3        struct {
		Bucket struct {
			Name string `json:"name"`
		} `json:"bucket"`
		Object struct {
			Key  string `json:"key"`
			Size int64  `json:"size"`
		} `json:"object"`
	} `json:"s3"`
}

func flatten(evs []s3Event) []s3Record {
	var out []s3Record
	for _, e := range evs {
		for _, r := range e.Event {
			if len(out) < 64 { // bounded per message
				out = append(out, r)
			}
		}
	}
	return out
}

func (r *Runner) queuePresigned(ctx context.Context, tenant, fileID, key string, size int64) error {
	var profile string
	err := r.P.db.QueryRow(ctx, `UPDATE files SET status='QUEUED', input_size=$4, updated_at=now()
		WHERE id=$1 AND tenant_id=$2 AND quarantine_key=$3 AND status='AWAITING_UPLOAD'
		RETURNING profile`, fileID, tenant, key, size).Scan(&profile)
	if err != nil {
		return nil // not awaiting (sync upload, expired, unknown): ignore
	}
	pol, err := policy.LoadProfile(filepath.Join(r.P.cfg.PolicyDir, profile+".yaml"))
	if err != nil {
		return err
	}
	b, _ := json.Marshal(Job{JobID: uuid.NewString(), FileID: fileID, TenantID: tenant, Profile: profile,
		PolicyVersion: pol.Version, QuarantineKey: key, Attempt: 1})
	return queue.Enqueue(ctx, r.RDB, b)
}

// Sweep expires presigned uploads that never arrived (AWAITING_UPLOAD → EXPIRED).
func (r *Runner) Sweep(ctx context.Context, every, olderThan time.Duration) {
	for ctx.Err() == nil {
		tag, err := r.P.db.Exec(ctx, `UPDATE files SET status='EXPIRED', updated_at=now()
			WHERE status='AWAITING_UPLOAD' AND created_at < now() - make_interval(secs => $1)`, olderThan.Seconds())
		if err != nil {
			r.P.log.Error("sweep", "err", err)
		} else if n := tag.RowsAffected(); n > 0 {
			r.P.log.Info("expired presigned uploads", "count", n)
		}
		sleep(ctx, every)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
