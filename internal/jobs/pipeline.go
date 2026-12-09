// Package jobs implements the orchestrator pipeline (spec §8.3): claim a queued file,
// stream it from quarantine into a private job directory, detect its type, resolve
// policy, run the handler in a sandboxed worker, validate the result at TB3, promote
// outputs to the clean bucket and record the verdict.
//
// Handles untrusted input: indirectly. Only the bounded detector and TB3 validator
// touch input/output bytes here; all decoding happens in ug-worker. Every error path
// ends REJECTED with a reason code (fail closed).
package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/internal/detect"
	imgh "github.com/ampere207/uploadguard/internal/handlers/image"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/storage"
	"github.com/ampere207/uploadguard/internal/verdict"
	"github.com/ampere207/uploadguard/internal/verdict/tb3"
)

// Job is the queue message (spec §8.3).
type Job struct {
	JobID         string `json:"job_id"`
	FileID        string `json:"file_id"`
	TenantID      string `json:"tenant_id"`
	Profile       string `json:"profile"`
	PolicyVersion int    `json:"policy_version"`
	QuarantineKey string `json:"quarantine_key"`
	Attempt       int    `json:"attempt"`
}

// Config for the pipeline.
type Config struct {
	PolicyDir string // directory with <profile>.yaml
	WorkDir   string // parent of per-job private directories (0700)
	WorkerBin string // absolute path to ug-worker
}

// Outcome is the recorded result of one job.
type Outcome struct {
	FileID        string                `json:"file_id"`
	Status        verdict.Verdict       `json:"status"`
	Reasons       []verdict.ReasonCode  `json:"reasons"`
	DetectedType  string                `json:"detected_type,omitempty"`
	OutputType    string                `json:"output_type,omitempty"`
	Outputs       map[string]string     `json:"outputs,omitempty"` // variant → clean key
	Removed       []verdict.RemovedItem `json:"removed,omitempty"`
	PolicyVersion int                   `json:"policy_version"`
	Sandbox       *sandbox.Stats        `json:"sandbox,omitempty"`
}

// ErrNotReady is returned while the sandbox self-test has not passed. Jobs are left
// untouched (still QUEUED) so they are processed once the host is healthy.
var ErrNotReady = errors.New("jobs: sandbox self-test has not passed; refusing to process")

// Pipeline processes jobs. Safe for concurrent use.
type Pipeline struct {
	cfg   Config
	db    *pgxpool.Pool
	store *storage.Client
	sb    *sandbox.Manager
	log   *slog.Logger
	ready atomic.Bool
}

// New creates a pipeline. It starts NOT ready: call SetSelfTest with a passing report.
func New(cfg Config, db *pgxpool.Pool, store *storage.Client, sb *sandbox.Manager, log *slog.Logger) (*Pipeline, error) {
	if cfg.PolicyDir == "" || cfg.WorkDir == "" || cfg.WorkerBin == "" || db == nil || store == nil || sb == nil {
		return nil, errors.New("jobs: incomplete pipeline config")
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
		return nil, fmt.Errorf("jobs: work dir: %w", err)
	}
	return &Pipeline{cfg: cfg, db: db, store: store, sb: sb, log: log}, nil
}

// SetSelfTest records the sandbox self-test outcome; only a passing report enables
// processing.
func (p *Pipeline) SetSelfTest(r sandbox.Report) { p.ready.Store(r.OK) }

var tenantRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var profileRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func (j Job) validate() error {
	if _, err := uuid.Parse(j.FileID); err != nil {
		return errors.New("bad file_id")
	}
	if _, err := uuid.Parse(j.JobID); err != nil {
		return errors.New("bad job_id")
	}
	if !tenantRe.MatchString(j.TenantID) || !profileRe.MatchString(j.Profile) {
		return errors.New("bad tenant or profile")
	}
	return nil
}

// Process runs one job end to end. A returned error means infrastructure failed
// (the file is marked REJECTED UG-SYS-001 when possible); policy and sandbox
// rejections are normal Outcomes.
func (p *Pipeline) Process(ctx context.Context, job Job) (Outcome, error) {
	if !p.ready.Load() {
		return Outcome{}, ErrNotReady
	}
	if err := job.validate(); err != nil {
		return Outcome{}, fmt.Errorf("jobs: invalid job: %w", err)
	}
	log := p.log.With("job_id", job.JobID, "file_id", job.FileID, "tenant_id", job.TenantID, "profile", job.Profile)

	rec, err := p.claim(ctx, job)
	if err != nil {
		return Outcome{}, err
	}
	out, err := p.run(ctx, job, rec, log)
	if err != nil {
		log.Error("infrastructure failure", "err", err)
		out = Outcome{FileID: job.FileID, Status: verdict.Rejected, Reasons: []verdict.ReasonCode{verdict.SysInfra}}
		if ferr := p.finish(context.WithoutCancel(ctx), job, rec, out, "none", nil, 0, nil); ferr != nil {
			log.Error("could not record UG-SYS-001", "err", ferr)
		}
		return out, err
	}
	log.Info("job complete", "verdict", out.Status, "reasons", out.Reasons, "detected_type", out.DetectedType)
	return out, nil
}

type fileRecord struct {
	Profile       string
	QuarantineKey string
	DeclaredType  *string
}

// claim atomically moves the file QUEUED → PROCESSING (scoped by tenant).
func (p *Pipeline) claim(ctx context.Context, job Job) (fileRecord, error) {
	var r fileRecord
	err := retry(ctx, func() error {
		return p.db.QueryRow(ctx,
			`UPDATE files SET status='PROCESSING', updated_at=now()
			 WHERE id=$1 AND tenant_id=$2 AND status='QUEUED'
			 RETURNING profile, quarantine_key, declared_type`,
			job.FileID, job.TenantID).Scan(&r.Profile, &r.QuarantineKey, &r.DeclaredType)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return r, errors.New("jobs: file not found or not QUEUED")
	}
	if err != nil {
		return r, fmt.Errorf("jobs: claim: %w", err)
	}
	if r.Profile != job.Profile || r.QuarantineKey != job.QuarantineKey {
		return r, errors.New("jobs: job message does not match file record")
	}
	return r, nil
}

func (p *Pipeline) run(ctx context.Context, job Job, rec fileRecord, log *slog.Logger) (Outcome, error) {
	pol, err := policy.LoadProfile(filepath.Join(p.cfg.PolicyDir, job.Profile+".yaml"))
	if err != nil {
		return Outcome{}, fmt.Errorf("load policy: %w", err)
	}
	out := Outcome{FileID: job.FileID, PolicyVersion: pol.Version}
	reject := func(handler string, size int64, sum []byte, codes ...verdict.ReasonCode) (Outcome, error) {
		out.Status, out.Reasons = verdict.Rejected, verdict.Reject(codes...).Reasons
		if err := p.finish(ctx, job, rec, out, handler, sum, size, nil); err != nil {
			return out, err
		}
		if pol.Forensics != nil && pol.Forensics.RetainRejected != nil && *pol.Forensics.RetainRejected {
			if err := retry(ctx, func() error {
				return p.store.Copy(ctx, storage.BucketQuarantine, rec.QuarantineKey, storage.BucketForensics, rec.QuarantineKey)
			}); err != nil {
				log.Warn("forensics copy failed", "err", err)
			}
		}
		return out, nil
	}

	// Private job directory; all files are created through an os.Root scoped to it.
	dir, err := os.MkdirTemp(p.cfg.WorkDir, "job-")
	if err != nil {
		return out, fmt.Errorf("job dir: %w", err)
	}
	defer os.RemoveAll(dir)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return out, fmt.Errorf("open job root: %w", err)
	}
	defer root.Close()

	// 1. Stream from quarantine with a byte cap, hashing as we go.
	in, err := root.OpenFile("input", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return out, fmt.Errorf("create input: %w", err)
	}
	defer in.Close()
	maxBytes := int64(pol.MaxInputBytes)
	var size int64
	var h hash.Hash
	err = retry(ctx, func() error {
		if err := in.Truncate(0); err != nil {
			return err
		}
		if _, err := in.Seek(0, io.SeekStart); err != nil {
			return err
		}
		obj, err := p.store.Get(ctx, storage.BucketQuarantine, rec.QuarantineKey)
		if err != nil {
			return err
		}
		defer obj.Close()
		h = sha256.New()
		size, err = io.Copy(io.MultiWriter(in, h), io.LimitReader(obj, maxBytes+1))
		return err
	})
	if err != nil {
		return out, fmt.Errorf("fetch quarantine object: %w", err)
	}
	sum := h.Sum(nil)
	if size > maxBytes {
		return reject("none", size, sum, verdict.SizeExceeded)
	}

	// 2. Type identification (bounded, in-process).
	lim := detect.Limits{MaxBytes: maxBytes}
	if pol.Image != nil {
		lim.MaxFrames = pol.Image.MaxFrames
	}
	if pol.Text != nil {
		lim.MaxLineBytes = pol.Text.MaxLineBytes
	}
	d := detect.Detect(in, size, lim)
	out.DetectedType = d.Type
	if !d.OK() {
		return reject("none", size, sum, d.Reasons...)
	}
	if !pol.AllowsDetected(d.Type) {
		return reject("none", size, sum, verdict.TypeNotAllowed)
	}
	if rec.DeclaredType != nil && *rec.DeclaredType != "" && *rec.DeclaredType != d.Type &&
		pol.OnDeclaredTypeMismatch == "reject" {
		return reject("none", size, sum, verdict.TypeDeclaredMismatch)
	}

	// 3. Policy resolution → handler.
	if !slices.Contains(imgh.Types, d.Type) || pol.Image == nil {
		return reject("none", size, sum, verdict.TypeNoHandler)
	}
	icfg := imgh.ConfigFromPolicy(pol.Image)
	cfgJSON, err := json.Marshal(icfg)
	if err != nil {
		return out, err
	}
	names := imgh.VariantNames(icfg)
	if len(names) > sandbox.MaxOutputs {
		return reject(imgh.Name, size, sum, verdict.SysInfra)
	}

	// 4. Sandbox: input O_RDONLY, outputs O_WRONLY|O_CREAT|O_EXCL in the job dir.
	ro, err := root.Open("input")
	if err != nil {
		return out, err
	}
	defer ro.Close()
	var wouts []*os.File
	var slots []sandbox.OutputSlot
	for i, n := range names {
		f, err := root.OpenFile(n, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return out, err
		}
		defer f.Close()
		wouts = append(wouts, f)
		slots = append(slots, sandbox.OutputSlot{FD: sandbox.FDFirstOutput + i, Variant: n})
	}
	sbx := pol.Sandbox
	res, err := p.sb.Run(ctx, sandbox.Request{
		Binary: p.cfg.WorkerBin,
		Spec: sandbox.WorkerSpec{
			JobID: job.JobID, Handler: imgh.Name, InputType: d.Type, InputSize: size,
			CPUSeconds: sbx.CPUSeconds, OutputMaxBytes: int64(sbx.OutputMaxBytes), Outputs: slots, Config: cfgJSON,
		},
		Input: ro, Outputs: wouts,
		Limits: sandbox.Limits{
			MemoryMax: int64(sbx.MemoryMax), PidsMax: sbx.PidsMax, CPUSeconds: sbx.CPUSeconds,
			Wall: time.Duration(sbx.WallSeconds) * time.Second, OutputMaxBytes: int64(sbx.OutputMaxBytes),
		},
	})
	for _, f := range wouts {
		f.Close()
	}
	if err != nil {
		// Could not sandbox: never fall back to unsandboxed processing.
		log.Error("sandbox run failed", "err", err)
		return reject(imgh.Name, size, sum, verdict.SysInfra)
	}
	out.Sandbox = &res.Stats
	if res.Kill != "" {
		log.Warn("worker killed", "reason", res.Stats.KillReason, "code", res.Kill)
		return reject(imgh.Name, size, sum, res.Kill)
	}

	// 5. TB3: the worker's claims are checked against files the orchestrator opens.
	rd := map[string]*os.File{}
	for _, n := range names {
		f, err := root.Open(n)
		if err != nil {
			return out, err
		}
		defer f.Close()
		rd[n] = f
	}
	wr, vouts, err := tb3.Validate(res.Result, res.ResultOverflow, tb3.Expectation{
		JobID: job.JobID, Handler: imgh.Name, OutputTypes: imgh.OutputTypes, Outputs: rd, Order: names,
		OutputMaxBytes: int64(sbx.OutputMaxBytes), MaxWidth: icfg.MaxWidth, MaxHeight: icfg.MaxHeight,
	})
	if err != nil {
		log.Warn("worker result failed TB3 validation", "err", err)
		return reject(imgh.Name, size, sum, verdict.SbxInvalidResult)
	}
	if wr.Result.Verdict == verdict.Rejected {
		return reject(imgh.Name, size, sum, wr.Result.Reasons...)
	}

	// 6. Promote, then record. On DB failure the promoted objects are removed.
	out.Status, out.Reasons, out.OutputType, out.Removed = wr.Result.Verdict, wr.Result.Reasons, wr.Result.OutputType, wr.Result.Removed
	out.Outputs = map[string]string{}
	var promoted []string
	cleanup := func() {
		for _, k := range promoted {
			_ = p.store.Delete(context.WithoutCancel(ctx), storage.BucketClean, k)
		}
	}
	for _, o := range vouts {
		key, err := storage.Key(job.TenantID, job.FileID, o.Variant)
		if err != nil {
			cleanup()
			return out, err
		}
		err = retry(ctx, func() error {
			return p.store.Put(ctx, storage.BucketClean, key, io.NewSectionReader(o.File, 0, o.Size), o.Size, o.Type,
				map[string]string{"sha256": o.SHA256})
		})
		if err != nil {
			cleanup()
			return out, fmt.Errorf("promote: %w", err)
		}
		promoted = append(promoted, key)
		out.Outputs[o.Variant] = key
	}
	if err := p.finish(ctx, job, rec, out, wr.Handler+"@"+wr.HandlerVersion, sum, size, &wr); err != nil {
		cleanup()
		return out, err
	}
	return out, nil
}

// finish writes the verdict row and the file status in one transaction.
func (p *Pipeline) finish(ctx context.Context, job Job, rec fileRecord, out Outcome, handler string, sum []byte, size int64, wr *verdict.WorkerResult) error {
	reasons := make([]string, 0, len(out.Reasons))
	for _, r := range out.Reasons {
		reasons = append(reasons, string(r))
	}
	removed, _ := json.Marshal(nonNil(out.Removed))
	signals, stats := []byte("{}"), []byte("{}")
	var outKey, outType, outSHA any
	if wr != nil {
		signals, _ = json.Marshal(nonNilMap(wr.Result.Signals))
		stats, _ = json.Marshal(wr.Result.Stats)
		if len(wr.Outputs) > 0 {
			outKey, outType = out.Outputs["original"], wr.Outputs[0].Type
			if b, err := hex.DecodeString(wr.Outputs[0].SHA256); err == nil {
				outSHA = b
			}
		}
	}
	var sbxStats any
	if out.Sandbox != nil {
		sbxStats, _ = json.Marshal(out.Sandbox)
	}
	hName, hVer, ok := strings.Cut(handler, "@") // "name@version"; "none" before a handler ran
	if !ok {
		hVer = "-"
	}
	var sizeArg, sumArg, detArg any
	if size > 0 {
		sizeArg = size
	}
	if sum != nil {
		sumArg = sum
	}
	if out.DetectedType != "" {
		detArg = out.DetectedType
	}
	return retry(ctx, func() error {
		return pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE verdicts SET is_current=false WHERE file_id=$1 AND tenant_id=$2 AND is_current`,
				job.FileID, job.TenantID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO verdicts
				(file_id, tenant_id, verdict, reasons, removed, signals, stats, policy_version, handler, handler_version,
				 output_key, output_type, output_sha256, sandbox_stats)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
				job.FileID, job.TenantID, string(out.Status), reasons, removed, signals, stats, out.PolicyVersion,
				hName, hVer, outKey, outType, outSHA, sbxStats); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE files SET status=$3, detected_type=$4, input_size=$5, input_sha256=$6, updated_at=now()
				WHERE id=$1 AND tenant_id=$2 AND status='PROCESSING'`,
				job.FileID, job.TenantID, string(out.Status), detArg, sizeArg, sumArg)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("file no longer PROCESSING")
			}
			return nil
		})
	})
}

func nonNil(r []verdict.RemovedItem) []verdict.RemovedItem {
	if r == nil {
		return []verdict.RemovedItem{}
	}
	return r
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

// retry runs f up to 3 times (spec §7.4: infra errors retried max 2) with backoff.
func retry(ctx context.Context, f func() error) error {
	var err error
	for i := 0; i < 3; i++ {
		if err = f(); err == nil || errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(200<<i) * time.Millisecond):
		}
	}
	return err
}
