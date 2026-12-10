package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ampere207/uploadguard/internal/jobs"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/queue"
	"github.com/ampere207/uploadguard/internal/storage"
	"github.com/ampere207/uploadguard/internal/verdict"
)

var (
	profileRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	idemRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

// maxPolicyBytes is the largest max_input_bytes of any loaded profile; it caps the
// body before the profile field is known.
func (s *Server) maxPolicyBytes() int64 {
	var m int64
	for _, p := range s.policies {
		m = max(m, int64(p.MaxInputBytes))
	}
	return m
}

// sanitizeMeta truncates to n bytes (on a rune boundary) and strips control and
// format characters. The result is for audit only.
func sanitizeMeta(v string, n int) string {
	var b strings.Builder
	for _, r := range v {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// rawFilename extracts the filename parameter without multipart's path stripping,
// for the audit record.
func rawFilename(p *multipart.Part) string {
	_, params, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
	if err != nil {
		return ""
	}
	return params["filename"]
}

func partHeaderBytes(p *multipart.Part) int {
	n := 0
	for k, vs := range p.Header {
		for _, v := range vs {
			n += len(k) + len(v) + 4
		}
	}
	return n
}

type uploaded struct {
	profile      *policy.Policy
	tmp          *os.File
	size         int64
	sha          []byte
	declaredType string
	declaredName string
}

// errResp is a client error decided while reading the body.
type errResp struct {
	status int
	code   string
	msg    string
}

func (e *errResp) Error() string { return e.msg }

func bad(code, msg string) *errResp { return &errResp{http.StatusBadRequest, code, msg} }

// readMultipart streams the request: at most MaxParts parts, each part's headers at
// most MaxPartHeaderBytes, "profile" must precede exactly one "file" part, and the
// file is capped at the profile's max_input_bytes.
func (s *Server) readMultipart(r *http.Request) (*uploaded, *errResp) {
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, bad("bad_multipart", "expected multipart/form-data with a boundary")
	}
	u := &uploaded{}
	for parts := 0; ; parts++ {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return u, &errResp{http.StatusRequestEntityTooLarge, string(verdict.SizeExceeded), "request too large"}
			}
			return u, bad("bad_multipart", "malformed multipart body")
		}
		if parts >= MaxParts {
			return u, bad("too_many_parts", "too many multipart parts")
		}
		if partHeaderBytes(p) > MaxPartHeaderBytes {
			return u, bad("part_header_too_large", "multipart part headers too large")
		}
		switch p.FormName() {
		case "profile":
			if u.profile != nil || u.tmp != nil {
				return u, bad("bad_multipart", "profile must appear once, before the file")
			}
			b, _ := io.ReadAll(io.LimitReader(p, MaxFieldBytes+1))
			name := string(b)
			pol, ok := s.policies[name]
			if len(b) > MaxFieldBytes || !profileRe.MatchString(name) || !ok {
				return u, bad("unknown_profile", "unknown profile")
			}
			u.profile = pol
		case "file":
			if u.profile == nil {
				return u, bad("profile_first", "the profile field must precede the file part")
			}
			if u.tmp != nil {
				return u, bad("duplicate_file", "exactly one file part is allowed")
			}
			u.declaredName = sanitizeMeta(rawFilename(p), 255)
			u.declaredType = sanitizeMeta(p.Header.Get("Content-Type"), 128)
			f, err := os.CreateTemp(s.cfg.TempDir, "upload-")
			if err != nil {
				return u, &errResp{http.StatusInternalServerError, "internal", "internal error"}
			}
			u.tmp = f
			h := sha256.New()
			limit := int64(u.profile.SyncMaxBytes)
			n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(p, limit+1))
			var mbe *http.MaxBytesError
			switch {
			case n > limit || errors.As(err, &mbe):
				return u, &errResp{http.StatusRequestEntityTooLarge, string(verdict.SizeExceeded),
					"file exceeds the synchronous upload limit; use /v1/files/presign"}
			case err != nil:
				return u, bad("bad_multipart", "truncated or malformed file part")
			case n == 0:
				return u, bad("empty_file", "empty file")
			}
			u.size, u.sha = n, h.Sum(nil)
		default:
			return u, bad("unexpected_part", "unexpected multipart field")
		}
	}
	if u.tmp == nil {
		return u, bad("missing_file", "a file part is required")
	}
	return u, nil
}

// idempotency record stored in Redis for 24h.
type idemRecord struct {
	State       string          `json:"state"` // in_progress | done
	Fingerprint string          `json:"fingerprint,omitempty"`
	Status      int             `json:"status,omitempty"`
	Body        json.RawMessage `json:"body,omitempty"`
}

const idemTTL = 24 * time.Hour

func idemKey(tenant, key string) string { return "ug:idem:" + tenant + ":" + key }

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, s.maxPolicyBytes()+MultipartOverhead)

	// Bytes/min per tenant, charged up front (declared length, else the worst case).
	cost := r.ContentLength
	if cost <= 0 {
		cost = s.maxPolicyBytes()
	}
	if ok, wait, err := s.rl.Allow(ctx, "bytes:tenant:"+p.TenantID, s.cfg.TenantBPM, cost); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "rate limiter unavailable")
		return
	} else if !ok {
		w.Header().Set("Retry-After", retryAfter(wait))
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "upload volume limit reached")
		return
	}

	idem := r.Header.Get("Idempotency-Key")
	var prior *idemRecord
	if idem != "" {
		if !idemRe.MatchString(idem) {
			writeErr(w, http.StatusBadRequest, "bad_idempotency_key", "Idempotency-Key must be 8-64 chars [A-Za-z0-9_-]")
			return
		}
		k := idemKey(p.TenantID, idem)
		reserved, err := s.rdb.SetNX(ctx, k, `{"state":"in_progress"}`, idemTTL).Result()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "unavailable", "idempotency store unavailable")
			return
		}
		if !reserved {
			var rec idemRecord
			b, err := s.rdb.Get(ctx, k).Bytes()
			if err != nil || json.Unmarshal(b, &rec) != nil || rec.State != "done" {
				writeErr(w, http.StatusConflict, "idempotency_in_progress", "a request with this Idempotency-Key is in progress")
				return
			}
			prior = &rec
		}
	}

	u, e := s.readMultipart(r)
	if u != nil && u.tmp != nil {
		defer func() { u.tmp.Close(); os.Remove(u.tmp.Name()) }()
	}
	if e != nil {
		if idem != "" && prior == nil {
			s.rdb.Del(context.WithoutCancel(ctx), idemKey(p.TenantID, idem)) // no side effects happened
		}
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	fp := u.profile.Profile + ":" + hex.EncodeToString(u.sha)
	if prior != nil {
		if prior.Fingerprint != fp {
			writeErr(w, http.StatusUnprocessableEntity, "idempotency_mismatch", "Idempotency-Key was used with a different request")
			return
		}
		w.Header().Set("Idempotent-Replay", "true")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(prior.Status)
		_, _ = w.Write(prior.Body)
		return
	}

	status, body, err := s.ingestSync(ctx, p.TenantID, u)
	if err != nil {
		s.log.Error("ingest failed", "tenant_id", p.TenantID, "err", err)
		if idem != "" {
			s.rdb.Del(context.WithoutCancel(ctx), idemKey(p.TenantID, idem))
		}
		writeErr(w, http.StatusServiceUnavailable, "unavailable", "could not accept the upload")
		return
	}
	raw, _ := json.Marshal(body)
	if idem != "" {
		rec, _ := json.Marshal(idemRecord{State: "done", Fingerprint: fp, Status: status, Body: raw})
		s.rdb.Set(context.WithoutCancel(ctx), idemKey(p.TenantID, idem), rec, idemTTL)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

// ingestSync stores the upload in quarantine, records it QUEUED, enqueues the job and
// waits up to SyncWait for the verdict (subscribing before enqueueing so a fast
// verdict is never missed).
func (s *Server) ingestSync(ctx context.Context, tenant string, u *uploaded) (int, any, error) {
	fileID, err := uuid.NewV7()
	if err != nil {
		return 0, nil, err
	}
	fid := fileID.String()
	key, err := storage.Key(tenant, fid, "original")
	if err != nil {
		return 0, nil, err
	}
	if _, err := u.tmp.Seek(0, io.SeekStart); err != nil {
		return 0, nil, err
	}
	if err := s.store.Put(ctx, storage.BucketQuarantine, key, u.tmp, u.size, "application/octet-stream", nil); err != nil {
		return 0, nil, err
	}
	var decl, name any
	if u.declaredType != "" {
		decl = u.declaredType
	}
	if u.declaredName != "" {
		name = u.declaredName
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO files (id, tenant_id, profile, status, declared_type, declared_name, input_size, input_sha256, quarantine_key)
		VALUES ($1,$2,$3,'QUEUED',$4,$5,$6,$7,$8)`, fileID, tenant, u.profile.Profile, decl, name, u.size, u.sha, key); err != nil {
		return 0, nil, err
	}

	sub := s.rdb.Subscribe(ctx, queue.DoneChannel(tenant, fid))
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil {
		return 0, nil, err
	}
	job, _ := json.Marshal(jobs.Job{JobID: uuid.NewString(), FileID: fid, TenantID: tenant, Profile: u.profile.Profile,
		PolicyVersion: u.profile.Version, QuarantineKey: key, Attempt: 1})
	if err := queue.Enqueue(ctx, s.rdb, job); err != nil {
		return 0, nil, err
	}
	s.log.Info("upload accepted", "tenant_id", tenant, "file_id", fid, "profile", u.profile.Profile, "size", u.size)

	wait, cancel := context.WithTimeout(ctx, s.cfg.SyncWait)
	defer cancel()
	select {
	case <-sub.Channel():
	case <-wait.Done():
	}
	v, err := s.loadView(ctx, tenant, fid)
	if err != nil {
		return 0, nil, err
	}
	switch v.Status {
	case "CLEAN", "SANITIZED", "REVIEW": // REVIEW is terminal (held for a human)
		return http.StatusOK, v, nil
	case "REJECTED":
		return http.StatusUnprocessableEntity, v, nil
	}
	return http.StatusAccepted, map[string]string{"file_id": fid, "status": "PROCESSING"}, nil
}
