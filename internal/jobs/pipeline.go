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
	archiveh "github.com/ampere207/uploadguard/internal/handlers/archive"
	imgh "github.com/ampere207/uploadguard/internal/handlers/image"
	svgh "github.com/ampere207/uploadguard/internal/handlers/svg"
	texth "github.com/ampere207/uploadguard/internal/handlers/text"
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
	PolicyDir    string // directory with <profile>.yaml
	WorkDir      string // parent of per-job private directories (0700)
	WorkerBin    string // absolute path to ug-worker
	ResvgBin     string // absolute path to the pinned resvg binary
	PdftoppmBin  string // poppler pdftoppm (rasterize)
	PdftotextBin string // poppler pdftotext (AI text extraction)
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
	Sandbox       []sandbox.Stats       `json:"sandbox,omitempty"`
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
	cfg.WorkerBin, cfg.ResvgBin = filepath.Clean(cfg.WorkerBin), filepath.Clean(cfg.ResvgBin)
	if cfg.PdftoppmBin == "" {
		cfg.PdftoppmBin = "/usr/bin/pdftoppm"
	}
	if cfg.PdftotextBin == "" {
		cfg.PdftotextBin = "/usr/bin/pdftotext"
	}
	cfg.PdftoppmBin, cfg.PdftotextBin = filepath.Clean(cfg.PdftoppmBin), filepath.Clean(cfg.PdftotextBin)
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
	if rec.DeclaredType != nil && *rec.DeclaredType != "" && !detect.DeclaredMatches(*rec.DeclaredType, d.Type) &&
		pol.OnDeclaredTypeMismatch == "reject" {
		return reject("none", size, sum, verdict.TypeDeclaredMismatch)
	}

	// 3. Policy resolution → plan of sandboxed steps.
	in.Close()
	sbx := pol.Sandbox
	slim := sandboxLimits(int64(sbx.MemoryMax), sbx.PidsMax, sbx.CPUSeconds, sbx.WallSeconds, int64(sbx.OutputMaxBytes))
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			c.Close()
		}
	}()
	var stats []sandbox.Stats
	run := func(s stepSpec) (stepResult, error) {
		r, err := p.step(ctx, root, job, slim, s, &closers)
		if err == nil {
			stats = append(stats, r.stats)
			out.Sandbox = stats
		}
		return r, err
	}
	imageStep := func(input, inType, prefix string) (stepSpec, bool) {
		if pol.Image == nil {
			return stepSpec{}, false
		}
		ic := imgh.ConfigFromPolicy(pol.Image)
		return stepSpec{handler: sandbox.HandlerImage, input: input, inType: inType, prefix: prefix,
			variants: imgh.VariantNames(ic), config: ic, outputTypes: imgh.OutputTypes,
			maxW: ic.MaxWidth, maxH: ic.MaxHeight}, true
	}

	var final stepResult
	var pr *planResult
	var plan, planVersion string
	var extraRemoved []verdict.RemovedItem
	switch {
	case slices.Contains(imgh.Types, d.Type):
		st, ok := imageStep("input", d.Type, "s1-")
		if !ok {
			return reject("none", size, sum, verdict.TypeNoHandler)
		}
		plan, planVersion = imgh.Name, imgh.Version
		if final, err = run(st); err != nil {
			return out, err
		}

	case d.Type == detect.TypeSVG && pol.SVG != nil:
		sc := svgh.Config{Mode: pol.SVG.Mode, RasterSize: pol.SVG.RasterSize, MaxBytes: int64(pol.SVG.MaxBytes),
			MaxDepth: pol.SVG.MaxDepth, MaxTokens: pol.SVG.MaxTokens}
		plan, planVersion = svgh.Name+"_"+sc.Mode, svgh.Version
		if size > sc.MaxBytes {
			return reject(plan, size, sum, verdict.SVGLimits)
		}
		san, err := run(stepSpec{handler: sandbox.HandlerSVGSanitize, input: "input", inType: d.Type, prefix: "s1-",
			variants: []string{"original"}, config: sc, outputTypes: []string{detect.TypeSVG}})
		if err != nil {
			return out, err
		}
		if san.rejected() {
			return reject(plan, size, sum, san.reasons...)
		}
		if sc.Mode == "sanitize" {
			ver, err := run(stepSpec{handler: sandbox.HandlerSVGVerify, input: "s1-original", inType: detect.TypeSVG, config: sc})
			if err != nil {
				return out, err
			}
			if ver.rejected() {
				return reject(plan, size, sum, verdict.SbxInvalidResult)
			}
			final = san
			break
		}
		// rasterize: resvg renders the *sanitized* SVG, then the image pipeline
		// re-encodes the PNG canonically.
		ren, err := run(stepSpec{handler: sandbox.HandlerSVGRender, input: "s1-original", inType: detect.TypeSVG, prefix: "s2-",
			variants: []string{"rendered"}, config: sc, tool: p.cfg.ResvgBin, maxW: sc.RasterSize, maxH: sc.RasterSize})
		if err != nil {
			return out, err
		}
		if ren.rejected() {
			return reject(plan, size, sum, ren.reasons...)
		}
		st, ok := imageStep("s2-rendered", detect.TypePNG, "s3-")
		if !ok {
			return reject(plan, size, sum, verdict.TypeNoHandler)
		}
		if final, err = run(st); err != nil {
			return out, err
		}
		if !final.rejected() {
			final.wr.Result.Verdict = verdict.Sanitized
			extraRemoved = append(san.wr.Result.Removed, verdict.RemovedItem{Category: "svg_rasterized"})
		}

	case d.Type == detect.TypeZIP && pol.Archive != nil:
		ac := archiveh.Config{MaxDepth: pol.Archive.MaxDepth, MaxEntries: pol.Archive.MaxEntries,
			MaxTotal: int64(pol.Archive.MaxTotalUncompressed), MaxEntry: int64(pol.Archive.MaxEntryUncompressed),
			MaxRatio: pol.Archive.MaxRatio, Mode: pol.Archive.Mode, AllowedTypes: pol.AllowedTypes}
		if pol.Image != nil {
			ic := imgh.ConfigFromPolicy(pol.Image)
			ac.Image = &ic
		}
		plan, planVersion = archiveh.Name, archiveh.Version
		icfg := ingestConfig(pol)
		zvariants, ztypes := []string{"original"}, []string{detect.TypeZIP}
		if icfg != nil {
			tc := texth.Config{AllowCSV: pol.Allows(detect.TypeCSV), MaxLineBytes: policy.DefaultMaxLineBytes, MaxCells: 2_000_000, Ingest: *icfg}
			if pol.Text != nil {
				tc.MaxLineBytes = pol.Text.MaxLineBytes
			}
			ac.Text, ac.Ingest = &tc, icfg
			zvariants, ztypes = append(zvariants, "envelope"), append(ztypes, tb3.EnvelopeType)
		}
		z, err := run(stepSpec{handler: sandbox.HandlerZIP, input: "input", inType: d.Type, prefix: "s1-",
			variants: zvariants, config: ac, outputTypes: ztypes})
		if err != nil {
			return out, err
		}
		if z.rejected() {
			return reject(plan, size, sum, z.reasons...)
		}
		ver, err := run(stepSpec{handler: sandbox.HandlerZIPVerify, input: "s1-original", inType: detect.TypeZIP, config: ac})
		if err != nil {
			return out, err
		}
		if ver.rejected() {
			return reject(plan, size, sum, verdict.SbxInvalidResult)
		}
		final = z
		if icfg != nil {
			pc := &planCtx{p: p, pol: pol, job: job, sum: sum, root: root, run: run, icfg: icfg}
			fin, err := pc.finalize("s1-envelope", "s3-", base(z.wr.Result.Verdict))
			if err != nil {
				return out, err
			}
			if fin.rejected() {
				return reject(plan, size, sum, fin.reasons...)
			}
			r := envelopeResult(plan, planVersion, z, fin, []tb3.Output{z.outs[0], fin.outs[0]})
			pr = &r
		}

	case d.Type == detect.TypeText, d.Type == detect.TypePDF && pol.PDF != nil,
		d.Type == detect.TypeDOCX, d.Type == detect.TypeXLSX:
		pc := &planCtx{p: p, pol: pol, job: job, sum: sum, root: root, run: run, icfg: ingestConfig(pol)}
		var r planResult
		switch d.Type {
		case detect.TypeText:
			r, err = pc.text()
		case detect.TypePDF:
			r, err = pc.pdf(size)
		default:
			r, err = pc.ooxml(d.Type)
		}
		if err != nil {
			return out, err
		}
		if len(r.reject) > 0 {
			return reject(r.name, size, sum, r.reject...)
		}
		pr = &r

	default:
		return reject("none", size, sum, verdict.TypeNoHandler)
	}
	if pr != nil {
		final = stepResult{wr: verdict.WorkerResult{Result: pr.res}, outs: pr.promote}
		plan, planVersion = pr.name, pr.version
	}
	if final.rejected() {
		return reject(plan, size, sum, final.reasons...)
	}

	// 4. Promote, then record. On DB failure the promoted objects are removed.
	res := final.wr.Result
	res.Removed = append(extraRemoved, res.Removed...)
	out.Status, out.Reasons, out.OutputType, out.Removed = res.Verdict, res.Reasons, res.OutputType, res.Removed
	if out.Reasons == nil {
		out.Reasons = []verdict.ReasonCode{}
	}
	out.Outputs = map[string]string{}
	var promoted []string
	cleanup := func() {
		for _, k := range promoted {
			_ = p.store.Delete(context.WithoutCancel(ctx), storage.BucketClean, k)
		}
	}
	var metas []verdict.OutputMeta
	for _, o := range final.outs {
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
		metas = append(metas, o.OutputMeta)
	}
	wr := verdict.WorkerResult{JobID: job.JobID, Handler: plan, HandlerVersion: planVersion, Result: res, Outputs: metas}
	if err := p.finish(ctx, job, rec, out, plan+"@"+planVersion, sum, size, &wr); err != nil {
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
	outputs := map[string]any{}
	if wr != nil {
		for _, m := range wr.Outputs {
			outputs[m.Variant] = map[string]any{"key": out.Outputs[m.Variant], "sha256": m.SHA256, "type": m.Type, "size": m.Size}
		}
	}
	outputsJSON, _ := json.Marshal(outputs)
	var envKey any
	if k, ok := out.Outputs["envelope"]; ok {
		envKey = k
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
				 output_key, output_type, output_sha256, sandbox_stats, outputs, envelope_key)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
				job.FileID, job.TenantID, string(out.Status), reasons, removed, signals, stats, out.PolicyVersion,
				hName, hVer, outKey, outType, outSHA, sbxStats, outputsJSON, envKey); err != nil {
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
