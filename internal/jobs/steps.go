package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"image/png"
	"io"
	"os"
	"time"
	"unicode/utf8"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/verdict"
	"github.com/ampere207/uploadguard/internal/verdict/tb3"
)

// stepSpec is one sandboxed worker invocation within a job plan.
type stepSpec struct {
	handler     string
	input       string   // file in the job root
	inType      string   // detected type of input
	prefix      string   // output file prefix in the job root (unique per step)
	variants    []string // output variants (empty for verify steps)
	config      any
	tool        string // native tool path (exec steps)
	outputTypes []string
	maxW, maxH  int
	allowReview bool // envelope finalize only
}

// stepResult is a validated step. If code is set the job must be rejected with
// reasons (code first).
type stepResult struct {
	wr      verdict.WorkerResult
	outs    []tb3.Output
	stats   sandbox.Stats
	reasons []verdict.ReasonCode
}

func (r stepResult) rejected() bool { return len(r.reasons) > 0 }

// step runs one worker and validates its result at TB3. Output files stay open
// (closed by the caller via closers) so promotion reads exactly what was validated.
func (p *Pipeline) step(ctx context.Context, root *os.Root, job Job, lim sandbox.Limits, s stepSpec, closers *[]io.Closer) (stepResult, error) {
	var r stepResult
	in, err := root.Open(s.input)
	if err != nil {
		return r, err
	}
	*closers = append(*closers, in)
	st, err := in.Stat()
	if err != nil {
		return r, err
	}
	cfg, err := json.Marshal(s.config)
	if err != nil {
		return r, err
	}
	var wouts []*os.File
	var slots []sandbox.OutputSlot
	for i, v := range s.variants {
		f, err := root.OpenFile(s.prefix+v, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return r, err
		}
		*closers = append(*closers, f)
		wouts = append(wouts, f)
		slots = append(slots, sandbox.OutputSlot{FD: sandbox.FDFirstOutput + i, Variant: v})
	}
	res, err := p.sb.Run(ctx, sandbox.Request{
		Binary: p.cfg.WorkerBin, Input: in, Outputs: wouts, Limits: lim,
		Spec: sandbox.WorkerSpec{
			JobID: job.JobID, Handler: s.handler, InputType: s.inType, InputSize: st.Size(),
			CPUSeconds: lim.CPUSeconds, OutputMaxBytes: lim.OutputMaxBytes, Outputs: slots, Config: cfg, Tool: s.tool,
		},
	})
	for _, f := range wouts {
		f.Close()
	}
	if err != nil {
		// Could not sandbox: never fall back to unsandboxed processing.
		p.log.Error("sandbox run failed", "job_id", job.JobID, "handler", s.handler, "err", err)
		r.reasons = []verdict.ReasonCode{verdict.SysInfra}
		return r, nil
	}
	r.stats = res.Stats
	if res.Kill != "" {
		p.log.Warn("worker killed", "job_id", job.JobID, "handler", s.handler, "reason", res.Stats.KillReason)
		r.reasons = []verdict.ReasonCode{res.Kill}
		return r, nil
	}

	rd := map[string]*os.File{}
	for _, v := range s.variants {
		f, err := root.Open(s.prefix + v)
		if err != nil {
			return r, err
		}
		*closers = append(*closers, f)
		rd[v] = f
	}
	switch s.handler {
	case sandbox.HandlerSVGRender, sandbox.HandlerPDFRender:
		return p.checkRendered(r, res, rd[s.variants[0]], s, lim)
	case sandbox.HandlerPDFText:
		return p.checkText(r, res, rd[s.variants[0]], s, lim)
	}
	wr, outs, err := tb3.Validate(res.Result, res.ResultOverflow, tb3.Expectation{
		JobID: job.JobID, Handler: s.handler, OutputTypes: s.outputTypes, Outputs: rd, Order: s.variants,
		OutputMaxBytes: lim.OutputMaxBytes, MaxWidth: s.maxW, MaxHeight: s.maxH, AllowReview: s.allowReview,
	})
	if err != nil {
		p.log.Warn("worker result failed TB3 validation", "job_id", job.JobID, "handler", s.handler, "err", err)
		r.reasons = []verdict.ReasonCode{verdict.SbxInvalidResult}
		return r, nil
	}
	r.wr, r.outs = wr, outs
	if wr.Result.Verdict == verdict.Rejected {
		r.reasons = wr.Result.Reasons
	}
	return r, nil
}

// checkRendered validates resvg's PNG (an exec step writes no result JSON): exit 0,
// size within cap, re-detects as a structurally valid PNG within the raster box.
func (p *Pipeline) checkRendered(r stepResult, res sandbox.Outcome, f *os.File, s stepSpec, lim sandbox.Limits) (stepResult, error) {
	if res.Stats.ExitCode != 0 {
		r.reasons = []verdict.ReasonCode{verdict.SVGMalformed}
		if s.handler == sandbox.HandlerPDFRender {
			r.reasons = []verdict.ReasonCode{verdict.PDFMalformed}
		}
		return r, nil
	}
	st, err := f.Stat()
	if err != nil {
		return r, err
	}
	n := st.Size()
	d := detect.Detect(f, n, detect.Limits{MaxBytes: lim.OutputMaxBytes})
	if n <= 0 || n > lim.OutputMaxBytes || !d.OK() || d.Type != detect.TypePNG {
		r.reasons = []verdict.ReasonCode{verdict.SbxInvalidResult}
		return r, nil
	}
	c, err := png.DecodeConfig(io.NewSectionReader(f, 0, n))
	if err != nil || c.Width <= 0 || c.Height <= 0 || c.Width > s.maxW || c.Height > s.maxH {
		r.reasons = []verdict.ReasonCode{verdict.SbxInvalidResult}
		return r, nil
	}
	r.outs = []tb3.Output{{OutputMeta: verdict.OutputMeta{Variant: s.variants[0], Type: detect.TypePNG, Size: n,
		Width: c.Width, Height: c.Height}, File: f}}
	r.wr = verdict.WorkerResult{Handler: s.handler, HandlerVersion: "resvg", Result: verdict.Result{Verdict: verdict.Clean}}
	return r, nil
}

// checkText validates pdftotext output (no result JSON): exit 0, within the cap,
// valid UTF-8 without NUL. Control characters are stripped later by the envelope.
func (p *Pipeline) checkText(r stepResult, res sandbox.Outcome, f *os.File, s stepSpec, lim sandbox.Limits) (stepResult, error) {
	if res.Stats.ExitCode != 0 {
		r.reasons = []verdict.ReasonCode{verdict.PDFMalformed}
		return r, nil
	}
	st, err := f.Stat()
	if err != nil {
		return r, err
	}
	n := st.Size()
	if n > lim.OutputMaxBytes {
		r.reasons = []verdict.ReasonCode{verdict.SbxInvalidResult}
		return r, nil
	}
	b, err := io.ReadAll(io.NewSectionReader(f, 0, n))
	if err != nil || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		r.reasons = []verdict.ReasonCode{verdict.SbxInvalidResult}
		return r, nil
	}
	r.outs = []tb3.Output{{OutputMeta: verdict.OutputMeta{Variant: s.variants[0], Type: detect.TypeText, Size: n}, File: f}}
	r.wr = verdict.WorkerResult{Handler: s.handler, HandlerVersion: "poppler", Result: verdict.Result{Verdict: verdict.Clean}}
	return r, nil
}

func sandboxLimits(memMax int64, pids, cpu, wall int, outMax int64) sandbox.Limits {
	return sandbox.Limits{MemoryMax: memMax, PidsMax: pids, CPUSeconds: cpu,
		Wall: time.Duration(wall) * time.Second, OutputMaxBytes: outMax}
}
