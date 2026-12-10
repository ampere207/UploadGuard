// Command ug-worker is the single-shot sandboxed handler process (spec §8.6).
//
// It runs exactly one handler on one input fd and exits. Startup order is fixed:
// parse the (trusted) spec from argv → rlimits → no_new_privs → Landlock → seccomp
// (TSYNC) → only then touch fd 3. It writes outputs to fds 4.. and one result JSON
// document to stdout. Build with CGO_ENABLED=0 (see internal/sandbox/confine).
//
// Exit codes: 0 result written; 3 confinement failed (input untouched); 4 bad spec.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"hash"
	"io"
	"os"
	"runtime/debug"

	"github.com/ampere207/uploadguard/internal/handlers/image"
	"github.com/ampere207/uploadguard/internal/handlers/svg"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/sandbox/confine"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// handlerFunc processes one job. in is fd 3; outs are fds 4.. in spec order.
type handlerFunc func(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta)

type handlerEntry struct {
	run       handlerFunc
	version   string
	panicCode verdict.ReasonCode
}

var handlers = map[string]handlerEntry{
	image.Name: {run: runImage, version: image.Version, panicCode: verdict.ImgCorrupt},
}

// applyConfinement is confine.Apply; the selftest canary build may override it for
// a single Landlock-only probe.
var applyConfinement = func(_ *sandbox.WorkerSpec, c confine.Config) error { return confine.Apply(c) }

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("ug-worker", flag.ContinueOnError)
	handlerName := fs.String("handler", "", "handler name")
	jobID := fs.String("job", "", "job id")
	specJSON := fs.String("spec", "", "worker spec JSON")
	if err := fs.Parse(args); err != nil {
		return 4
	}
	var spec sandbox.WorkerSpec
	if err := json.Unmarshal([]byte(*specJSON), &spec); err != nil || spec.Validate() != nil ||
		spec.Handler != *handlerName || spec.JobID != *jobID {
		fmt.Fprintln(os.Stderr, "ug-worker: invalid spec")
		return 4
	}
	if spec.Handler == sandbox.HandlerSVGRender {
		var c svg.Config
		if strictJSON(spec.Config, &c) != nil {
			return 4
		}
		return execRender(&spec, c.RasterSize) // confines itself, then execs resvg
	}
	h, ok := handlers[spec.Handler]
	if !ok {
		fmt.Fprintln(os.Stderr, "ug-worker: unknown handler")
		return 4
	}

	// Confinement. Nothing below this line may run unconfined, and nothing above it
	// touched fd 3.
	if err := applyConfinement(&spec, confine.Config{
		CPUSeconds:  uint64(spec.CPUSeconds),
		FileSizeMax: uint64(spec.OutputMaxBytes),
		NoFile:      sandbox.WorkerNoFile,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "ug-worker:", err)
		return 3
	}

	in := os.NewFile(sandbox.FDInput, "input")
	outs := make([]*countingWriter, len(spec.Outputs))
	for i, o := range spec.Outputs {
		outs[i] = &countingWriter{w: os.NewFile(uintptr(o.FD), o.Variant), h: sha256.New()}
	}

	res, metas := safeRun(h, &spec, in, outs)
	if res.Verdict == verdict.Clean || res.Verdict == verdict.Sanitized {
		for i := range metas {
			if i < len(outs) {
				metas[i].Size = outs[i].n
				metas[i].SHA256 = hex.EncodeToString(outs[i].h.Sum(nil))
			}
		}
	} else {
		metas = nil
	}
	if res.Reasons == nil {
		res.Reasons = []verdict.ReasonCode{}
	}
	out := verdict.WorkerResult{
		JobID: spec.JobID, Handler: spec.Handler, HandlerVersion: h.version,
		Result: res, Outputs: metas,
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}

// safeRun recovers handler panics and maps them to REJECTED (fail closed). The stack
// goes to stderr (capped by the orchestrator); it never contains file content.
func safeRun(h handlerEntry, spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (res verdict.Result, metas []verdict.OutputMeta) {
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintf(os.Stderr, "ug-worker: handler panic: %v\n%s", p, debug.Stack())
			res, metas = verdict.Reject(h.panicCode), nil
		}
	}()
	return h.run(spec, in, outs)
}

func runImage(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var cfg image.Config
	if err := strictJSON(spec.Config, &cfg); err != nil {
		return verdict.Reject(verdict.SysInfra), nil
	}
	names := image.VariantNames(cfg)
	if len(names) != len(outs) {
		return verdict.Reject(verdict.SysInfra), nil
	}
	ios := make([]image.Output, len(outs))
	for i, o := range outs {
		if spec.Outputs[i].Variant != names[i] {
			return verdict.Reject(verdict.SysInfra), nil
		}
		ios[i] = image.Output{Variant: names[i], W: o}
	}
	return image.Process(cfg, in, spec.InputSize, spec.InputType, ios)
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// countingWriter tracks size and SHA-256 of everything written to an output fd.
type countingWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.h.Write(p[:k])
	c.n += int64(k)
	return k, err
}
