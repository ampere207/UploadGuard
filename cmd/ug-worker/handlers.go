package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/handlers/archive"
	"github.com/ampere207/uploadguard/internal/handlers/svg"
	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/sandbox/confine"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func init() {
	handlers[sandbox.HandlerSVGSanitize] = handlerEntry{run: runSVGSanitize, version: svg.Version, panicCode: verdict.SVGMalformed}
	handlers[sandbox.HandlerSVGVerify] = handlerEntry{run: runSVGVerify, version: svg.Version, panicCode: verdict.SbxInvalidResult}
	handlers[sandbox.HandlerZIP] = handlerEntry{run: runZIP, version: archive.Version, panicCode: verdict.ZipHeaderMismatch}
	handlers[sandbox.HandlerZIPVerify] = handlerEntry{run: runZIPVerify, version: archive.Version, panicCode: verdict.SbxInvalidResult}
}

func runSVGSanitize(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c svg.Config
	if strictJSON(spec.Config, &c) != nil || len(outs) != 1 {
		return verdict.Reject(verdict.SysInfra), nil
	}
	res, err := svg.Sanitize(c, in, spec.InputSize, outs[0])
	if err != nil || res.Verdict == verdict.Rejected {
		return res, nil
	}
	return res, []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: detect.TypeSVG}}
}

// runSVGVerify checks a sanitizer output: independent validator passes and
// re-sanitizing is byte-identical and CLEAN (idempotence).
func runSVGVerify(spec *sandbox.WorkerSpec, in *os.File, _ []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c svg.Config
	if strictJSON(spec.Config, &c) != nil || spec.InputSize > c.MaxBytes {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	orig, err := io.ReadAll(io.NewSectionReader(in, 0, spec.InputSize))
	if err != nil || svg.ValidateOutput(orig, c.MaxTokens, c.MaxDepth) != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	var again bytes.Buffer
	res, err := svg.Sanitize(c, bytes.NewReader(orig), int64(len(orig)), &again)
	if err != nil || res.Verdict != verdict.Clean || !bytes.Equal(orig, again.Bytes()) {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	return verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}}, nil
}

func runZIP(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c archive.Config
	if strictJSON(spec.Config, &c) != nil || len(outs) < 1 || len(outs) > 2 || (len(outs) == 2) != (c.Ingest != nil) {
		return verdict.Reject(verdict.SysInfra), nil
	}
	var env io.Writer
	if len(outs) == 2 {
		env = outs[1]
	}
	res := archive.ProcessWithEnvelope(c, in, spec.InputSize, outs[0], env)
	if res.Verdict == verdict.Rejected {
		return res, nil
	}
	metas := []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: detect.TypeZIP}}
	if env != nil {
		metas = append(metas, verdict.OutputMeta{Variant: spec.Outputs[1].Variant, Type: ingest.ContentType})
	}
	return res, metas
}

func runZIPVerify(spec *sandbox.WorkerSpec, in *os.File, _ []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c archive.Config
	if strictJSON(spec.Config, &c) != nil || archive.Verify(c, in, spec.InputSize) != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	return verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}}, nil
}

// execTool confines the process with the tool's native profile and replaces it with
// the tool: stdin = fd 3, stdout = fd 4. It only returns on error.
func execTool(spec *sandbox.WorkerSpec, argv []string) int {
	if spec.Tool == "" || len(spec.Outputs) != 1 {
		fmt.Fprintln(os.Stderr, "ug-worker: bad exec spec")
		return 4
	}
	rules, err := confine.RulesForTool(spec.Tool)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ug-worker:", err)
		return 3
	}
	if err := confine.ApplyExec(confine.Config{
		CPUSeconds: uint64(spec.CPUSeconds), FileSizeMax: uint64(spec.OutputMaxBytes), NoFile: sandbox.WorkerNoFile,
	}, rules); err != nil {
		fmt.Fprintln(os.Stderr, "ug-worker:", err)
		return 3
	}
	if unix.Dup3(sandbox.FDInput, 0, 0) != nil || unix.Dup3(sandbox.FDFirstOutput, 1, 0) != nil {
		return 3
	}
	_ = unix.Close(sandbox.FDInput)
	_ = unix.Close(sandbox.FDFirstOutput)
	err = syscall.Exec(spec.Tool, argv, []string{})
	fmt.Fprintln(os.Stderr, "ug-worker: exec:", err)
	return 3
}

// execArgs builds the argument vector for an exec handler from its (trusted) config.
func execArgs(spec *sandbox.WorkerSpec) ([]string, bool) {
	switch spec.Handler {
	case sandbox.HandlerSVGRender:
		var c svg.Config
		if strictJSON(spec.Config, &c) != nil || c.RasterSize <= 0 {
			return nil, false
		}
		n := fmt.Sprint(c.RasterSize)
		return []string{"resvg", "--skip-system-fonts", "--quiet", "-w", n, "-h", n, "-", "-c"}, true
	case sandbox.HandlerPDFRender:
		var c struct {
			Page int `json:"page"`
			DPI  int `json:"dpi"`
		}
		if strictJSON(spec.Config, &c) != nil || c.Page < 1 || c.DPI < 1 || c.DPI > 600 {
			return nil, false
		}
		p := fmt.Sprint(c.Page)
		// No output root: the PNG goes to stdout (a root of "-" would create a file).
		return []string{"pdftoppm", "-q", "-png", "-r", fmt.Sprint(c.DPI), "-f", p, "-l", p, "-singlefile", "-"}, true
	case sandbox.HandlerPDFText:
		var c struct {
			Pages int `json:"pages"`
		}
		if strictJSON(spec.Config, &c) != nil || c.Pages < 1 {
			return nil, false
		}
		return []string{"pdftotext", "-q", "-layout", "-enc", "UTF-8", "-f", "1", "-l", fmt.Sprint(c.Pages), "-", "-"}, true
	}
	return nil, false
}
