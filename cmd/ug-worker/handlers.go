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
	if strictJSON(spec.Config, &c) != nil || len(outs) != 1 {
		return verdict.Reject(verdict.SysInfra), nil
	}
	res := archive.Process(c, in, spec.InputSize, outs[0])
	if res.Verdict == verdict.Rejected {
		return res, nil
	}
	return res, []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: detect.TypeZIP}}
}

func runZIPVerify(spec *sandbox.WorkerSpec, in *os.File, _ []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c archive.Config
	if strictJSON(spec.Config, &c) != nil || archive.Verify(c, in, spec.InputSize) != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	return verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}}, nil
}

// execRender confines the process with the native-tool profile and replaces it with
// resvg: stdin = fd 3 (sanitized SVG), stdout = fd 4 (PNG). It only returns on error.
// The size argument fits the render inside raster×raster, keeping the aspect ratio.
func execRender(spec *sandbox.WorkerSpec, raster int) int {
	if spec.Tool == "" || len(spec.Outputs) != 1 || raster <= 0 {
		fmt.Fprintln(os.Stderr, "ug-worker: bad render spec")
		return 4
	}
	rules, err := confine.NativeToolRules(spec.Tool)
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
	size := fmt.Sprint(raster)
	err = syscall.Exec(spec.Tool, []string{"resvg", "--skip-system-fonts", "--quiet", "-w", size, "-h", size, "-", "-c"}, []string{})
	fmt.Fprintln(os.Stderr, "ug-worker: exec:", err)
	return 3
}
