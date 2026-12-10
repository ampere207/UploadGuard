package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/handlers/ooxml"
	"github.com/ampere207/uploadguard/internal/handlers/pdf"
	"github.com/ampere207/uploadguard/internal/handlers/text"
	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func init() {
	// pdfcpu must not touch ~/.config: set before confinement (this runs in init).
	pdf.DisableConfigDir()
	handlers[sandbox.HandlerPDFValidate] = handlerEntry{run: runPDFValidate, version: pdf.Version, panicCode: verdict.PDFMalformed}
	handlers[sandbox.HandlerPDFVerify] = handlerEntry{run: runPDFVerify, version: pdf.Version, panicCode: verdict.SbxInvalidResult}
	handlers[sandbox.HandlerPDFBuild] = handlerEntry{run: runPDFBuild, version: pdf.Version, panicCode: verdict.PDFMalformed}
	handlers[sandbox.HandlerPDFIngest] = handlerEntry{run: runPDFIngest, version: pdf.Version, panicCode: verdict.PDFMalformed}
	handlers[sandbox.HandlerText] = handlerEntry{run: runText, version: text.Version, panicCode: verdict.TxtEncoding}
	handlers[sandbox.HandlerOOXML] = handlerEntry{run: runOOXML, version: ooxml.Version, panicCode: verdict.OOXMLMalformed}
	handlers[sandbox.HandlerEnvelopeFinalize] = handlerEntry{run: runFinalize, version: ingest.PatternVersion, panicCode: verdict.SbxInvalidResult}
}

func runPDFValidate(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c pdf.Config
	if strictJSON(spec.Config, &c) != nil || c.Verify || len(outs) != 1 {
		return verdict.Reject(verdict.SysInfra), nil
	}
	res, rep := pdf.Process(c, in, spec.InputSize, outs[0])
	if res.Verdict == verdict.Rejected {
		return res, nil
	}
	if res.Signals == nil {
		res.Signals = map[string]any{}
	}
	res.Signals["pdf_report"] = rep
	return res, []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: detect.TypePDF}}
}

func runPDFVerify(spec *sandbox.WorkerSpec, in *os.File, _ []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c pdf.Config
	if strictJSON(spec.Config, &c) != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	c.Verify, c.DetectHiddenText = true, false
	res, _ := pdf.Process(c, in, spec.InputSize, io.Discard)
	if res.Verdict != verdict.Clean {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	return res, nil
}

// runPDFBuild reads the orchestrator-built archive of validated page images
// (page-0001.png …) and writes an image-only PDF.
func runPDFBuild(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c struct {
		DPI   int `json:"dpi"`
		Pages int `json:"pages"`
	}
	if strictJSON(spec.Config, &c) != nil || len(outs) != 1 || c.Pages < 1 {
		return verdict.Reject(verdict.SysInfra), nil
	}
	zr, err := zip.NewReader(in, spec.InputSize)
	if err != nil || len(zr.File) != c.Pages {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	files := append([]*zip.File(nil), zr.File...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	var imgs [][]byte
	for _, f := range files {
		rc, err := f.Open()
		if err != nil {
			return verdict.Reject(verdict.SbxInvalidResult), nil
		}
		b, err := io.ReadAll(io.LimitReader(rc, spec.OutputMaxBytes+1))
		rc.Close()
		if err != nil || int64(len(b)) > spec.OutputMaxBytes {
			return verdict.Reject(verdict.SbxInvalidResult), nil
		}
		imgs = append(imgs, b)
	}
	res := pdf.Build(imgs, c.DPI, outs[0])
	if res.Verdict == verdict.Rejected {
		return res, nil
	}
	return res, []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: detect.TypePDF}}
}

// pdfIngestConfig is passed by the orchestrator: the validated page report from the
// pdf_validate step and the envelope settings.
type pdfIngestConfig struct {
	Pages  []pdf.PageInfo `json:"pages"`
	Ingest ingest.Config  `json:"ingest"`
}

// runPDFIngest turns pdftotext output (pages separated by form feeds, extracted from
// the hidden-text-free copy) into an envelope candidate.
func runPDFIngest(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c pdfIngestConfig
	if strictJSON(spec.Config, &c) != nil || len(outs) != 1 || len(c.Pages) == 0 {
		return verdict.Reject(verdict.SysInfra), nil
	}
	raw, err := io.ReadAll(io.NewSectionReader(in, 0, spec.InputSize))
	if err != nil {
		return verdict.Reject(verdict.PDFMalformed), nil
	}
	pages := strings.Split(string(raw), "\f")
	b := ingest.NewBuilder(c.Ingest, map[string]any{"detected_type": detect.TypePDF, "pages": len(c.Pages)})
	for i, pi := range c.Pages {
		loc := map[string]any{"page": pi.Page}
		hidden := 0
		for _, n := range pi.Hidden {
			hidden += n
		}
		if hidden > 0 {
			b.AddRemoved(ingest.Removed{Category: "hidden_text", Count: hidden, Locator: loc}, true)
		}
		if pi.Withheld {
			b.AddRemoved(ingest.Removed{Category: "page_text_withheld", Locator: loc}, false)
			continue
		}
		if i >= len(pages) || strings.TrimSpace(pages[i]) == "" {
			continue
		}
		var flags []string
		if hidden > 0 {
			flags = append(flags, "hidden_text_removed")
		}
		if pi.OCRLayer {
			flags = append(flags, "ocr_text_layer")
		}
		b.AddText(fmt.Sprintf("p%d", pi.Page), "page", loc, pages[i], flags...)
	}
	env := b.Finish()
	out, err := json.Marshal(env)
	if err != nil {
		return verdict.Reject(verdict.SysInfra), nil
	}
	if _, err := outs[0].Write(out); err != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	res := verdict.Result{Verdict: verdict.Clean, Reasons: env.Reasons(), OutputType: ingest.ContentType}
	if len(env.Removed) > 0 {
		res.Verdict = verdict.Sanitized
	}
	return res, []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: ingest.ContentType}}
}

func runText(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c text.Config
	if strictJSON(spec.Config, &c) != nil {
		return verdict.Reject(verdict.SysInfra), nil
	}
	ws := make([]io.Writer, len(outs))
	for i, o := range outs {
		ws[i] = o
	}
	return text.Process(c, in, spec.InputSize, ws)
}

func runOOXML(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c ooxml.Config
	if strictJSON(spec.Config, &c) != nil || len(outs) != 1 {
		return verdict.Reject(verdict.SysInfra), nil
	}
	res := ooxml.Process(c, in, spec.InputSize, spec.InputType, outs[0])
	if res.Verdict == verdict.Rejected {
		return res, nil
	}
	return res, []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: ingest.ContentType}}
}

// finalizeConfig comes from the orchestrator (trusted): identity, the verdict the
// earlier steps reached, and the policy's envelope settings.
type finalizeConfig struct {
	Identity ingest.Identity `json:"identity"`
	Base     verdict.Verdict `json:"base"`
	Ingest   ingest.Config   `json:"ingest"`
}

func runFinalize(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	var c finalizeConfig
	if strictJSON(spec.Config, &c) != nil || len(outs) != 1 || (c.Base != verdict.Clean && c.Base != verdict.Sanitized) {
		return verdict.Reject(verdict.SysInfra), nil
	}
	raw, err := io.ReadAll(io.NewSectionReader(in, 0, spec.InputSize))
	if err != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	out, res, err := ingest.Finalize(raw, c.Base, c.Identity, c.Ingest)
	if err != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	if res.Verdict == verdict.Rejected {
		return res, nil
	}
	if _, err := outs[0].Write(out); err != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	return res, []verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: ingest.ContentType}}
}
