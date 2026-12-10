package jobs

import (
	"archive/zip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"slices"

	"github.com/ampere207/uploadguard/internal/detect"
	imgh "github.com/ampere207/uploadguard/internal/handlers/image"
	"github.com/ampere207/uploadguard/internal/handlers/ooxml"
	"github.com/ampere207/uploadguard/internal/handlers/pdf"
	"github.com/ampere207/uploadguard/internal/handlers/text"
	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/verdict"
	"github.com/ampere207/uploadguard/internal/verdict/tb3"
)

// planCtx carries what every Phase 3 plan needs.
type planCtx struct {
	p    *Pipeline
	pol  *policy.Policy
	job  Job
	sum  []byte
	root *os.Root
	run  func(stepSpec) (stepResult, error)
	icfg *ingest.Config // nil: no envelope for this profile
}

// planResult is what a plan hands back to promotion.
type planResult struct {
	name, version string
	res           verdict.Result
	promote       []tb3.Output
	reject        []verdict.ReasonCode
}

// ingestConfig derives envelope settings from the policy (nil when the profile does
// not emit envelopes).
func ingestConfig(pol *policy.Policy) *ingest.Config {
	if pol.Ingest == nil || pol.Ingest.EmitEnvelope == nil || !*pol.Ingest.EmitEnvelope {
		return nil
	}
	c := ingest.Config{Risk: ingest.RiskConfig{Weights: map[string]float64{}, ReviewThreshold: math.Inf(1), RejectThreshold: math.Inf(1)}}
	if t := pol.Text; t != nil {
		c.StripInvisible = t.StripInvisibleUnicode != nil && *t.StripInvisibleUnicode
		c.DefangImages = t.DefangExternalImages != nil && *t.DefangExternalImages
	}
	if r := pol.Ingest.InjectionRisk; r != nil {
		c.Risk = ingest.RiskConfig{Weights: r.Weights, ReviewThreshold: r.ReviewThreshold, RejectThreshold: r.RejectThreshold}
	}
	return &c
}

func base(v verdict.Verdict) verdict.Verdict {
	if v == verdict.Sanitized {
		return verdict.Sanitized
	}
	return verdict.Clean
}

// finalize runs envelope_finalize on a candidate and returns the final step.
func (pc *planCtx) finalize(input, prefix string, b verdict.Verdict) (stepResult, error) {
	return pc.run(stepSpec{handler: sandbox.HandlerEnvelopeFinalize, input: input, inType: detect.TypeText, prefix: prefix,
		variants: []string{"envelope"}, outputTypes: []string{tb3.EnvelopeType}, allowReview: true,
		config: map[string]any{
			"identity": ingest.Identity{FileID: pc.job.FileID, TenantID: pc.job.TenantID,
				InputSHA256: hex.EncodeToString(pc.sum), PolicyVersion: pc.pol.Version},
			"base": b, "ingest": pc.icfg,
		}})
}

// envelopeResult builds the plan result after finalize: the finalize verdict
// (CLEAN/SANITIZED/REVIEW) with removals from the content step.
func envelopeResult(name, version string, content, fin stepResult, promote []tb3.Output) planResult {
	res := fin.wr.Result
	seen := map[string]bool{}
	var removed []verdict.RemovedItem
	for _, r := range append(append([]verdict.RemovedItem{}, content.wr.Result.Removed...), res.Removed...) {
		if !seen[r.Category] {
			seen[r.Category] = true
			removed = append(removed, r)
		}
	}
	res.Removed = removed
	for _, r := range content.wr.Result.Reasons { // keep content-step evidence (e.g. UG-AI-001)
		if !slices.Contains(res.Reasons, r) {
			res.Reasons = append(res.Reasons, r)
		}
	}
	if len(promote) > 0 {
		res.OutputType = promote[0].Type
	}
	return planResult{name: name, version: version, res: res, promote: promote}
}

func (pc *planCtx) text() (planResult, error) {
	pol := pc.pol
	tc := text.Config{AllowCSV: pol.Allows(detect.TypeCSV), MaxLineBytes: policy.DefaultMaxLineBytes, MaxCells: 2_000_000}
	if pol.Text != nil {
		tc.MaxLineBytes = pol.Text.MaxLineBytes
	}
	if pol.Spreadsheet != nil {
		tc.MaxCells = pol.Spreadsheet.MaxCells
	}
	variants, types := []string{"original"}, []string{detect.TypeText, detect.TypeCSV}
	if pc.icfg != nil {
		tc.Envelope, tc.Ingest = true, *pc.icfg
		variants, types = append(variants, "envelope"), append(types, tb3.EnvelopeType)
	}
	t, err := pc.run(stepSpec{handler: sandbox.HandlerText, input: "input", inType: detect.TypeText, prefix: "s1-",
		variants: variants, outputTypes: types, config: tc})
	if err != nil || t.rejected() {
		return planResult{reject: t.reasons}, err
	}
	if pc.icfg == nil {
		return planResult{name: text.Name, version: text.Version, res: t.wr.Result, promote: t.outs}, nil
	}
	fin, err := pc.finalize("s1-envelope", "s2-", base(t.wr.Result.Verdict))
	if err != nil || fin.rejected() {
		return planResult{reject: fin.reasons}, err
	}
	return envelopeResult(text.Name, text.Version, t, fin, []tb3.Output{t.outs[0], fin.outs[0]}), nil
}

func (pc *planCtx) ooxml(inType string) (planResult, error) {
	pol := pc.pol
	if pc.icfg == nil || pol.Archive == nil || pol.OOXML == nil {
		return planResult{reject: []verdict.ReasonCode{verdict.TypeNoHandler}}, nil // OOXML only yields envelopes
	}
	oc := ooxml.Config{MaxEntries: pol.Archive.MaxEntries, MaxTotal: int64(pol.Archive.MaxTotalUncompressed),
		MaxPart: int64(pol.Archive.MaxEntryUncompressed), MaxRatio: pol.Archive.MaxRatio,
		RejectMacros:       pol.OOXML.RejectMacros != nil && *pol.OOXML.RejectMacros,
		RejectExternalRels: pol.OOXML.RejectExternalRels != nil && *pol.OOXML.RejectExternalRels,
		ExternalHyperlinks: pol.OOXML.ExternalHyperlinks, MaxCells: 2_000_000, Ingest: *pc.icfg}
	if s := pol.Spreadsheet; s != nil {
		oc.MaxCells = s.MaxCells
		oc.IncludeHidden = s.IncludeHiddenSheets != nil && *s.IncludeHiddenSheets
	}
	o, err := pc.run(stepSpec{handler: sandbox.HandlerOOXML, input: "input", inType: inType, prefix: "s1-",
		variants: []string{"envelope"}, outputTypes: []string{tb3.EnvelopeType}, config: oc})
	if err != nil || o.rejected() {
		return planResult{reject: o.reasons}, err
	}
	fin, err := pc.finalize("s1-envelope", "s2-", base(o.wr.Result.Verdict))
	if err != nil || fin.rejected() {
		return planResult{reject: fin.reasons}, err
	}
	return envelopeResult(ooxml.Name, ooxml.Version, o, fin, fin.outs), nil
}

func (pc *planCtx) pdf(size int64) (planResult, error) {
	pol := pc.pol
	ingestMode := pc.icfg != nil && pol.PDF.ExtractText != nil && *pol.PDF.ExtractText
	cfg := pdf.Config{Mode: pol.PDF.Mode, MaxPages: pol.PDF.MaxPages, MaxObjects: pol.PDF.MaxObjects,
		MaxDecompressed: int64(pol.PDF.MaxDecompressedBytes), MaxIncrementalUpdates: pol.PDF.MaxIncrementalUpdates,
		URIActions:       pol.PDF.URIActions,
		DetectHiddenText: ingestMode && pol.PDF.DetectHiddenText != nil && *pol.PDF.DetectHiddenText}
	v, err := pc.run(stepSpec{handler: sandbox.HandlerPDFValidate, input: "input", inType: detect.TypePDF, prefix: "s1-",
		variants: []string{"original"}, outputTypes: []string{detect.TypePDF}, config: cfg})
	if err != nil || v.rejected() {
		return planResult{reject: v.reasons}, err
	}
	var rep pdf.Report
	b, _ := json.Marshal(v.wr.Result.Signals["pdf_report"])
	if json.Unmarshal(b, &rep) != nil || rep.Pages < 1 || rep.Pages > cfg.MaxPages || len(rep.PageInfo) != rep.Pages {
		return planResult{reject: []verdict.ReasonCode{verdict.SbxInvalidResult}}, nil
	}

	switch {
	case ingestMode:
		t, err := pc.run(stepSpec{handler: sandbox.HandlerPDFText, input: "s1-original", inType: detect.TypePDF, prefix: "s2-",
			variants: []string{"text"}, tool: pc.p.cfg.PdftotextBin, config: map[string]int{"pages": rep.Pages}})
		if err != nil || t.rejected() {
			return planResult{reject: t.reasons}, err
		}
		e, err := pc.run(stepSpec{handler: sandbox.HandlerPDFIngest, input: "s2-text", inType: detect.TypeText, prefix: "s3-",
			variants: []string{"envelope"}, outputTypes: []string{tb3.EnvelopeType},
			config: map[string]any{"pages": rep.PageInfo, "ingest": pc.icfg}})
		if err != nil || e.rejected() {
			return planResult{reject: e.reasons}, err
		}
		b := base(v.wr.Result.Verdict)
		if e.wr.Result.Verdict == verdict.Sanitized {
			b = verdict.Sanitized
		}
		fin, err := pc.finalize("s3-envelope", "s4-", b)
		if err != nil || fin.rejected() {
			return planResult{reject: fin.reasons}, err
		}
		r := envelopeResult(pdf.Name, pdf.Version, v, fin, fin.outs)
		r.res.Signals = mergeSignals(fin.wr.Result.Signals, rep)
		return r, nil

	case cfg.Mode == "rasterize":
		return pc.rasterize(v, rep)
	}
	ver, err := pc.run(stepSpec{handler: sandbox.HandlerPDFVerify, input: "s1-original", inType: detect.TypePDF, config: cfg})
	if err != nil || ver.rejected() {
		return planResult{reject: []verdict.ReasonCode{verdict.SbxInvalidResult}}, err
	}
	res := v.wr.Result
	res.Signals = mergeSignals(nil, rep)
	return planResult{name: pdf.Name, version: pdf.Version, res: res, promote: v.outs}, nil
}

// mergeSignals adds the integrity signals (spec §8.7.3 step 4) to a signal map.
func mergeSignals(m map[string]any, rep pdf.Report) map[string]any {
	if m == nil {
		m = map[string]any{}
	}
	m["pages"], m["incremental_updates"], m["has_signature_fields"] = rep.Pages, rep.IncrementalUpdates, rep.HasSignatureFields
	m["uri_actions"], m["producer"], m["creator"], m["created"], m["modified"] = rep.URIActions, rep.Producer, rep.Creator, rep.Created, rep.Modified
	return m
}

// rasterize renders every page with pdftoppm (in the sandbox) at one DPI chosen so
// every page fits the image limits, re-encodes each page through the image CDR,
// rebuilds an image-only PDF and verifies it.
func (pc *planCtx) rasterize(v stepResult, rep pdf.Report) (planResult, error) {
	pol := pc.pol
	if pol.Image == nil {
		return planResult{reject: []verdict.ReasonCode{verdict.TypeNoHandler}}, nil
	}
	ic := imgh.ConfigFromPolicy(pol.Image)
	ic.Variants, ic.MaxLongEdge = nil, 0
	dpi := float64(pol.PDF.RasterizeDPI)
	for _, pg := range rep.PageInfo {
		area := (pg.Width / 72) * (pg.Height / 72)
		dpi = math.Min(dpi, math.Sqrt(float64(ic.MaxPixels)/area))
		dpi = math.Min(dpi, float64(ic.MaxWidth)*72/pg.Width)
		dpi = math.Min(dpi, float64(ic.MaxHeight)*72/pg.Height)
	}
	if dpi < 36 {
		return planResult{reject: []verdict.ReasonCode{verdict.PDFLimits}}, nil // pages too large to rasterize legibly
	}
	d := int(dpi)
	zf, err := pc.root.OpenFile("pages.zip", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return planResult{}, err
	}
	zw := zip.NewWriter(zf)
	for _, pg := range rep.PageInfo {
		pfx := fmt.Sprintf("r%d-", pg.Page)
		r, err := pc.run(stepSpec{handler: sandbox.HandlerPDFRender, input: "s1-original", inType: detect.TypePDF, prefix: pfx,
			variants: []string{"rendered"}, tool: pc.p.cfg.PdftoppmBin, maxW: ic.MaxWidth, maxH: ic.MaxHeight,
			config: map[string]int{"page": pg.Page, "dpi": d}})
		if err != nil || r.rejected() {
			zf.Close()
			return planResult{reject: r.reasons}, err
		}
		st, ok := imgStep(pc, pfx+"rendered", fmt.Sprintf("i%d-", pg.Page), ic)
		im, err := pc.run(st)
		if !ok || err != nil || im.rejected() {
			zf.Close()
			return planResult{reject: im.reasons}, err
		}
		o := im.outs[0]
		w, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("page-%04d", pg.Page), Method: zip.Store})
		if err == nil {
			_, err = io.Copy(w, io.NewSectionReader(o.File, 0, o.Size))
		}
		if err != nil {
			zf.Close()
			return planResult{}, err
		}
	}
	if err := zw.Close(); err != nil {
		zf.Close()
		return planResult{}, err
	}
	zf.Close()
	b, err := pc.run(stepSpec{handler: sandbox.HandlerPDFBuild, input: "pages.zip", inType: detect.TypeZIP, prefix: "b-",
		variants: []string{"original"}, outputTypes: []string{detect.TypePDF},
		config: map[string]int{"dpi": d, "pages": rep.Pages}})
	if err != nil || b.rejected() {
		return planResult{reject: b.reasons}, err
	}
	ver, err := pc.run(stepSpec{handler: sandbox.HandlerPDFVerify, input: "b-original", inType: detect.TypePDF,
		config: pdf.Config{Mode: "strict_validate", MaxPages: pol.PDF.MaxPages, MaxObjects: pol.PDF.MaxObjects,
			MaxDecompressed: int64(pol.PDF.MaxDecompressedBytes), MaxIncrementalUpdates: 0, URIActions: "reject"}})
	if err != nil || ver.rejected() {
		return planResult{reject: []verdict.ReasonCode{verdict.SbxInvalidResult}}, err
	}
	res := b.wr.Result
	res.Signals = mergeSignals(map[string]any{"rasterize_dpi": d}, rep)
	return planResult{name: pdf.Name + "_rasterize", version: pdf.Version, res: res, promote: b.outs}, nil
}

func imgStep(pc *planCtx, input, prefix string, ic imgh.Config) (stepSpec, bool) {
	return stepSpec{handler: sandbox.HandlerImage, input: input, inType: detect.TypePNG, prefix: prefix,
		variants: imgh.VariantNames(ic), config: ic, outputTypes: imgh.OutputTypes, maxW: ic.MaxWidth, maxH: ic.MaxHeight}, true
}
