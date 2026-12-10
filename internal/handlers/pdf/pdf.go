// Package pdf implements PDF handling (spec §8.7.3): strict pdfcpu validation with no
// repair, an object-graph walk (names already #xx-normalized by the parser) against
// the active/embedded-content reject list, integrity signals, metadata stripping on
// rewrite, hidden-text analysis for AI ingestion (render mode 3/7, off-page, near-zero
// size, with an OCR-layer heuristic), and the image-only rebuild for rasterize mode.
//
// Handles untrusted input: YES. Runs only inside the sandboxed ug-worker; pdfcpu's
// config directory must be disabled before confinement (DisableConfigDir).
package pdf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/filter"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Handler identity.
const (
	Name    = "pdf"
	Version = "1"
)

// DisableConfigDir stops pdfcpu from creating ~/.config/pdfcpu (fonts, certs) on any
// code path. The worker calls it before confinement; configurations used here are
// also stateless (model.NewStatelessConfiguration), so nothing touches the disk.
func DisableConfigDir() { model.ConfigPath = "disable" }

// Config for PDF processing.
type Config struct {
	Mode                  string `json:"mode"` // strict_validate | rasterize
	MaxPages              int    `json:"max_pages"`
	MaxObjects            int    `json:"max_objects"`
	MaxDecompressed       int64  `json:"max_decompressed_bytes"`
	MaxIncrementalUpdates int    `json:"max_incremental_updates"`
	URIActions            string `json:"uri_actions"` // allow | flag | reject
	DetectHiddenText      bool   `json:"detect_hidden_text"`
	Verify                bool   `json:"verify"` // input is our own output: must be clean and metadata-free
}

// PageInfo is per-page analysis (reported in signals; used by later steps).
type PageInfo struct {
	Page     int            `json:"page"`
	Width    float64        `json:"width_pt"`
	Height   float64        `json:"height_pt"`
	Hidden   map[string]int `json:"hidden,omitempty"`
	OCRLayer bool           `json:"ocr_layer,omitempty"`
	Withheld bool           `json:"withheld,omitempty"` // content could not be analyzed: text withheld
}

// Report holds integrity signals and page analysis.
type Report struct {
	Pages              int        `json:"pages"`
	IncrementalUpdates int        `json:"incremental_updates"`
	HasSignatureFields bool       `json:"has_signature_fields"`
	URIActions         int        `json:"uri_actions"`
	Producer           string     `json:"producer,omitempty"`
	Creator            string     `json:"creator,omitempty"`
	Created            string     `json:"created,omitempty"`
	Modified           string     `json:"modified,omitempty"`
	PageInfo           []PageInfo `json:"page_info"`
}

func reject(c verdict.ReasonCode) (verdict.Result, *Report) { return verdict.Reject(c), nil }

// Active-content keys and action types (spec §8.7.3 step 3).
var (
	activeKeys    = map[string]verdict.ReasonCode{"JavaScript": verdict.PDFActiveContent, "JS": verdict.PDFActiveContent, "OpenAction": verdict.PDFActiveContent, "AA": verdict.PDFActiveContent, "EmbeddedFiles": verdict.PDFEmbedded, "EmbeddedFile": verdict.PDFEmbedded, "RichMediaContent": verdict.PDFEmbedded, "RichMediaSettings": verdict.PDFEmbedded, "XFA": verdict.PDFEmbedded, "EF": verdict.PDFEmbedded}
	activeActions = map[string]bool{"JavaScript": true, "Launch": true, "SubmitForm": true, "ImportData": true, "GoToR": true, "GoToE": true, "Rendition": true, "Movie": true, "Sound": true, "Hide": true, "SetOCGState": false}
	embedSubtypes = map[string]bool{"FileAttachment": true, "RichMedia": true, "Movie": true, "Sound": true, "Screen": true, "3D": true}
)

type walker struct {
	c        Config
	nodes    int
	uri      int
	sigField bool
	code     verdict.ReasonCode
	strip    bool
	stripped int
}

const maxWalkNodes = 20_000_000

// walk visits a direct object tree. Indirect references are not followed here: every
// object in the xref table is walked on its own, so the whole graph is covered.
func (w *walker) walk(o types.Object, depth int) {
	if w.code != "" || depth > 64 {
		if depth > 64 && w.code == "" {
			w.code = verdict.PDFLimits
		}
		return
	}
	if w.nodes++; w.nodes > maxWalkNodes {
		w.code = verdict.PDFLimits
		return
	}
	switch v := o.(type) {
	case types.Dict:
		w.dict(v, depth)
	case types.StreamDict:
		w.dict(v.Dict, depth)
	case *types.StreamDict:
		w.dict(v.Dict, depth)
	case types.Array:
		for _, e := range v {
			w.walk(e, depth+1)
		}
	}
}

func nameOf(o types.Object) string {
	if n, ok := o.(types.Name); ok {
		return string(n)
	}
	return ""
}

func (w *walker) dict(d types.Dict, depth int) {
	if w.strip {
		for _, k := range []string{"Metadata", "PieceInfo"} {
			if _, ok := d[k]; ok {
				delete(d, k)
				w.stripped++
			}
		}
	}
	if !(w.c.Mode == "rasterize" && !w.c.Verify) { // rasterize discards everything but pixels
		for k := range d {
			if code, bad := activeKeys[k]; bad {
				w.code = code
				return
			}
		}
		if s := nameOf(d["S"]); s != "" {
			if activeActions[s] {
				w.code = verdict.PDFActiveContent
				return
			}
			if s == "URI" {
				w.uri++
				if w.c.URIActions == "reject" || w.c.Verify && w.c.URIActions != "allow" {
					w.code = verdict.PDFActiveContent
					return
				}
			}
		}
		if st := nameOf(d["Subtype"]); embedSubtypes[st] {
			w.code = verdict.PDFEmbedded
			return
		}
	}
	if nameOf(d["FT"]) == "Sig" {
		w.sigField = true
	}
	for _, v := range d {
		w.walk(v, depth+1)
	}
}

func text(ctx *model.Context, d types.Dict, key string) string {
	o, ok := d[key]
	if !ok {
		return ""
	}
	o, err := ctx.Dereference(o)
	if err != nil || o == nil {
		return ""
	}
	s, err := model.Text(o)
	if err != nil {
		return ""
	}
	s = ingest.Normalize(s, true, ingest.Stripped{})
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Process validates in and writes the rewritten PDF to out: metadata stripped, and
// (DetectHiddenText) hidden text removed from content streams. In Verify mode it
// writes nothing and only checks.
func Process(c Config, in io.ReaderAt, size int64, out io.Writer) (verdict.Result, *Report) {
	if c.MaxPages <= 0 || c.MaxObjects <= 0 || c.MaxDecompressed <= 0 || c.MaxIncrementalUpdates < 0 {
		return reject(verdict.SysInfra)
	}
	raw := make([]byte, size)
	if n, _ := in.ReadAt(raw, 0); int64(n) != size {
		return reject(verdict.PDFMalformed)
	}
	if !bytes.HasPrefix(raw, []byte("%PDF-")) {
		return reject(verdict.TypeAmbiguous)
	}
	updates := max(0, bytes.Count(raw, []byte("startxref"))-1)
	if updates > c.MaxIncrementalUpdates {
		return reject(verdict.PDFLimits)
	}

	conf := model.NewStatelessConfiguration()
	conf.ValidationMode = model.ValidationStrict
	conf.DecodeAllStreams = true
	conf.ValidateLinks = false
	conf.Limits.MaxInputBytes = size
	conf.Limits.MaxDecodeBytes = min(c.MaxDecompressed, 256<<20)
	conf.Limits.MaxObjectCount = c.MaxObjects
	// Parse first (strict, every stream decoded under the budget), walk the raw graph,
	// and only then run pdfcpu's validation: validation may reject or prune constructs
	// (e.g. empty name trees) that must still produce a specific reason code.
	ctx, err := api.ReadContext(context.Background(), bytes.NewReader(raw), conf)
	if err != nil {
		return readError(err, raw)
	}
	if ctx.Encrypt != nil || ctx.E != nil {
		return reject(verdict.PDFEncrypted)
	}
	if len(ctx.Table) > c.MaxObjects {
		return reject(verdict.PDFLimits)
	}
	var decoded int64
	for _, e := range ctx.Table {
		if e == nil || e.Free {
			continue
		}
		if sd, ok := e.Object.(types.StreamDict); ok {
			decoded += int64(len(sd.Content))
		}
	}
	if decoded > c.MaxDecompressed {
		return reject(verdict.PDFStreamBudget)
	}

	rep := &Report{IncrementalUpdates: updates}
	hadInfo := ctx.Info != nil
	if hadInfo {
		if info, err := ctx.DereferenceDict(*ctx.Info); err == nil && info != nil {
			rep.Producer, rep.Creator = text(ctx, info, "Producer"), text(ctx, info, "Creator")
			rep.Created, rep.Modified = text(ctx, info, "CreationDate"), text(ctx, info, "ModDate")
		}
	}

	w := &walker{c: c, strip: !c.Verify}
	nums := make([]int, 0, len(ctx.Table))
	for n := range ctx.Table {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for _, n := range nums {
		e := ctx.Table[n]
		if e == nil || e.Free || e.Object == nil {
			continue
		}
		w.walk(e.Object, 0)
		if w.code != "" {
			return reject(w.code)
		}
	}
	rep.URIActions, rep.HasSignatureFields = w.uri, w.sigField

	if err := api.ValidateContext(context.Background(), ctx); err != nil {
		return readError(err, raw)
	}
	if len(ctx.ValidationReport().Notices()) > 0 {
		return reject(verdict.PDFMalformed) // pdfcpu tolerated or repaired something: no repair
	}
	if ctx.PageCount < 1 || ctx.PageCount > c.MaxPages {
		return reject(verdict.PDFLimits)
	}
	rep.Pages = ctx.PageCount

	if c.Verify {
		if !ownInfo(ctx) || w.stripped > 0 || updates > 0 {
			return reject(verdict.SbxInvalidResult)
		}
		if _, err := pageBoxes(ctx, rep); err != nil {
			return reject(verdict.PDFMalformed)
		}
		return verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}}, rep
	}

	boxes, err := pageBoxes(ctx, rep)
	if err != nil {
		return reject(verdict.PDFMalformed)
	}
	if c.DetectHiddenText {
		if err := removeHidden(ctx, rep, boxes); err != nil {
			return reject(verdict.PDFMalformed)
		}
	}
	ctx.Info = nil
	var buf bytes.Buffer
	if err := api.WriteContext(context.Background(), ctx, &buf); err != nil {
		return reject(verdict.PDFMalformed)
	}
	if _, err := out.Write(buf.Bytes()); err != nil {
		return reject(verdict.SbxInvalidResult)
	}
	res := verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, OutputType: "application/pdf",
		Stats: verdict.Stats{Pages: rep.Pages, Bytes: size}}
	if hadInfo || w.stripped > 0 {
		res.Verdict = verdict.Sanitized
		res.Removed = append(res.Removed, verdict.RemovedItem{Category: "metadata", Count: btoi(hadInfo) + w.stripped})
	}
	if updates > 0 {
		res.Verdict = verdict.Sanitized
		res.Removed = append(res.Removed, verdict.RemovedItem{Category: "incremental_updates", Count: updates})
	}
	return res, rep
}

func readError(err error, raw []byte) (verdict.Result, *Report) {
	switch {
	case errors.Is(err, filter.ErrDecodeLimitExceeded) || strings.Contains(err.Error(), "decode limit"):
		return reject(verdict.PDFStreamBudget)
	case bytes.Contains(raw, []byte("/Encrypt")):
		return reject(verdict.PDFEncrypted)
	case strings.Contains(strings.ToLower(err.Error()), "limit"):
		return reject(verdict.PDFLimits)
	}
	return reject(verdict.PDFMalformed)
}

// ownInfo reports whether the Info dictionary is absent or exactly what pdfcpu's
// writer adds (its Producer string and write timestamps) — no user metadata.
func ownInfo(ctx *model.Context) bool {
	if ctx.Info == nil {
		return true
	}
	d, err := ctx.DereferenceDict(*ctx.Info)
	if err != nil {
		return false
	}
	for k := range d {
		if k != "Producer" && k != "CreationDate" && k != "ModDate" {
			return false
		}
	}
	p, _ := model.Text(d["Producer"])
	return strings.HasPrefix(p, "pdfcpu ")
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func pageBoxes(ctx *model.Context, rep *Report) ([]Box, error) {
	boxes := make([]Box, 0, ctx.PageCount)
	for i := 1; i <= ctx.PageCount; i++ {
		_, _, inh, err := ctx.PageDict(context.Background(), i, false)
		if err != nil || inh == nil {
			return nil, fmt.Errorf("page %d: %w", i, err)
		}
		r := inh.MediaBox
		if inh.CropBox != nil {
			r = inh.CropBox
		}
		if r == nil || r.Width() <= 0 || r.Height() <= 0 {
			return nil, fmt.Errorf("page %d: no page box", i)
		}
		boxes = append(boxes, Box{r.LL.X, r.LL.Y, r.UR.X, r.UR.Y})
		rep.PageInfo = append(rep.PageInfo, PageInfo{Page: i, Width: r.Width(), Height: r.Height()})
	}
	return boxes, nil
}
