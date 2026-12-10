package pdf

import (
	"bytes"
	"context"
	"io"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"github.com/ampere207/uploadguard/internal/verdict"
)

// Build writes a new PDF containing only the given canonical page images (one page
// per image, page size = image size at dpi). Used by rasterize mode: no text layer,
// no active content, no metadata survives.
func Build(images [][]byte, dpi int, out io.Writer) verdict.Result {
	if len(images) == 0 || dpi <= 0 {
		return verdict.Reject(verdict.SysInfra)
	}
	conf := model.NewStatelessConfiguration()
	conf.ValidationMode = model.ValidationStrict
	var cur []byte
	for _, img := range images {
		imp := pdfcpu.DefaultImportConfig()
		imp.Pos = types.Full
		imp.DPI = dpi
		var rs io.ReadSeeker
		if cur != nil {
			rs = bytes.NewReader(cur)
		}
		var buf bytes.Buffer
		if err := api.ImportImages(context.Background(), rs, &buf, []io.Reader{bytes.NewReader(img)}, imp, conf); err != nil {
			return verdict.Reject(verdict.PDFMalformed)
		}
		cur = buf.Bytes()
	}
	// Strip anything pdfcpu itself added (Info: Producer/dates).
	ctx, err := api.ReadContext(context.Background(), bytes.NewReader(cur), conf)
	if err != nil {
		return verdict.Reject(verdict.PDFMalformed)
	}
	ctx.Info = nil
	var b bytes.Buffer
	if err := api.WriteContext(context.Background(), ctx, &b); err != nil {
		return verdict.Reject(verdict.PDFMalformed)
	}
	if _, err := out.Write(b.Bytes()); err != nil {
		return verdict.Reject(verdict.SbxInvalidResult)
	}
	return verdict.Result{Verdict: verdict.Sanitized, Reasons: []verdict.ReasonCode{}, OutputType: "application/pdf",
		Removed: []verdict.RemovedItem{{Category: "text_layer"}, {Category: "active_content_if_any"}, {Category: "metadata"}},
		Stats:   verdict.Stats{Pages: len(images)}}
}
