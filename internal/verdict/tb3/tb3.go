// Package tb3 validates worker output at trust boundary TB3 (spec §5.3, §8.3 step 7).
// A worker is assumed compromised: its result JSON and every output file are checked
// independently before anything is promoted. Any failure is UG-SBX-004.
//
// Handles untrusted input: YES (worker output). Only the bounded detector and
// header-only image.DecodeConfig run on output bytes.
package tb3

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	stdimage "image"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"slices"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Expectation is what the orchestrator knows independently of the worker.
type Expectation struct {
	JobID          string
	Handler        string
	OutputTypes    []string            // canonical types this handler may emit
	Outputs        map[string]*os.File // variant → output file (read side), opened by the orchestrator
	Order          []string            // variants in fd order; "original" first
	OutputMaxBytes int64               // total across all outputs
	MaxWidth       int
	MaxHeight      int
	AllowReview    bool // only the envelope finalize step may return REVIEW
}

// Output is a validated output ready for promotion.
type Output struct {
	verdict.OutputMeta
	File *os.File
}

func fail(format string, a ...any) error {
	return verdict.Errorf(verdict.SbxInvalidResult, format, a...)
}

// Validate parses and checks a worker result. On success it returns the result and
// the validated outputs (empty unless CLEAN/SANITIZED). Errors are *verdict.Error
// with UG-SBX-004.
func Validate(raw []byte, overflow bool, exp Expectation) (verdict.WorkerResult, []Output, error) {
	var wr verdict.WorkerResult
	if overflow || len(raw) > verdict.MaxWorkerResultBytes {
		return wr, nil, fail("result exceeds %d bytes", verdict.MaxWorkerResultBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wr); err != nil {
		return wr, nil, fail("result is not schema-valid JSON")
	}
	if dec.More() {
		return wr, nil, fail("trailing data after result")
	}
	if wr.JobID != exp.JobID || wr.Handler != exp.Handler || wr.HandlerVersion == "" {
		return wr, nil, fail("result identity mismatch")
	}
	r := wr.Result
	if !r.Verdict.Valid() {
		return wr, nil, fail("invalid verdict")
	}
	for _, c := range r.Reasons {
		if !c.Known() {
			return wr, nil, fail("unknown reason code")
		}
	}

	switch r.Verdict {
	case verdict.Rejected:
		if len(r.Reasons) == 0 {
			return wr, nil, fail("REJECTED without reasons")
		}
		if len(wr.Outputs) != 0 {
			return wr, nil, fail("REJECTED with outputs")
		}
		return wr, nil, nil
	case verdict.Review:
		if !exp.AllowReview {
			return wr, nil, fail("handler may not return REVIEW")
		}
	}

	// CLEAN / SANITIZED: exactly one output per expected variant, in order.
	if len(wr.Outputs) != len(exp.Order) {
		return wr, nil, fail("output count mismatch")
	}
	if len(exp.Order) > 0 && !slices.Contains(exp.OutputTypes, r.OutputType) {
		return wr, nil, fail("output type not allowed for handler")
	}
	var total int64
	outs := make([]Output, 0, len(wr.Outputs))
	for i, m := range wr.Outputs {
		if m.Variant != exp.Order[i] {
			return wr, nil, fail("unexpected variant")
		}
		f := exp.Outputs[m.Variant]
		if f == nil {
			return wr, nil, fail("no output file for variant")
		}
		// The first variant is the primary output (its type is the result's output
		// type); further variants (e.g. an envelope) must still be allowed types.
		if (i == 0 && m.Type != r.OutputType) || !slices.Contains(exp.OutputTypes, m.Type) {
			return wr, nil, fail("variant type mismatch or not allowed")
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return wr, nil, fail("output is not a regular file")
		}
		size := st.Size()
		total += size
		if size <= 0 || size != m.Size || total > exp.OutputMaxBytes {
			return wr, nil, fail("output size invalid or over cap")
		}
		sum, err := fileSHA256(f, size)
		if err != nil || sum != m.SHA256 {
			return wr, nil, fail("output hash mismatch")
		}
		d := detect.Detect(f, size, detect.Limits{MaxBytes: exp.OutputMaxBytes, MaxLineBytes: int(exp.OutputMaxBytes)})
		if !d.OK() || d.Type != detectedFamily(m.Type) {
			return wr, nil, fail("output does not re-detect as declared type")
		}
		if d.Type == detect.TypePNG || d.Type == detect.TypeJPEG {
			w, h, err := decodeConfig(f, size, d.Type)
			if err != nil || w != m.Width || h != m.Height || w <= 0 || h <= 0 ||
				(exp.MaxWidth > 0 && w > exp.MaxWidth) || (exp.MaxHeight > 0 && h > exp.MaxHeight) {
				return wr, nil, fail("output dimensions invalid")
			}
		} else if m.Width != 0 || m.Height != 0 {
			// Non-raster outputs (SVG, ZIP) are checked by a sandboxed verify step.
			return wr, nil, fail("dimensions claimed for non-raster output")
		}
		outs = append(outs, Output{OutputMeta: m, File: f})
	}
	return wr, outs, nil
}

func fileSHA256(f *os.File, size int64) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, size)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func decodeConfig(f *os.File, size int64, typ string) (int, int, error) {
	r := io.NewSectionReader(f, 0, size)
	var (
		c   stdimage.Config
		err error
	)
	switch typ {
	case detect.TypePNG:
		c, err = png.DecodeConfig(r)
	case detect.TypeJPEG:
		c, err = jpeg.DecodeConfig(r)
	default:
		return 0, 0, fmt.Errorf("no config decoder for %s", typ)
	}
	return c.Width, c.Height, err
}

// EnvelopeType is the Ingest Envelope media type (kept here to avoid an import cycle).
const EnvelopeType = "application/vnd.uploadguard.ingest+json"

// detectedFamily maps a declared output type to what the detector reports for it:
// text variants and the JSON envelope are UTF-8 text to the detector.
func detectedFamily(t string) string {
	switch t {
	case detect.TypeCSV, detect.TypeMarkdown, EnvelopeType:
		return detect.TypeText
	}
	return t
}
