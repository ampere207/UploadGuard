package tb3

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ampere207/uploadguard/internal/detect"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func setup(t *testing.T, content []byte) (*os.File, verdict.WorkerResult, Expectation) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "original")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	sum := sha256.Sum256(content)
	wr := verdict.WorkerResult{
		JobID: "job-1", Handler: "image", HandlerVersion: "1",
		Result: verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, OutputType: detect.TypePNG},
		Outputs: []verdict.OutputMeta{{Variant: "original", Type: detect.TypePNG, Size: int64(len(content)),
			SHA256: hex.EncodeToString(sum[:]), Width: 16, Height: 16}},
	}
	exp := Expectation{JobID: "job-1", Handler: "image", OutputTypes: []string{detect.TypePNG, detect.TypeJPEG},
		Outputs: map[string]*os.File{"original": f}, Order: []string{"original"}, OutputMaxBytes: 1 << 20,
		MaxWidth: 100, MaxHeight: 100}
	return f, wr, exp
}

func TestValidate(t *testing.T) {
	png := tf.PNG()
	cases := []struct {
		name    string
		content []byte
		mutate  func(*verdict.WorkerResult, *Expectation)
		raw     string // overrides the marshalled result
		ok      bool
	}{
		{name: "valid", content: png, ok: true},
		{name: "rejected with reasons", content: png, ok: true, mutate: func(w *verdict.WorkerResult, _ *Expectation) {
			w.Result = verdict.Reject(verdict.ImgCorrupt)
			w.Outputs = nil
		}},
		{name: "forged type (text claimed as png)", content: []byte("<script>alert(1)</script>")},
		{name: "hash mismatch", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) { w.Outputs[0].SHA256 = strings.Repeat("0", 64) }},
		{name: "size mismatch", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) { w.Outputs[0].Size++ }},
		{name: "over output cap", content: png, mutate: func(_ *verdict.WorkerResult, e *Expectation) { e.OutputMaxBytes = 10 }},
		{name: "dims lie", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) { w.Outputs[0].Width = 99 }},
		{name: "dims over cap", content: png, mutate: func(_ *verdict.WorkerResult, e *Expectation) { e.MaxWidth = 8 }},
		{name: "job id mismatch", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) { w.JobID = "other" }},
		{name: "disallowed output type", content: png, mutate: func(_ *verdict.WorkerResult, e *Expectation) { e.OutputTypes = []string{detect.TypeJPEG} }},
		{name: "unknown reason code", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) { w.Result.Reasons = []verdict.ReasonCode{"UG-X-999"} }},
		{name: "rejected without reasons", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) {
			w.Result = verdict.Result{Verdict: verdict.Rejected}
			w.Outputs = nil
		}},
		{name: "review not allowed", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) { w.Result.Verdict = verdict.Review }},
		{name: "missing output", content: png, mutate: func(w *verdict.WorkerResult, _ *Expectation) { w.Outputs = nil }},
		{name: "unknown field", content: png, raw: `{"job_id":"job-1","handler":"image","handler_version":"1","result":{"verdict":"CLEAN","reasons":[]},"outputs":[],"extra":1}`},
		{name: "trailing data", content: png, raw: `{"job_id":"job-1","handler":"image","handler_version":"1","result":{"verdict":"REJECTED","reasons":["UG-IMG-003"]},"outputs":[]} {}`},
		{name: "not json", content: png, raw: `garbage`},
		{name: "oversized", content: png, raw: strings.Repeat(" ", verdict.MaxWorkerResultBytes+1)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, wr, exp := setup(t, c.content)
			if c.mutate != nil {
				c.mutate(&wr, &exp)
			}
			raw := []byte(c.raw)
			if c.raw == "" {
				raw, _ = json.Marshal(wr)
			}
			_, _, err := Validate(raw, false, exp)
			if c.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
			if err != nil {
				var ve *verdict.Error
				if !asVErr(err, &ve) || ve.Code != verdict.SbxInvalidResult {
					t.Fatalf("want UG-SBX-004, got %v", err)
				}
			}
		})
	}
}

func asVErr(err error, ve **verdict.Error) bool {
	v, ok := err.(*verdict.Error)
	*ve = v
	return ok
}

func FuzzTB3(f *testing.F) {
	f.Add([]byte(`{"job_id":"job-1","handler":"image","handler_version":"1","result":{"verdict":"CLEAN","reasons":[],"output_type":"image/png"},"outputs":[{"variant":"original","type":"image/png","size":1,"sha256":"00","width":1,"height":1}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p := filepath.Join(t.TempDir(), "o")
		_ = os.WriteFile(p, []byte("x"), 0o600)
		fh, _ := os.Open(p)
		defer fh.Close()
		wr, outs, err := Validate(raw, false, Expectation{JobID: "job-1", Handler: "image",
			OutputTypes: []string{detect.TypePNG}, Outputs: map[string]*os.File{"original": fh},
			Order: []string{"original"}, OutputMaxBytes: 1 << 20})
		// The output file is not an image, so nothing may ever validate as promotable.
		if err == nil && (wr.Result.Verdict != verdict.Rejected || len(outs) != 0) {
			t.Fatalf("non-image output accepted: %+v", wr.Result)
		}
	})
}
