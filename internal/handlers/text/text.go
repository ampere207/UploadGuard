// Package text implements the TXT/CSV/Markdown handler (spec §8.7.6): UTF-8
// validation, NFC normalization, invisible-character stripping, line and cell caps,
// CSV formula-injection neutralization, and a canonical re-serialization. It also
// produces the Ingest Envelope candidate for AI profiles.
//
// Handles untrusted input: YES. Runs only inside the sandboxed ug-worker.
package text

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Handler identity.
const (
	Name    = "text"
	Version = "1"
)

// Named defaults for limits not in the policy schema.
const (
	DefaultMaxLines = 1_000_000
	DefaultMaxCols  = 1_000
)

// Config for the text handler.
type Config struct {
	AllowCSV     bool          `json:"allow_csv"`
	MaxLineBytes int           `json:"max_line_bytes"`
	MaxCells     int           `json:"max_cells"`
	Envelope     bool          `json:"envelope"`
	Ingest       ingest.Config `json:"ingest"`
}

// Output names.
const (
	VariantOriginal = "original"
	VariantEnvelope = "envelope"
)

// formulaLead are cell prefixes that spreadsheet apps evaluate (OWASP CSV injection).
const formulaLead = "=+-@\t\r"

// Process validates and canonicalizes text. outs[0] receives the canonical text/CSV;
// if c.Envelope, outs[1] receives the envelope candidate (finalized later).
func Process(c Config, in io.ReaderAt, size int64, outs []io.Writer) (verdict.Result, []verdict.OutputMeta) {
	if c.MaxLineBytes <= 0 || c.MaxCells <= 0 || len(outs) != 1+btoi(c.Envelope) {
		return verdict.Reject(verdict.SysInfra), nil
	}
	d := detect.Detect(in, size, detect.Limits{MaxBytes: size, MaxLineBytes: c.MaxLineBytes})
	if !d.OK() {
		return verdict.Reject(d.Reasons...), nil
	}
	if d.Type != detect.TypeText {
		return verdict.Reject(verdict.TypeAmbiguous), nil
	}
	raw, err := io.ReadAll(io.NewSectionReader(in, 0, size))
	if err != nil {
		return verdict.Reject(verdict.TxtEncoding), nil
	}
	raw = bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF"))
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return verdict.Reject(verdict.TxtEncoding), nil
	}
	if bytes.Count(raw, []byte("\n")) > DefaultMaxLines {
		return verdict.Reject(verdict.TxtLimits), nil
	}

	st := ingest.Stripped{}
	norm := ingest.Normalize(string(raw), c.Ingest.StripInvisible, st)
	res := verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, Stats: verdict.Stats{Bytes: size}}
	if n := st.Total(); n > 0 {
		res.Verdict = verdict.Sanitized
		res.Reasons = append(res.Reasons, verdict.AIInvisibleUnicode)
		res.Removed = append(res.Removed, verdict.RemovedItem{Category: "invisible_unicode", Count: n})
	}

	outType := detect.TypeText
	canonical := []byte(norm)
	var records [][]string
	if c.AllowCSV {
		recs, isCSV := strictCSV(norm, c.MaxCells)
		if isCSV && recs == nil {
			return verdict.Reject(verdict.TxtLimits), nil // CSV, but over the cell budget
		}
		records = recs
	}
	formulas := 0
	if records != nil {
		outType = detect.TypeCSV
		neutral := make([][]string, len(records))
		for i, r := range records {
			neutral[i] = make([]string, len(r))
			for j, cell := range r {
				if cell != "" && strings.ContainsRune(formulaLead, rune(cell[0])) {
					cell = "'" + cell
					formulas++
				}
				neutral[i][j] = cell
			}
		}
		var b bytes.Buffer
		w := csv.NewWriter(&b)
		if err := w.WriteAll(neutral); err != nil {
			return verdict.Reject(verdict.TxtEncoding), nil
		}
		canonical = b.Bytes()
		if formulas > 0 {
			res.Verdict = verdict.Sanitized
			res.Removed = append(res.Removed, verdict.RemovedItem{Category: "csv_formula_neutralized", Count: formulas})
		}
	} else if len(canonical) > 0 && canonical[len(canonical)-1] != '\n' {
		canonical = append(canonical, '\n')
	}
	if _, err := outs[0].Write(canonical); err != nil {
		return verdict.Reject(verdict.SbxInvalidResult), nil
	}
	res.OutputType = outType
	res.Signals = map[string]any{"csv_formula_cells": formulas, "invisible_stripped": map[string]int(st)}
	metas := []verdict.OutputMeta{{Variant: VariantOriginal, Type: outType}}

	if c.Envelope {
		b := ingest.NewBuilder(c.Ingest, map[string]any{"detected_type": outType})
		b.MergeStripped(st) // canonicalization already stripped these; keep the evidence
		if records != nil {
			var tsv strings.Builder
			for _, r := range records { // original values (not neutralized): the envelope is not a spreadsheet
				tsv.WriteString(strings.Join(r, "\t"))
				tsv.WriteByte('\n')
			}
			flags := []string{}
			if formulas > 0 {
				flags = append(flags, fmt.Sprintf("formula_like_cells:%d", formulas))
			}
			b.AddText("csv", "csv", map[string]any{"rows": len(records)}, tsv.String(), flags...)
		} else {
			b.AddText("text", "text", map[string]any{}, norm)
		}
		env := b.Finish()
		raw, err := json.Marshal(env)
		if err != nil {
			return verdict.Reject(verdict.SysInfra), nil
		}
		if _, err := outs[1].Write(raw); err != nil {
			return verdict.Reject(verdict.SbxInvalidResult), nil
		}
		metas = append(metas, verdict.OutputMeta{Variant: VariantEnvelope, Type: ingest.ContentType})
	}
	return res, metas
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// strictCSV parses s as CSV only if every record has the same field count (≥ 2) and
// the parse is strict (no lazy quotes). ok=false, recs=nil → not CSV. ok=true,
// recs=nil → CSV but over the cell budget.
func strictCSV(s string, maxCells int) ([][]string, bool) {
	r := csv.NewReader(strings.NewReader(s))
	r.FieldsPerRecord = 0 // all records must match the first
	r.ReuseRecord = false
	var recs [][]string
	cells := 0
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) < 2 || len(rec) > DefaultMaxCols {
			return nil, false
		}
		if cells += len(rec); cells > maxCells {
			return nil, true
		}
		recs = append(recs, rec)
	}
	if len(recs) == 0 {
		return nil, false
	}
	return recs, true
}
