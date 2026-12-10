// Package archive implements the ZIP handler (spec §8.7.4): strict structural
// validation (single EOCD, central directory vs. sequential local-header walk, names,
// entry types, encryption), decompression into memory-bounded buffers with actual-byte
// and ratio caps, per-entry type detection and child CDR, and a canonical re-pack.
// Nothing is ever extracted to disk.
//
// Handles untrusted input: YES. Runs only inside the sandboxed ug-worker.
package archive

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ampere207/uploadguard/internal/detect"
	imgh "github.com/ampere207/uploadguard/internal/handlers/image"
	texth "github.com/ampere207/uploadguard/internal/handlers/text"
	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Handler identity.
const (
	Name    = "zip"
	Version = "1"
)

// Canonical form written by the re-packer and enforced by Verify.
const (
	canonicalDate = 0x21 // 1980-01-01
	canonicalTime = 0
)

// Config combines the policy's archive block with what child handlers need.
type Config struct {
	MaxDepth     int            `json:"max_depth"`
	MaxEntries   int            `json:"max_entries"`
	MaxTotal     int64          `json:"max_total_uncompressed"`
	MaxEntry     int64          `json:"max_entry_uncompressed"`
	MaxRatio     int            `json:"max_ratio"`
	Mode         string         `json:"mode"` // strict | drop_disallowed
	AllowedTypes []string       `json:"allowed_types"`
	Image        *imgh.Config   `json:"image,omitempty"`
	Text         *texth.Config  `json:"text,omitempty"`   // canonicalize text entries (ai_ingest)
	Ingest       *ingest.Config `json:"ingest,omitempty"` // build a combined envelope
}

// Validate rejects unusable configs.
func (c Config) Validate() error {
	if c.MaxDepth <= 0 || c.MaxEntries <= 0 || c.MaxTotal <= 0 || c.MaxEntry <= 0 || c.MaxRatio <= 0 {
		return errors.New("archive config: limits must be positive")
	}
	if c.Mode != "strict" && c.Mode != "drop_disallowed" {
		return errors.New("archive config: bad mode")
	}
	return nil
}

var archiveTypes = []string{detect.TypeZIP, detect.TypeDOCX, detect.TypeXLSX, detect.TypePPTX}

func codeOf(err error) verdict.ReasonCode {
	var ve *verdict.Error
	if errors.As(err, &ve) {
		return ve.Code
	}
	return verdict.ZipHeaderMismatch
}

type kept struct {
	name string
	data []byte
}

// Process validates the archive and writes a canonical re-pack to out.
func Process(c Config, in io.ReaderAt, size int64, out io.Writer) verdict.Result {
	return ProcessWithEnvelope(c, in, size, out, nil)
}

// ProcessWithEnvelope also writes a combined Ingest Envelope candidate to env (text
// entries become archive_entry segments) when env is non-nil and c.Ingest is set.
func ProcessWithEnvelope(c Config, in io.ReaderAt, size int64, out, env io.Writer) verdict.Result {
	if err := c.Validate(); err != nil {
		return verdict.Reject(verdict.SysInfra)
	}
	d := detect.Detect(in, size, detect.Limits{MaxBytes: size, MaxZipEntries: c.MaxEntries})
	if !d.OK() {
		return verdict.Reject(d.Reasons...)
	}
	if d.Type != detect.TypeZIP {
		return verdict.Reject(verdict.TypeAmbiguous)
	}
	entries, _, err := parseZIP(in, size, c.MaxEntries)
	if err != nil {
		return verdict.Reject(codeOf(err))
	}
	// Names, types and methods for every entry before any decompression.
	seen := map[string]bool{}
	for _, e := range entries {
		for _, check := range []func(*entry) error{checkName, checkType, checkMethod} {
			if err := check(e); err != nil {
				return verdict.Reject(codeOf(err))
			}
		}
		k := strings.ToLower(strings.TrimSuffix(e.name, "/"))
		if seen[k] {
			return verdict.Reject(verdict.ZipUnsafeName) // case-insensitive collision
		}
		seen[k] = true
	}

	removed := map[string]int{}
	var eb *ingest.Builder
	if env != nil && c.Ingest != nil {
		eb = ingest.NewBuilder(*c.Ingest, map[string]any{"detected_type": detect.TypeZIP})
	}
	var dropCodes []verdict.ReasonCode
	var keep []kept
	var total, totalC int64
	childSanitized := false
	for _, e := range entries {
		if strings.HasSuffix(e.name, "/") {
			continue // directories are implied by file names
		}
		data, err := inflate(in, e, min(c.MaxEntry, c.MaxTotal-total))
		if err != nil {
			return verdict.Reject(codeOf(err))
		}
		total += int64(len(data))
		totalC += e.csize
		if total > c.MaxTotal || total > int64(c.MaxRatio)*max(totalC, 1) {
			return verdict.Reject(verdict.ZipBomb)
		}

		out, code, cat, res := c.child(data)
		if code != "" {
			if c.Mode == "strict" || code == verdict.ZipDepth {
				return verdict.Reject(code)
			}
			removed[cat]++
			dropCodes = append(dropCodes, code)
			continue
		}
		if res.Verdict == verdict.Sanitized {
			childSanitized = true
			for _, r := range res.Removed {
				removed[r.Category]++
			}
		}
		keep = append(keep, kept{name: canonicalName(e.name, res.OutputType), data: out})
		if eb != nil && (res.OutputType == detect.TypeText || res.OutputType == detect.TypeCSV) {
			if st, ok := res.Signals["invisible_stripped"].(map[string]int); ok {
				eb.MergeStripped(st)
			}
			name := ingest.Normalize(e.name, true, ingest.Stripped{})
			eb.AddText(fmt.Sprintf("entry%d", len(keep)), "archive_entry", map[string]any{"entry": name}, string(out))
		}
	}
	if len(keep) == 0 {
		if len(dropCodes) == 0 {
			dropCodes = []verdict.ReasonCode{verdict.ZipHeaderMismatch}
		}
		return verdict.Reject(slices.Compact(dropCodes)...)
	}
	dedupeNames(keep)
	if err := writeCanonical(out, keep); err != nil {
		return verdict.Reject(verdict.SbxInvalidResult)
	}
	if eb != nil {
		for cat, n := range removed {
			eb.AddRemoved(ingest.Removed{Category: cat, Count: n}, false)
		}
		raw, err := json.Marshal(eb.Finish())
		if err != nil {
			return verdict.Reject(verdict.SysInfra)
		}
		if _, err := env.Write(raw); err != nil {
			return verdict.Reject(verdict.SbxInvalidResult)
		}
	}
	res := verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, OutputType: detect.TypeZIP,
		Stats: verdict.Stats{Entries: len(keep), Bytes: size}}
	if len(removed) > 0 || childSanitized {
		res.Verdict = verdict.Sanitized
		cats := make([]string, 0, len(removed))
		for k := range removed {
			cats = append(cats, k)
		}
		sort.Strings(cats)
		for _, k := range cats {
			res.Removed = append(res.Removed, verdict.RemovedItem{Category: k, Count: removed[k]})
		}
	}
	return res
}

// child detects and processes one entry. A non-empty code means the entry is not
// usable (cat names the removal category in drop_disallowed mode).
func (c Config) child(data []byte) ([]byte, verdict.ReasonCode, string, verdict.Result) {
	d := detect.Detect(bytes.NewReader(data), int64(len(data)), detect.Limits{MaxBytes: c.MaxEntry})
	if d.Type != "" && slices.Contains(archiveTypes, d.Type) && c.MaxDepth <= 1 {
		return nil, verdict.ZipDepth, "nested_archive", verdict.Result{}
	}
	if !d.OK() {
		return nil, d.Reasons[0], "invalid_entry", verdict.Result{}
	}
	if !slices.Contains(c.AllowedTypes, d.Type) && !(d.Type == detect.TypeText && slices.ContainsFunc(
		[]string{detect.TypeText, detect.TypeCSV, detect.TypeMarkdown}, func(t string) bool { return slices.Contains(c.AllowedTypes, t) })) {
		return nil, verdict.TypeNotAllowed, "disallowed_type", verdict.Result{}
	}
	if d.Type == detect.TypeText && c.Text != nil {
		tc := *c.Text
		tc.Envelope = false
		var buf bytes.Buffer
		res, _ := texth.Process(tc, bytes.NewReader(data), int64(len(data)), []io.Writer{&buf})
		if res.Verdict == verdict.Rejected {
			return nil, res.Reasons[0], "invalid_entry", verdict.Result{}
		}
		return buf.Bytes(), "", "", res
	}
	if !slices.Contains(imgh.Types, d.Type) || c.Image == nil {
		return nil, verdict.TypeNoHandler, "unsupported_type", verdict.Result{}
	}
	ic := *c.Image
	ic.Variants = nil // one canonical output per entry
	var buf bytes.Buffer
	res, _ := imgh.Process(ic, bytes.NewReader(data), int64(len(data)), d.Type, []imgh.Output{{Variant: "original", W: &buf}})
	if res.Verdict == verdict.Rejected {
		return nil, res.Reasons[0], "invalid_entry", verdict.Result{}
	}
	return buf.Bytes(), "", "", res
}

// inflate decompresses one entry, counting actual bytes (declared sizes are hints),
// verifying CRC and that the compressed stream ends exactly at csize.
func inflate(r io.ReaderAt, e *entry, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, zerr(verdict.ZipBomb, "total size budget exhausted")
	}
	br := bufio.NewReader(io.NewSectionReader(r, e.dataOffset, e.csize))
	var src io.Reader = br
	if e.method == methodFlate {
		fr := flate.NewReader(br)
		defer fr.Close()
		src = fr
	}
	var buf bytes.Buffer
	h := crc32.NewIEEE()
	n, err := io.Copy(io.MultiWriter(&buf, h), io.LimitReader(src, limit+1))
	if n > limit {
		return nil, zerr(verdict.ZipBomb, "entry exceeds size budget")
	}
	if err != nil {
		return nil, zerr(verdict.ZipHeaderMismatch, "corrupt compressed data")
	}
	if n != e.usize || h.Sum32() != e.crc {
		return nil, zerr(verdict.ZipHeaderMismatch, "size or CRC mismatch")
	}
	if _, err := br.ReadByte(); err != io.EOF {
		return nil, zerr(verdict.ZipHeaderMismatch, "trailing data inside entry")
	}
	return buf.Bytes(), nil
}

var extFor = map[string]string{detect.TypePNG: ".png", detect.TypeJPEG: ".jpg", detect.TypeText: ".txt", detect.TypeCSV: ".csv"}

// canonicalName keeps the validated directory path and base name, replacing the
// extension with the canonical output's.
func canonicalName(name, outType string) string {
	ext := extFor[outType]
	base := strings.TrimSuffix(name, path.Ext(name))
	return base + ext
}

func dedupeNames(ks []kept) {
	used := map[string]bool{}
	for i := range ks {
		n := ks[i].name
		ext := path.Ext(n)
		stem := strings.TrimSuffix(n, ext)
		for j := 2; used[strings.ToLower(n)]; j++ {
			n = stem + "-" + strconv.Itoa(j) + ext
		}
		used[strings.ToLower(n)] = true
		ks[i].name = n
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].name < ks[j].name })
}

// writeCanonical writes a fresh archive: Deflate, fixed timestamps, no extra fields,
// no comments, sorted names.
func writeCanonical(w io.Writer, ks []kept) error {
	zw := zip.NewWriter(w)
	for _, k := range ks {
		fh := &zip.FileHeader{Name: k.name, Method: zip.Deflate}
		//lint:ignore SA1019 legacy fields avoid the extended-timestamp extra field.
		fh.ModifiedDate, fh.ModifiedTime = canonicalDate, canonicalTime
		fw, err := zw.CreateHeader(fh)
		if err != nil {
			return err
		}
		if _, err := fw.Write(k.data); err != nil {
			return err
		}
	}
	return zw.Close()
}

// Verify checks that b is a canonical archive as written by Process: structurally
// valid, Deflate-only, fixed timestamps, no extra fields or comments, canonical sorted
// names, and every entry a valid allowed canonical image.
func Verify(c Config, in io.ReaderAt, size int64) error {
	entries, comment, err := parseZIP(in, size, c.MaxEntries)
	if err != nil {
		return err
	}
	if comment != 0 || len(entries) == 0 {
		return errors.New("archive comment or empty archive")
	}
	prev := ""
	var total int64
	for _, e := range entries {
		for _, check := range []func(*entry) error{checkName, checkType, checkMethod} {
			if err := check(e); err != nil {
				return err
			}
		}
		if e.method != methodFlate || e.modDate != canonicalDate || e.modTime != canonicalTime ||
			e.cdExtra != 0 || e.lhExtra != 0 || e.cdComment != 0 || strings.HasSuffix(e.name, "/") {
			return errors.New("entry is not in canonical form")
		}
		if e.name <= prev {
			return errors.New("entries not sorted or duplicated")
		}
		prev = e.name
		data, err := inflate(in, e, c.MaxEntry)
		if err != nil {
			return err
		}
		if total += int64(len(data)); total > c.MaxTotal {
			return errors.New("total size over budget")
		}
		d := detect.Detect(bytes.NewReader(data), int64(len(data)), detect.Limits{MaxBytes: c.MaxEntry, MaxLineBytes: int(c.MaxEntry)})
		ext := path.Ext(e.name)
		switch {
		case d.OK() && d.Type == detect.TypeText && c.Text != nil && (ext == ".txt" || ext == ".csv"):
		case d.OK() && extFor[d.Type] != "" && ext == extFor[d.Type] && slices.Contains(c.AllowedTypes, d.Type):
		default:
			return errors.New("entry is not a canonical allowed image or text")
		}
	}
	return nil
}
