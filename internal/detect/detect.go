// Package detect identifies the real type of an upload from its bytes alone (spec §8.4):
// a signature table, strictly bounded structural walkers (PNG, JPEG, GIF, WebP, PDF,
// ZIP/OOXML, UTF-8 text/SVG candidate) and an ambiguity scanner.
//
// Handles untrusted input: YES. This is the only parsing allowed outside the sandbox,
// so every walker is linear, never allocates in proportion to attacker-declared
// sizes, reads at most `size` bytes (itself capped by Limits.MaxBytes) and caps every
// loop with a count limit. Filenames and declared Content-Types are never inputs.
package detect

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"github.com/ampere207/uploadguard/internal/verdict"
)

// Canonical MIME types produced by Detect.
const (
	TypeJPEG     = "image/jpeg"
	TypePNG      = "image/png"
	TypeGIF      = "image/gif"
	TypeWebP     = "image/webp"
	TypeSVG      = "image/svg+xml"
	TypePDF      = "application/pdf"
	TypeZIP      = "application/zip"
	TypeDOCX     = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	TypeXLSX     = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	TypePPTX     = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	TypeText     = "text/plain"
	TypeCSV      = "text/csv"
	TypeMarkdown = "text/markdown"
)

const (
	headSize = 4 << 10  // bytes of the head used for signatures/ambiguity
	tailSize = 64 << 10 // bytes of the tail used for ambiguity/EOCD
)

// Limits bounds detection work. Zero fields take the Default* values.
type Limits struct {
	MaxBytes      int64 // inputs larger than this are rejected with UG-SIZE-001
	MaxFrames     int   // GIF frame cap → UG-IMG-002
	MaxChunks     int   // PNG chunk cap
	MaxSegments   int   // JPEG marker-segment cap
	MaxZipEntries int   // ZIP central-directory entry cap → UG-ZIP-004
	MaxLineBytes  int   // text line-length cap → UG-TXT-001
}

// Default limits used when a Limits field is zero.
const (
	DefaultMaxBytes      = 100 << 20
	DefaultMaxFrames     = 300
	DefaultMaxChunks     = 1 << 16
	DefaultMaxSegments   = 4096
	DefaultMaxZipEntries = 10000
	DefaultMaxLineBytes  = 64 << 10
)

func (l Limits) withDefaults() Limits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultMaxBytes
	}
	if l.MaxFrames <= 0 {
		l.MaxFrames = DefaultMaxFrames
	}
	if l.MaxChunks <= 0 {
		l.MaxChunks = DefaultMaxChunks
	}
	if l.MaxSegments <= 0 {
		l.MaxSegments = DefaultMaxSegments
	}
	if l.MaxZipEntries <= 0 {
		l.MaxZipEntries = DefaultMaxZipEntries
	}
	if l.MaxLineBytes <= 0 {
		l.MaxLineBytes = DefaultMaxLineBytes
	}
	return l
}

// Result is the outcome of detection. Type may be set even when Reasons is non-empty
// (the type was recognised but the structure was rejected). A Result is acceptable
// only if OK reports true.
type Result struct {
	Type    string               `json:"detected_type,omitempty"`
	Reasons []verdict.ReasonCode `json:"reasons,omitempty"`
	// Detail is a short diagnostic (offsets/counts only, never file content).
	Detail string `json:"detail,omitempty"`
	Width  int    `json:"width,omitempty"`
	Height int    `json:"height,omitempty"`
	Frames int    `json:"frames,omitempty"`

	spans        []span // metadata regions (APPn/COM, ancillary chunks, extensions)
	spanOverflow bool
}

// OK reports whether a type was identified and its structure validated.
func (r Result) OK() bool { return r.Type != "" && len(r.Reasons) == 0 }

func (r *Result) fail(err error) {
	var ve *verdict.Error
	if errors.As(err, &ve) {
		r.Reasons = append(r.Reasons, ve.Code)
		r.Detail = ve.Msg
		return
	}
	// Unexpected I/O errors are treated as corrupt input (fail closed).
	r.Reasons = append(r.Reasons, verdict.TypeUnrecognized)
	r.Detail = "read error"
}

var (
	sigJPEG   = []byte{0xFF, 0xD8, 0xFF}
	sigPNG    = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}
	sigGIF87  = []byte("GIF87a")
	sigGIF89  = []byte("GIF89a")
	sigPDF    = []byte("%PDF-")
	sigZIPLFH = []byte("PK\x03\x04")
)

// Detect identifies and structurally validates the input. It never panics on
// malformed input; internal panics are recovered and reported as UG-TYPE-004.
func Detect(r io.ReaderAt, size int64, lim Limits) (res Result) {
	lim = lim.withDefaults()
	defer func() {
		if p := recover(); p != nil {
			res = Result{Reasons: []verdict.ReasonCode{verdict.TypeUnrecognized}, Detail: "internal detector error"}
		}
	}()
	if size > lim.MaxBytes {
		return Result{Reasons: []verdict.ReasonCode{verdict.SizeExceeded}, Detail: "input exceeds max_input_bytes"}
	}
	if size <= 0 {
		return Result{Reasons: []verdict.ReasonCode{verdict.TypeUnrecognized}, Detail: "empty input"}
	}
	head, err := readAt(r, 0, min(size, headSize))
	if err != nil {
		res.fail(err)
		return res
	}
	tailOff := max(0, size-tailSize)
	tail, err := readAt(r, tailOff, size-tailOff)
	if err != nil {
		res.fail(err)
		return res
	}

	var walk func() error
	sigLen := 0
	switch {
	case bytes.HasPrefix(head, sigPNG):
		res.Type, sigLen = TypePNG, len(sigPNG)
		walk = func() error { return walkPNG(r, size, lim, &res) }
	case bytes.HasPrefix(head, sigJPEG):
		res.Type, sigLen = TypeJPEG, len(sigJPEG)
		walk = func() error { return walkJPEG(r, size, lim, &res) }
	case bytes.HasPrefix(head, sigGIF87), bytes.HasPrefix(head, sigGIF89):
		res.Type, sigLen = TypeGIF, len(sigGIF89)
		walk = func() error { return walkGIF(r, size, lim, &res) }
	case len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP")):
		res.Type, sigLen = TypeWebP, 12
		walk = func() error { return walkWebP(r, head, size, &res) }
	case bytes.HasPrefix(head, sigPDF):
		res.Type, sigLen = TypePDF, len(sigPDF)
		walk = func() error { return walkPDF(tail) }
	case bytes.HasPrefix(head, sigZIPLFH):
		res.Type = TypeZIP
		t, err := walkZIP(r, size, tail, tailOff, lim)
		if t != "" {
			res.Type = t
		}
		if err != nil {
			res.fail(err)
			return res
		}
		if err := scanZIPHead(head); err != nil {
			res.fail(err)
		}
		return res
	default:
		t, err := walkText(r, size, head, lim)
		if err != nil {
			if t != "" {
				res.Type = t
			}
			res.fail(err)
			return res
		}
		res.Type = t
		return res
	}

	// Binary primary types: structural walk first (it rejects trailing data and records
	// the metadata spans), then the ambiguity checks.
	if err := walk(); err != nil {
		res.fail(err)
		return res
	}
	if err := containerAmbiguity(head, sigLen, tail, tailOff, size); err != nil {
		res.fail(err)
		return res
	}
	if res.Type != TypePDF {
		if err := markupInSpans(r, size, res.spans, res.spanOverflow); err != nil {
			res.fail(err)
		}
	}
	return res
}

// readAt reads exactly n bytes at off.
func readAt(r io.ReaderAt, off, n int64) ([]byte, error) {
	buf := make([]byte, n)
	k, err := r.ReadAt(buf, off)
	if int64(k) == n {
		return buf, nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return nil, err
}

// Ambiguity (spec §8.4 step 2). Short markup signatures are only meaningful where a
// parser or sniffer could read them as markup: metadata segments, not compressed
// pixel data, where they occur by chance (≈1 in 10^4 real JPEGs; ADR 0017). Container
// signatures are checked the way the other format's reader would find them.

// otherArchiveSigs are long (6-byte) signatures readers locate by scanning.
var otherArchiveSigs = [][]byte{[]byte("Rar!\x1a\x07"), []byte("7z\xbc\xaf\x27\x1c")}

// markupSigs are matched case-insensitively within metadata spans.
var markupSigs = [][]byte{
	[]byte("<script"), []byte("<html"), []byte("<!doctype html"), []byte("<svg"), []byte("<?php"),
	[]byte("<iframe"), []byte("javascript:"), []byte("<body"), []byte("<object"), []byte("<embed"),
}

// span is a metadata region [off, off+n) recorded by a structural walker.
type span struct{ off, n int64 }

// maxSpans bounds recorded metadata spans; more is itself suspicious.
const maxSpans = 4096

func (r *Result) addSpan(off, n int64) {
	if n <= 0 {
		return
	}
	if len(r.spans) >= maxSpans {
		r.spanOverflow = true
		return
	}
	r.spans = append(r.spans, span{off, n})
}

// containerAmbiguity rejects files another container reader would also accept:
// %PDF- within the first 1024 bytes (PDF readers' header search), a ZIP
// end-of-central-directory record that parses (its comment ends exactly at EOF), or
// RAR/7z signatures in the head or tail.
func containerAmbiguity(head []byte, skip int, tail []byte, tailOff, size int64) error {
	h := head[min(skip, len(head)):min(1024, len(head))]
	if bytes.Contains(h, sigPDF) {
		return verdict.Errorf(verdict.TypeAmbiguous, "PDF header within first 1024 bytes")
	}
	t := tail
	if over := int64(skip) - tailOff; over > 0 {
		t = tail[min(over, int64(len(tail))):]
	}
	for _, reg := range [][]byte{head[min(skip, len(head)):], t} {
		for _, s := range otherArchiveSigs {
			if bytes.Contains(reg, s) {
				return verdict.Errorf(verdict.TypeAmbiguous, "archive signature present")
			}
		}
	}
	for i := 0; i+4 <= len(tail); {
		k := bytes.Index(tail[i:], sigEOCD)
		if k < 0 {
			break
		}
		at := i + k
		if at+eocdLen <= len(tail) {
			comment := int64(tail[at+20]) | int64(tail[at+21])<<8
			if tailOff+int64(at)+eocdLen+comment == size {
				return verdict.Errorf(verdict.TypeAmbiguous, "parseable ZIP end-of-central-directory record")
			}
		}
		i = at + 1
	}
	return nil
}

// markupInSpans scans the walker's metadata spans for markup signatures.
func markupInSpans(r io.ReaderAt, size int64, spans []span, overflow bool) error {
	if overflow {
		return verdict.Errorf(verdict.TypeAmbiguous, "too many metadata segments")
	}
	const window = 64 << 10
	for _, sp := range spans {
		// Read in windows overlapping by the longest signature length.
		for off := sp.off; off < sp.off+sp.n; off += window - 16 {
			n := min(window, sp.off+sp.n-off, size-off)
			if n <= 0 {
				break
			}
			b, err := readAt(r, off, n)
			if err != nil {
				return verdict.Errorf(verdict.ImgCorrupt, "metadata read error")
			}
			low := bytes.ToLower(b)
			for _, s := range markupSigs {
				if bytes.Contains(low, s) {
					return verdict.Errorf(verdict.TypeAmbiguous, "markup signature in metadata")
				}
			}
			if off+n >= sp.off+sp.n {
				break
			}
		}
	}
	return nil
}

// scanZIPHead rejects ZIPs that a PDF reader would also accept (%PDF- within the first
// 1024 bytes) or that carry other container signatures in the head.
func scanZIPHead(head []byte) error {
	h := head[:min(len(head), 1024)]
	if bytes.Contains(h, sigPDF) {
		return verdict.Errorf(verdict.TypeAmbiguous, "PDF header within first 1024 bytes of ZIP")
	}
	for _, s := range otherArchiveSigs {
		if bytes.Contains(head, s) {
			return verdict.Errorf(verdict.TypeAmbiguous, "secondary container signature in ZIP head")
		}
	}
	return nil
}

// DeclaredMatches reports whether a client-declared Content-Type is consistent with
// the detected type. Parameters (e.g. "; charset=utf-8") and case are ignored, and
// text/plain, text/csv and text/markdown are one family: the detector reports all
// UTF-8 text as text/plain (ADR 0001). The declared type is still never used to
// decide the type, only to report or reject mismatches.
func DeclaredMatches(declared, detected string) bool {
	mt := strings.ToLower(strings.TrimSpace(declared))
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = strings.TrimSpace(mt[:i])
	}
	if mt == detected {
		return true
	}
	if detected == TypeText {
		switch mt {
		case TypeText, TypeCSV, TypeMarkdown, "text/x-markdown":
			return true
		}
	}
	return false
}
