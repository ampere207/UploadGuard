// Package ingest builds the AI Ingest Envelope (spec §8.8): normalized UTF-8 text
// segments with provenance, invisible and control Unicode stripped, external markdown
// images defanged, hidden-content reports, and an explainable heuristic
// injection-risk score. The envelope is always labelled untrusted user content; it
// is a set of signals, not a safety guarantee (ADR-12).
//
// Handles untrusted input: YES. Runs only inside the sandboxed ug-worker. All text is
// bounded by the caller's byte budgets; regular expressions are RE2 (linear time).
package ingest

import (
	"regexp"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Codepoint classes reported in removed[].codepoint_classes.
const (
	ClassZeroWidth = "zero_width"
	ClassBidi      = "bidi_control"
	ClassTagBlock  = "tag_block"
	ClassFormat    = "other_format"
	ClassPrivate   = "private_use"
	ClassControl   = "control"
)

// classify returns the invisible class of r, or "" if r is kept.
func classify(r rune) string {
	switch {
	case r == '\n' || r == '\t':
		return ""
	case r >= 0x200B && r <= 0x200D, r == 0x2060, r == 0xFEFF:
		return ClassZeroWidth
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return ClassBidi
	case r >= 0xE0000 && r <= 0xE007F:
		return ClassTagBlock
	case unicode.Is(unicode.Co, r):
		return ClassPrivate
	case unicode.Is(unicode.Cf, r):
		return ClassFormat
	case unicode.IsControl(r): // C0/C1 except \n \t (\r is normalised away)
		return ClassControl
	}
	return ""
}

// Stripped counts removed code points by class.
type Stripped map[string]int

// Total returns the number of removed code points.
func (s Stripped) Total() int {
	n := 0
	for _, v := range s {
		n += v
	}
	return n
}

// Classes returns the classes present, sorted.
func (s Stripped) Classes() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Suspicious reports whether classes that are a hiding technique (Tag block, bidi
// controls) were present. Zero-width joiners alone are common in legitimate text.
func (s Stripped) Suspicious() bool { return s[ClassTagBlock] > 0 || s[ClassBidi] > 0 }

// Normalize converts CRLF/CR to LF, applies NFC, and (if strip) removes invisible,
// format, private-use and control code points, counting them into st.
func Normalize(text string, strip bool, st Stripped) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = norm.NFC.String(text)
	if !strip {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if c := classify(r); c != "" {
			st[c]++
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

var (
	// ![alt](http(s)://… "title") and reference-style ![alt][ref] … [ref]: http…
	mdImageRe   = regexp.MustCompile(`!\[[^\]\n]{0,1000}\]\(\s*<?(?i:https?:|//)[^)\n]*\)`)
	mdRefImgRe  = regexp.MustCompile(`(?m)^\s{0,3}\[[^\]\n]{1,256}\]:\s*<?(?i:https?:|//)\S*`)
	htmlImgRe   = regexp.MustCompile(`(?i)<img\b[^>\n]*>`)
	rawHTMLRe   = regexp.MustCompile(`(?i)</?(script|iframe|object|embed|style|form|input|img|svg|link|meta)\b`)
	urlRe       = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'()\]]+`)
	defangedTag = "[external image removed]"
)

// Defang replaces external markdown/HTML images with a marker (they are an
// exfiltration channel when echoed by an LLM) and returns the count. Raw HTML is
// counted for flagging but left as inert text.
func Defang(text string) (string, int, int) {
	n := 0
	repl := func(string) string { n++; return defangedTag }
	text = mdImageRe.ReplaceAllStringFunc(text, repl)
	text = mdRefImgRe.ReplaceAllStringFunc(text, repl)
	text = htmlImgRe.ReplaceAllStringFunc(text, repl)
	return text, n, len(rawHTMLRe.FindAllStringIndex(text, 1000))
}

// URLs returns the external URLs in text (bounded).
func URLs(text string) []string { return urlRe.FindAllString(text, 10000) }
