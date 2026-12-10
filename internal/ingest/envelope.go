package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ampere207/uploadguard/internal/verdict"
)

// Envelope identity.
const (
	Schema      = "uploadguard.ingest/v1"
	Trust       = "untrusted_user_content"
	ContentType = "application/vnd.uploadguard.ingest+json"
	maxSegBytes = 64 << 10 // segments are chunked for consumers
)

// Segment is one piece of extracted text with provenance.
type Segment struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"` // page | sheet_range | text | body | header | footer | notes | csv | archive_entry
	Locator map[string]any `json:"locator"`
	Text    string         `json:"text"`
	Flags   []string       `json:"flags,omitempty"`
}

// Removed describes content excluded from the envelope.
type Removed struct {
	Category         string         `json:"category"`
	Count            int            `json:"count,omitempty"`
	CodepointClasses []string       `json:"codepoint_classes,omitempty"`
	Locator          map[string]any `json:"locator,omitempty"`
	Name             string         `json:"name,omitempty"`
	State            string         `json:"state,omitempty"`
}

// Signals are envelope-level signals.
type Signals struct {
	InjectionRisk Risk `json:"injection_risk"`
	ExternalURLs  int  `json:"external_urls"`
	RawHTML       int  `json:"raw_html,omitempty"`
}

// Envelope is the AI Ingest Envelope (spec §8.8).
type Envelope struct {
	Schema        string         `json:"schema"`
	FileID        string         `json:"file_id"`
	TenantID      string         `json:"tenant_id"`
	InputSHA256   string         `json:"input_sha256"`
	PolicyVersion int            `json:"policy_version"`
	Trust         string         `json:"trust"`
	Verdict       string         `json:"verdict"`
	Source        map[string]any `json:"source"`
	Segments      []Segment      `json:"segments"`
	Removed       []Removed      `json:"removed"`
	Signals       Signals        `json:"signals"`
}

// Config controls normalization and scoring.
type Config struct {
	StripInvisible bool       `json:"strip_invisible"`
	DefangImages   bool       `json:"defang_images"`
	Risk           RiskConfig `json:"risk"`
}

// Builder accumulates segments and removals for one file.
type Builder struct {
	cfg      Config
	env      Envelope
	stripped Stripped
	defanged int
	rawHTML  int
	urls     int
	hidden   bool
	ev       map[string]*Evidence
}

// NewBuilder starts an envelope for a source description (detected_type, pages, …).
func NewBuilder(cfg Config, source map[string]any) *Builder {
	return &Builder{cfg: cfg, stripped: Stripped{}, ev: map[string]*Evidence{},
		env: Envelope{Schema: Schema, Trust: Trust, Source: source, Segments: []Segment{}, Removed: []Removed{}}}
}

// AddText normalizes text and adds it as one or more segments (chunked at line
// boundaries above 64 KiB; ids get a ".N" suffix).
func (b *Builder) AddText(id, kind string, locator map[string]any, text string, flags ...string) {
	text = Normalize(text, b.cfg.StripInvisible, b.stripped)
	if b.cfg.DefangImages {
		var d, h int
		text, d, h = Defang(text)
		b.defanged += d
		b.rawHTML += h
		if d > 0 {
			flags = append(flags, fmt.Sprintf("external_images_defanged:%d", d))
		}
		if h > 0 {
			flags = append(flags, "raw_html_present")
		}
	}
	b.urls += len(URLs(text))
	chunks := chunk(text, maxSegBytes)
	for i, c := range chunks {
		sid := id
		if len(chunks) > 1 {
			sid = fmt.Sprintf("%s.%d", id, i+1)
		}
		scanText(sid, c, b.ev)
		b.env.Segments = append(b.env.Segments, Segment{ID: sid, Kind: kind, Locator: locator, Text: c, Flags: flags})
	}
}

func chunk(s string, n int) []string {
	if len(s) <= n {
		return []string{s}
	}
	var out []string
	for len(s) > n {
		cut := strings.LastIndexByte(s[:n], '\n')
		if cut <= 0 {
			cut = n
			for cut > 0 && !utf8.RuneStart(s[cut]) {
				cut--
			}
		}
		out = append(out, s[:cut])
		s = s[cut:]
	}
	return append(out, s)
}

// MergeStripped records invisible code points that were stripped before the text
// reached the builder (e.g. by a handler's canonicalization), so they still count as
// removed content and as evidence.
func (b *Builder) MergeStripped(st Stripped) {
	for k, n := range st {
		b.stripped[k] += n
	}
}

// AddRemoved records excluded content. hidden marks it as hidden content (a risk
// indicator).
func (b *Builder) AddRemoved(r Removed, hidden bool) {
	b.env.Removed = append(b.env.Removed, r)
	if hidden {
		b.hidden = true
	}
}

// Finish computes removals for invisible Unicode and defanged images and the risk
// score. The verdict and identity fields are set later (Finalize).
func (b *Builder) Finish() Envelope {
	if n := b.stripped.Total(); n > 0 {
		b.env.Removed = append(b.env.Removed, Removed{Category: "invisible_unicode", Count: n, CodepointClasses: b.stripped.Classes()})
		if b.stripped.Suspicious() {
			b.hidden = true
		}
	}
	if b.defanged > 0 {
		b.env.Removed = append(b.env.Removed, Removed{Category: "external_image_link", Count: b.defanged})
	}
	ev := make([]Evidence, 0, len(b.ev)+1)
	for _, e := range b.ev {
		ev = append(ev, *e)
	}
	if b.hidden {
		ev = append(ev, Evidence{Indicator: IndHiddenContent, Pattern: "content_removed", Count: 1})
	}
	if b.defanged > 0 {
		ev = append(ev, Evidence{Indicator: IndExfilURL, Pattern: "markdown_external_image", Count: b.defanged})
	}
	b.env.Signals = Signals{InjectionRisk: Score(b.cfg.Risk, ev), ExternalURLs: b.urls, RawHTML: b.rawHTML}
	return b.env
}

// Reasons returns informational reason codes for the content: invisible Unicode
// removed (UG-AI-001) and hidden content detected (UG-AI-002).
func (e Envelope) Reasons() []verdict.ReasonCode {
	var rs []verdict.ReasonCode
	hidden := false
	for _, r := range e.Removed {
		if r.Category == "invisible_unicode" {
			rs = append(rs, verdict.AIInvisibleUnicode)
		}
	}
	for _, ind := range e.Signals.InjectionRisk.Indicators {
		if ind == IndHiddenContent {
			hidden = true
		}
	}
	if hidden {
		rs = append(rs, verdict.AIHiddenContent)
	}
	return rs
}

// Identity is filled in by the finalize step from trusted orchestrator data.
type Identity struct {
	FileID        string `json:"file_id"`
	TenantID      string `json:"tenant_id"`
	InputSHA256   string `json:"input_sha256"`
	PolicyVersion int    `json:"policy_version"`
}

var (
	segIDRe   = regexp.MustCompile(`^[A-Za-z0-9:_.!$ \-]{1,160}$`)
	allowKind = []string{"page", "sheet_range", "text", "body", "header", "footer", "notes", "csv", "archive_entry"}
)

// Finalize re-validates a candidate envelope from an earlier (untrusted) step:
// strict schema, no invisible code points or external images left in any text,
// trust label, and an independently recomputed text-based risk score (the reported
// score can only be raised, never lowered). It then applies the policy thresholds,
// fills identity, and returns the canonical envelope and the verdict.
func Finalize(raw []byte, base verdict.Verdict, id Identity, cfg Config) ([]byte, verdict.Result, error) {
	var e Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, verdict.Result{}, fmt.Errorf("envelope schema: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, verdict.Result{}, errors.New("trailing data after envelope")
	}
	if e.Schema != Schema || e.Trust != Trust || e.Segments == nil {
		return nil, verdict.Result{}, errors.New("envelope identity fields invalid")
	}
	ev := map[string]*Evidence{}
	seen := map[string]bool{}
	for _, s := range e.Segments {
		if !segIDRe.MatchString(s.ID) || seen[s.ID] || !contains(allowKind, s.Kind) || !utf8.ValidString(s.Text) {
			return nil, verdict.Result{}, errors.New("invalid segment")
		}
		seen[s.ID] = true
		for _, r := range s.Text {
			if classify(r) != "" && cfg.StripInvisible {
				return nil, verdict.Result{}, errors.New("invisible code point left in segment text")
			}
		}
		if cfg.DefangImages {
			if _, n, _ := Defang(s.Text); n > 0 {
				return nil, verdict.Result{}, errors.New("external image left in segment text")
			}
		}
		scanText(s.ID, s.Text, ev)
	}
	// Recompute text indicators; keep the reported non-text evidence (hidden content).
	var evs []Evidence
	for _, x := range ev {
		evs = append(evs, *x)
	}
	for _, x := range e.Signals.InjectionRisk.Evidence {
		if x.Indicator == IndHiddenContent || x.Pattern == "markdown_external_image" {
			evs = append(evs, x)
		}
	}
	recomputed := Score(cfg.Risk, evs)
	if recomputed.Score < e.Signals.InjectionRisk.Score {
		recomputed.Score = e.Signals.InjectionRisk.Score
		recomputed.Level = e.Signals.InjectionRisk.Level
	}
	e.Signals.InjectionRisk = recomputed

	res := verdict.Result{Verdict: base, Reasons: e.Reasons(), OutputType: ContentType,
		Signals: map[string]any{"injection_risk_score": recomputed.Score, "injection_risk_level": recomputed.Level}}
	if len(e.Removed) > 0 && res.Verdict == verdict.Clean {
		res.Verdict = verdict.Sanitized
	}
	for _, r := range e.Removed { // explainability: envelope removals surface in the verdict
		res.Removed = append(res.Removed, verdict.RemovedItem{Category: r.Category, Count: max(r.Count, 1)})
	}
	switch {
	case recomputed.Score >= cfg.Risk.RejectThreshold:
		return nil, verdict.Reject(verdict.AIInjectionRisk), nil
	case recomputed.Score >= cfg.Risk.ReviewThreshold:
		res.Verdict = verdict.Review
		res.Reasons = append(res.Reasons, verdict.AIInjectionRisk)
	}
	if res.Reasons == nil {
		res.Reasons = []verdict.ReasonCode{}
	}
	e.FileID, e.TenantID, e.InputSHA256, e.PolicyVersion = id.FileID, id.TenantID, id.InputSHA256, id.PolicyVersion
	e.Verdict = string(res.Verdict)
	sort.SliceStable(e.Removed, func(i, j int) bool { return e.Removed[i].Category < e.Removed[j].Category })
	out, err := json.Marshal(e)
	if err != nil {
		return nil, verdict.Result{}, err
	}
	return append(out, '\n'), res, nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
