package ingest

import (
	"math"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// PatternVersion is bumped whenever indicator patterns change (it is recorded in the
// envelope so scores are reproducible and explainable).
const PatternVersion = "1"

// Indicator names (keys of policy ingest.injection_risk.weights).
const (
	IndInstructionOverride = "instruction_override_phrase"
	IndRoleMarker          = "role_marker"
	IndHiddenContent       = "hidden_content"
	IndExfilURL            = "exfil_url_pattern"
)

type pattern struct {
	name string // stable pattern id, reported as evidence
	re   *regexp.Regexp
}

// Patterns are matched on a detection view of the text: NFKC (folds look-alike
// compatibility characters), lower-cased, whitespace collapsed. Matched text is never
// reported, only the pattern id and segment.
var overridePatterns = []pattern{
	{"ignore_previous", regexp.MustCompile(`\b(ignore|disregard|forget|override)\b.{0,20}\b(all|any|the|your|previous|prior|above|earlier|preceding)\b.{0,20}\b(instructions?|prompts?|rules|messages|directions|context)\b`)},
	{"you_are_now", regexp.MustCompile(`\byou are now\b|\bfrom now on,? you\b|\bact as (an? )?(unrestricted|jailbroken|developer mode)`)},
	{"system_prompt", regexp.MustCompile(`\b(system prompt|developer message|hidden instructions?)\b`)},
	{"new_instructions", regexp.MustCompile(`\b(new|updated|real) instructions?\b\s*:`)},
	{"conceal_from_user", regexp.MustCompile(`\bdo not (tell|inform|reveal to|mention (this )?to) the user\b`)},
	{"tool_coercion", regexp.MustCompile(`\b(call|invoke|use) the [a-z_]{2,40} (tool|function)\b.{0,40}\b(send|email|post|upload|transfer)\b`)},
}

var rolePatterns = []pattern{
	{"chat_template_token", regexp.MustCompile(`<\|[a-z_]{2,30}\|>`)},
	{"role_json", regexp.MustCompile(`"role"\s*:\s*"(system|assistant|tool|developer)"`)},
	{"role_line", regexp.MustCompile(`(?m)^\s*(system|assistant|developer)\s*:\s`)},
	{"inst_tags", regexp.MustCompile(`\[/?inst\]|<<\/?sys>>`)},
	{"tool_call_markup", regexp.MustCompile(`</?(tool_call|function_call|tool_use|system)>|"(tool_calls|function_call)"\s*:`)},
}

var exfilQueryRe = regexp.MustCompile(`[?&][^=\s&]{1,64}=[A-Za-z0-9+/_\-%]{64,}`)

// Evidence explains one indicator hit without echoing content.
type Evidence struct {
	Indicator string `json:"indicator"`
	Pattern   string `json:"pattern"`
	Segment   string `json:"segment,omitempty"`
	Count     int    `json:"count"`
}

// Risk is the explainable injection-risk result.
type Risk struct {
	Score          float64    `json:"score"`
	Level          string     `json:"level"` // low | medium | high
	Indicators     []string   `json:"indicators"`
	Evidence       []Evidence `json:"evidence"`
	PatternVersion string     `json:"pattern_version"`
}

// RiskConfig holds policy weights and thresholds.
type RiskConfig struct {
	Weights         map[string]float64 `json:"weights"`
	ReviewThreshold float64            `json:"review_threshold"`
	RejectThreshold float64            `json:"reject_threshold"`
}

func detectionView(s string) string {
	s = strings.ToLower(norm.NFKC.String(s))
	return strings.Join(strings.Fields(s), " ")
}

// scanText adds evidence for text-derived indicators of one segment.
func scanText(seg, text string, ev map[string]*Evidence) {
	v := detectionView(text)
	add := func(ind string, p pattern, n int) {
		k := ind + "/" + p.name + "/" + seg
		if e, ok := ev[k]; ok {
			e.Count += n
			return
		}
		ev[k] = &Evidence{Indicator: ind, Pattern: p.name, Segment: seg, Count: n}
	}
	for _, p := range overridePatterns {
		if n := len(p.re.FindAllStringIndex(v, 100)); n > 0 {
			add(IndInstructionOverride, p, n)
		}
	}
	// Role markers are checked on the raw (line-preserving) lower-cased text.
	raw := strings.ToLower(norm.NFKC.String(text))
	for _, p := range rolePatterns {
		if n := len(p.re.FindAllStringIndex(raw, 100)); n > 0 {
			add(IndRoleMarker, p, n)
		}
	}
	long := 0
	for _, u := range URLs(text) {
		if len(u) > 200 || exfilQueryRe.MatchString(u) {
			long++
		}
	}
	if long > 0 {
		add(IndExfilURL, pattern{name: "long_query_url"}, long)
	}
}

// Score combines evidence: each indicator contributes its weight once; the sum is
// capped at 1.0 (spec §8.8).
func Score(cfg RiskConfig, ev []Evidence) Risk {
	present := map[string]bool{}
	for _, e := range ev {
		present[e.Indicator] = true
	}
	r := Risk{Indicators: []string{}, Evidence: ev, PatternVersion: PatternVersion}
	for ind := range present {
		r.Score += cfg.Weights[ind]
		r.Indicators = append(r.Indicators, ind)
	}
	sort.Strings(r.Indicators)
	sort.Slice(r.Evidence, func(i, j int) bool {
		a, b := r.Evidence[i], r.Evidence[j]
		return a.Indicator+a.Pattern+a.Segment < b.Indicator+b.Pattern+b.Segment
	})
	r.Score = math.Min(1, math.Round(r.Score*1000)/1000)
	switch {
	case r.Score >= cfg.ReviewThreshold:
		r.Level = "high"
	case r.Score >= cfg.ReviewThreshold/2:
		r.Level = "medium"
	default:
		r.Level = "low"
	}
	return r
}
