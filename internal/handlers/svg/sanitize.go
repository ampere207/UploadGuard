// Package svg implements SVG handling (spec §8.7.2): an allowlist sanitizer that
// rebuilds the document from scratch with a canonical writer, an independent
// validator for its output, and the configuration for rasterization via resvg.
//
// Handles untrusted input: YES. Runs only inside the sandboxed ug-worker. Parsing is
// bounded by byte, token, depth, attribute and text caps; any DOCTYPE/ENTITY
// directive is rejected (invariant 12).
package svg

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Handler identity.
const (
	Name    = "svg"
	Version = "1"
	NS      = "http://www.w3.org/2000/svg"
	xlinkNS = "http://www.w3.org/1999/xlink"
)

// Structural caps not exposed in policy (named package defaults).
const (
	DefaultMaxAttrs       = 64
	DefaultMaxAttrValue   = 4 << 10
	DefaultMaxPathData    = 256 << 10
	DefaultMaxTextBytes   = 64 << 10
	DefaultMaxUseElements = 256
)

// Config comes from the policy's svg block.
type Config struct {
	Mode       string `json:"mode"` // rasterize | sanitize
	RasterSize int    `json:"raster_size"`
	MaxBytes   int64  `json:"max_bytes"`
	MaxDepth   int    `json:"max_depth"`
	MaxTokens  int    `json:"max_tokens"`
}

// Validate rejects unusable configs.
func (c Config) Validate() error {
	if c.MaxBytes <= 0 || c.MaxDepth <= 0 || c.MaxTokens <= 0 || c.RasterSize <= 0 {
		return errors.New("svg config: limits must be positive")
	}
	if c.Mode != "rasterize" && c.Mode != "sanitize" {
		return errors.New("svg config: bad mode")
	}
	return nil
}

// allowedElements maps element → element-specific attributes (beyond globalAttrs).
var allowedElements = map[string][]string{
	"svg":            {"width", "height", "viewBox", "preserveAspectRatio", "version"},
	"g":              nil,
	"defs":           nil,
	"title":          nil,
	"desc":           nil,
	"symbol":         {"viewBox", "preserveAspectRatio"},
	"path":           {"d", "pathLength"},
	"rect":           {"x", "y", "width", "height", "rx", "ry"},
	"circle":         {"cx", "cy", "r"},
	"ellipse":        {"cx", "cy", "rx", "ry"},
	"line":           {"x1", "y1", "x2", "y2"},
	"polyline":       {"points"},
	"polygon":        {"points"},
	"linearGradient": {"x1", "y1", "x2", "y2", "gradientUnits", "gradientTransform", "spreadMethod"},
	"radialGradient": {"cx", "cy", "r", "fx", "fy", "gradientUnits", "gradientTransform", "spreadMethod"},
	"stop":           {"offset", "stop-color", "stop-opacity"},
	"clipPath":       {"clipPathUnits"},
	"mask":           {"x", "y", "width", "height", "maskUnits", "maskContentUnits"},
	"use":            {"x", "y", "width", "height", "href"},
}

var globalAttrs = []string{
	"id", "class", "transform", "style", "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
	"stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset",
	"stroke-miterlimit", "opacity", "clip-path", "clip-rule", "mask", "display", "visibility", "color",
}

// allowedCSS lists style-attribute properties that survive.
var allowedCSS = []string{
	"fill", "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-opacity", "stroke-linecap",
	"stroke-linejoin", "stroke-dasharray", "stroke-dashoffset", "stroke-miterlimit", "opacity",
	"display", "visibility", "color", "stop-color", "stop-opacity", "clip-rule",
}

// textElements may carry character data.
var textElements = []string{"title", "desc"}

var (
	idRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$`)
	classRe    = regexp.MustCompile(`^[A-Za-z0-9_\- ]{0,256}$`)
	urlRefRe   = regexp.MustCompile(`^url\(#([A-Za-z_][A-Za-z0-9_.\-]{0,127})\)$`)
	cssValueRe = regexp.MustCompile(`^[#A-Za-z0-9.,%()\s+\-]{1,256}$`)
	plainRe    = regexp.MustCompile(`^[A-Za-z0-9#.,%()\s+\-:;_]*$`)
	cssPropRe  = regexp.MustCompile(`^[a-z\-]{1,32}$`)
)

type attr struct{ name, value string }

type node struct {
	name     string
	attrs    []attr
	children []*node
	text     string // title/desc only
}

// sanitizer holds per-run state.
type sanitizer struct {
	c       Config
	tokens  int
	text    int
	uses    int
	removed map[string]int
	ids     map[string]*node
}

func (s *sanitizer) drop(cat string) { s.removed[cat]++ }

func reject(c verdict.ReasonCode) (verdict.Result, error) {
	return verdict.Reject(c), nil
}

// Sanitize parses in, rebuilds an allowlisted SVG and writes it to out. A REJECTED
// result means nothing was written. The error return is reserved for output write
// failures.
func Sanitize(c Config, in io.ReaderAt, size int64, out io.Writer) (verdict.Result, error) {
	if err := c.Validate(); err != nil {
		return reject(verdict.SysInfra)
	}
	if size <= 0 || size > c.MaxBytes {
		return reject(verdict.SVGLimits)
	}
	s := &sanitizer{c: c, removed: map[string]int{}, ids: map[string]*node{}}
	root, code := s.parse(io.NewSectionReader(in, 0, size))
	if code != "" {
		return reject(code)
	}
	s.resolveUses(root)
	var b bytes.Buffer
	writeNode(&b, root, true)
	b.WriteByte('\n')
	if _, err := out.Write(b.Bytes()); err != nil {
		return verdict.Reject(verdict.SbxInvalidResult), err
	}
	res := verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, OutputType: detect.TypeSVG,
		Stats: verdict.Stats{Bytes: size}}
	if len(s.removed) > 0 {
		res.Verdict = verdict.Sanitized
		res.Reasons = []verdict.ReasonCode{verdict.SVGContentRemoved}
		cats := make([]string, 0, len(s.removed))
		for k := range s.removed {
			cats = append(cats, k)
		}
		sort.Strings(cats)
		for _, k := range cats {
			res.Removed = append(res.Removed, verdict.RemovedItem{Category: k, Count: s.removed[k]})
		}
	}
	return res, nil
}

// parse builds the allowlisted tree. It returns a reason code on rejection.
func (s *sanitizer) parse(r io.Reader) (*node, verdict.ReasonCode) {
	dec := xml.NewDecoder(r)
	dec.Strict = true
	dec.CharsetReader = nil // non-UTF-8 encodings are rejected by the decoder
	var (
		root    *node
		stack   []*node // nil entries mark a dropped subtree
		depth   int
		started bool
		ended   bool
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, verdict.SVGMalformed
		}
		if s.tokens++; s.tokens > s.c.MaxTokens {
			return nil, verdict.SVGLimits
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, verdict.SVGDTD // <!DOCTYPE …>, <!ENTITY …>, anything else
		case xml.ProcInst:
			if t.Target != "xml" || started || s.tokens != 1 || !validXMLDecl(t.Inst) {
				return nil, verdict.SVGMalformed
			}
		case xml.Comment:
			if started && !ended {
				s.drop("comment")
			}
		case xml.StartElement:
			if ended {
				return nil, verdict.SVGMalformed // second root
			}
			if depth++; depth > s.c.MaxDepth {
				return nil, verdict.SVGLimits
			}
			if len(t.Attr) > DefaultMaxAttrs {
				return nil, verdict.SVGLimits
			}
			for _, a := range t.Attr {
				lim := DefaultMaxAttrValue
				if a.Name.Local == "d" || a.Name.Local == "points" {
					lim = DefaultMaxPathData
				}
				if len(a.Value) > lim {
					return nil, verdict.SVGLimits
				}
			}
			if !started {
				started = true
				if t.Name.Space != NS || t.Name.Local != "svg" {
					return nil, verdict.SVGMalformed
				}
			}
			parentDropped := len(stack) > 0 && stack[len(stack)-1] == nil
			_, ok := allowedElements[t.Name.Local]
			if parentDropped || t.Name.Space != NS || !ok {
				if !parentDropped {
					s.drop(elementCategory(t.Name))
				}
				stack = append(stack, nil)
				continue
			}
			if t.Name.Local == "use" {
				if s.uses++; s.uses > DefaultMaxUseElements {
					return nil, verdict.SVGLimits
				}
			}
			n := &node{name: t.Name.Local, attrs: s.filterAttrs(t.Name.Local, t.Attr)}
			if len(stack) == 0 {
				root = n
			} else {
				p := stack[len(stack)-1]
				p.children = append(p.children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			depth--
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				ended = true
			}
		case xml.CharData:
			if len(stack) == 0 {
				if len(bytes.TrimSpace(t)) != 0 {
					return nil, verdict.SVGMalformed // text outside the root
				}
				continue
			}
			cur := stack[len(stack)-1]
			if cur == nil {
				continue
			}
			if slices.Contains(textElements, cur.name) {
				if s.text += len(t); s.text > DefaultMaxTextBytes {
					return nil, verdict.SVGLimits
				}
				cur.text += string(t)
			} else if len(bytes.TrimSpace(t)) != 0 {
				s.drop("text")
			}
		}
	}
	if root == nil || !ended {
		return nil, verdict.SVGMalformed
	}
	return root, ""
}

func validXMLDecl(inst []byte) bool {
	v := strings.ToLower(string(inst))
	if !strings.Contains(v, `version="1.0"`) && !strings.Contains(v, `version='1.0'`) {
		return false
	}
	if i := strings.Index(v, "encoding"); i >= 0 {
		rest := v[i:]
		return strings.Contains(rest, `"utf-8"`) || strings.Contains(rest, `'utf-8'`)
	}
	return true
}

func elementCategory(n xml.Name) string {
	switch n.Local {
	case "script", "foreignObject", "style", "image", "a", "iframe", "feImage", "text":
		return n.Local
	case "animate", "animateTransform", "animateMotion", "set", "animateColor":
		return "animation"
	}
	return "unknown_element"
}

// filterAttrs keeps allowlisted, namespace-free attributes with safe values.
func (s *sanitizer) filterAttrs(el string, in []xml.Attr) []attr {
	var out []attr
	seen := map[string]bool{}
	for _, a := range in {
		name := a.Name.Local
		switch {
		case a.Name.Space == "xmlns" || (a.Name.Space == "" && name == "xmlns"):
			continue // namespace declarations: the writer emits a fixed one
		case a.Name.Space == xlinkNS && name == "href" && el == "use":
			// xlink:href is normalised to href below
		case a.Name.Space != "":
			s.drop("namespaced_attribute")
			continue
		}
		if strings.HasPrefix(strings.ToLower(name), "on") {
			s.drop("event_handler")
			continue
		}
		if !slices.Contains(globalAttrs, name) && !slices.Contains(allowedElements[el], name) {
			s.drop("attribute")
			continue
		}
		if seen[name] {
			continue
		}
		v, ok := s.cleanValue(el, name, a.Value)
		if !ok {
			continue
		}
		seen[name] = true
		out = append(out, attr{name, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// cleanValue validates one attribute value; ok=false drops it (and records why).
func (s *sanitizer) cleanValue(el, name, v string) (string, bool) {
	v = strings.TrimSpace(v)
	lv := strings.ToLower(v)
	if strings.ContainsAny(v, "<>\\\"'`&") || strings.Contains(lv, "javascript:") ||
		strings.Contains(lv, "data:") || strings.Contains(lv, "expression") || strings.Contains(lv, "@import") {
		s.drop("unsafe_value")
		return "", false
	}
	switch name {
	case "id":
		if !idRe.MatchString(v) {
			s.drop("unsafe_value")
			return "", false
		}
	case "class":
		if !classRe.MatchString(v) {
			s.drop("unsafe_value")
			return "", false
		}
	case "href":
		if el != "use" || !strings.HasPrefix(v, "#") || !idRe.MatchString(v[1:]) {
			s.drop("href")
			return "", false
		}
	case "style":
		out := s.cleanStyle(v)
		if out == "" {
			return "", false
		}
		return out, true
	default:
		if strings.Contains(lv, "url(") && !urlRefRe.MatchString(v) {
			s.drop("external_reference")
			return "", false
		}
		if !strings.Contains(lv, "url(") && !plainRe.MatchString(v) {
			s.drop("unsafe_value")
			return "", false
		}
	}
	return v, true
}

// cleanStyle keeps allowlisted declarations with strict values, canonically joined.
func (s *sanitizer) cleanStyle(v string) string {
	var out []string
	for _, decl := range strings.Split(v, ";") {
		decl = strings.TrimSpace(decl)
		if decl == "" {
			continue
		}
		p, val, ok := strings.Cut(decl, ":")
		p, val = strings.ToLower(strings.TrimSpace(p)), strings.TrimSpace(val)
		if !ok || !cssPropRe.MatchString(p) || !slices.Contains(allowedCSS, p) {
			s.drop("style_declaration")
			continue
		}
		lv := strings.ToLower(val)
		if strings.Contains(lv, "url(") {
			if !urlRefRe.MatchString(val) {
				s.drop("external_reference")
				continue
			}
		} else if !cssValueRe.MatchString(val) || strings.Contains(lv, "expression") {
			s.drop("style_declaration")
			continue
		}
		out = append(out, p+":"+val)
	}
	return strings.Join(out, ";")
}

// resolveUses keeps a use href only if it names a kept element whose subtree has no
// <use> (no reference chains, so no exponential "use bombs").
func (s *sanitizer) resolveUses(root *node) {
	hasUse := map[*node]bool{}
	var index func(n *node) bool
	index = func(n *node) bool {
		found := n.name == "use"
		for _, a := range n.attrs {
			if a.name == "id" {
				s.ids[a.value] = n
			}
		}
		for _, c := range n.children {
			if index(c) {
				found = true
			}
		}
		hasUse[n] = found
		return found
	}
	index(root)
	var fix func(n *node)
	fix = func(n *node) {
		if n.name == "use" {
			kept := n.attrs[:0]
			for _, a := range n.attrs {
				if a.name == "href" {
					t, ok := s.ids[a.value[1:]]
					if !ok || hasUse[t] {
						s.drop("href")
						continue
					}
				}
				kept = append(kept, a)
			}
			n.attrs = kept
		}
		for _, c := range n.children {
			fix(c)
		}
	}
	fix(root)
}

// writeNode is the canonical serializer: fixed namespace on the root, attributes in
// sorted order, escaped values and text, self-closing empty elements.
func writeNode(b *bytes.Buffer, n *node, root bool) {
	b.WriteByte('<')
	b.WriteString(n.name)
	if root {
		b.WriteString(` xmlns="` + NS + `"`)
	}
	for _, a := range n.attrs {
		b.WriteByte(' ')
		b.WriteString(a.name)
		b.WriteString(`="`)
		_ = xml.EscapeText(b, []byte(a.value))
		b.WriteByte('"')
	}
	if len(n.children) == 0 && n.text == "" {
		b.WriteString("/>")
		return
	}
	b.WriteByte('>')
	if n.text != "" {
		_ = xml.EscapeText(b, []byte(n.text))
	}
	for _, c := range n.children {
		writeNode(b, c, false)
	}
	b.WriteString("</" + n.name + ">")
}
