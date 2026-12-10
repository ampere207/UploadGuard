package pdf

import (
	"bytes"
	"errors"
	"math"
	"strconv"
)

// Content-stream bounds.
const (
	maxTokensPerStream = 2_000_000
	maxGStateDepth     = 64
	maxFormDepth       = 8
	ocrCoverage        = 0.8 // image area / page area for an OCR-layer page
)

var errUnanalyzable = errors.New("content stream cannot be analyzed")

type tokKind int

const (
	tNum tokKind = iota
	tName
	tStr
	tArr // whole array [ … ] as one operand
	tDict
	tOp
)

type token struct {
	kind       tokKind
	start, end int
	num        float64
	text       string // names and operators
}

func isWS(c byte) bool { return c == 0 || c == 9 || c == 10 || c == 12 || c == 13 || c == 32 }
func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

// lexer tokenizes a content stream. Arrays and dictionaries are returned as single
// operand tokens (their extent), which is all the interpreter needs.
type lexer struct {
	b   []byte
	pos int
	n   int
}

func (l *lexer) skipWS() {
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		if c == '%' {
			for l.pos < len(l.b) && l.b[l.pos] != '\n' && l.b[l.pos] != '\r' {
				l.pos++
			}
			continue
		}
		if !isWS(c) {
			return
		}
		l.pos++
	}
}

func (l *lexer) skipString() error {
	depth := 0
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		l.pos++
		switch c {
		case '\\':
			l.pos++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return nil
			}
		}
	}
	return errUnanalyzable
}

// skipComposite skips a balanced [ … ] or << … >> including nested strings.
func (l *lexer) skipComposite() error {
	depth := 0
	for l.pos < len(l.b) {
		if l.n++; l.n > maxTokensPerStream {
			return errUnanalyzable
		}
		c := l.b[l.pos]
		switch {
		case c == '(':
			if err := l.skipString(); err != nil {
				return err
			}
			continue
		case c == '[' || (c == '<' && l.pos+1 < len(l.b) && l.b[l.pos+1] == '<'):
			depth++
			if c == '<' {
				l.pos++
			}
		case c == ']' || (c == '>' && l.pos+1 < len(l.b) && l.b[l.pos+1] == '>'):
			depth--
			if c == '>' {
				l.pos++
			}
		case c == '%':
			l.skipWS()
			continue
		}
		l.pos++
		if depth == 0 {
			return nil
		}
		if depth > 64 {
			return errUnanalyzable
		}
	}
	return errUnanalyzable
}

func (l *lexer) next() (token, bool, error) {
	l.skipWS()
	if l.pos >= len(l.b) {
		return token{}, false, nil
	}
	if l.n++; l.n > maxTokensPerStream {
		return token{}, false, errUnanalyzable
	}
	start := l.pos
	c := l.b[l.pos]
	switch {
	case c == '(':
		err := l.skipString()
		return token{kind: tStr, start: start, end: l.pos}, true, err
	case c == '<' && l.pos+1 < len(l.b) && l.b[l.pos+1] == '<':
		err := l.skipComposite()
		return token{kind: tDict, start: start, end: l.pos}, true, err
	case c == '<':
		i := bytes.IndexByte(l.b[l.pos:], '>')
		if i < 0 {
			return token{}, false, errUnanalyzable
		}
		l.pos += i + 1
		return token{kind: tStr, start: start, end: l.pos}, true, nil
	case c == '[':
		err := l.skipComposite()
		return token{kind: tArr, start: start, end: l.pos}, true, err
	case c == '/':
		l.pos++
		for l.pos < len(l.b) && !isWS(l.b[l.pos]) && !isDelim(l.b[l.pos]) {
			l.pos++
		}
		return token{kind: tName, start: start, end: l.pos, text: string(l.b[start+1 : l.pos])}, true, nil
	case c == ']' || c == '>' || c == ')' || c == '{' || c == '}':
		return token{}, false, errUnanalyzable
	}
	for l.pos < len(l.b) && !isWS(l.b[l.pos]) && !isDelim(l.b[l.pos]) {
		l.pos++
	}
	word := string(l.b[start:l.pos])
	if f, err := strconv.ParseFloat(word, 64); err == nil && (word[0] == '-' || word[0] == '+' || word[0] == '.' || (word[0] >= '0' && word[0] <= '9')) {
		return token{kind: tNum, start: start, end: l.pos, num: f}, true, nil
	}
	return token{kind: tOp, start: start, end: l.pos, text: word}, true, nil
}

// skipInlineImage moves past BI … ID <binary> EI.
func (l *lexer) skipInlineImage() error {
	for {
		t, ok, err := l.next()
		if err != nil || !ok {
			return errUnanalyzable
		}
		if t.kind == tOp && t.text == "ID" {
			break
		}
	}
	l.pos++ // single whitespace after ID
	for i := l.pos; i+2 < len(l.b); i++ {
		if isWS(l.b[i]) && l.b[i+1] == 'E' && l.b[i+2] == 'I' && (i+3 == len(l.b) || isWS(l.b[i+3]) || isDelim(l.b[i+3])) {
			l.pos = i + 3
			return nil
		}
	}
	return errUnanalyzable
}

type matrix [6]float64

var identity = matrix{1, 0, 0, 1, 0, 0}

func (m matrix) mul(n matrix) matrix {
	return matrix{
		m[0]*n[0] + m[1]*n[2], m[0]*n[1] + m[1]*n[3],
		m[2]*n[0] + m[3]*n[2], m[2]*n[1] + m[3]*n[3],
		m[4]*n[0] + m[5]*n[2] + n[4], m[4]*n[1] + m[5]*n[3] + n[5],
	}
}

func (m matrix) apply(x, y float64) (float64, float64) {
	return x*m[0] + y*m[2] + m[4], x*m[1] + y*m[3] + m[5]
}

// Box is a page rectangle in default user space.
type Box struct{ X0, Y0, X1, Y1 float64 }

func (b Box) area() float64 { return math.Max(0, b.X1-b.X0) * math.Max(0, b.Y1-b.Y0) }

// Hidden-text reasons.
const (
	ReasonRenderMode = "render_mode"
	ReasonOffPage    = "off_page"
	ReasonTinyFont   = "tiny_font"
)

type hiddenRun struct {
	reason     string
	start, end int
}

// streamEdits are byte ranges to delete from one content stream.
type streamEdits struct{ runs []hiddenRun }

type gstate struct {
	ctm      matrix
	tr       int
	fontSize float64
	tl       float64
}

// resources resolves XObjects by name for the stream being interpreted.
type resources interface {
	xobject(name string) (kind string, content []byte, mtx matrix, res resources, key int, ok bool)
}

// pageAnalysis accumulates results for one page.
type pageAnalysis struct {
	box      Box
	imgCover float64              // largest image coverage of the page
	edits    map[int]*streamEdits // key: 0 = page content, else form object number
	formSeen map[int]bool
}

// interpret runs one content stream (page or form) under ctm.
func (pa *pageAnalysis) interpret(b []byte, key int, ctm matrix, res resources, depth int) error {
	if depth > maxFormDepth {
		return errUnanalyzable
	}
	if pa.edits[key] == nil {
		pa.edits[key] = &streamEdits{}
	}
	ed := pa.edits[key]
	l := &lexer{b: b}
	gs := gstate{ctm: ctm}
	var stack []gstate
	tm, tlm := identity, identity
	var ops []token
	opStart := -1
	show := func(start, end int) {
		trm := tm.mul(gs.ctm)
		x, y := trm.apply(0, 0)
		scale := math.Hypot(trm[2], trm[3])
		switch {
		case gs.tr == 3 || gs.tr == 7:
			ed.runs = append(ed.runs, hiddenRun{ReasonRenderMode, start, end})
		case x < pa.box.X0-2 || x > pa.box.X1+2 || y < pa.box.Y0-2 || y > pa.box.Y1+2:
			ed.runs = append(ed.runs, hiddenRun{ReasonOffPage, start, end})
		case gs.fontSize*scale < 1.0:
			ed.runs = append(ed.runs, hiddenRun{ReasonTinyFont, start, end})
		}
	}
	nums := func(n int) ([]float64, bool) {
		if len(ops) < n {
			return nil, false
		}
		out := make([]float64, n)
		for i, t := range ops[len(ops)-n:] {
			if t.kind != tNum {
				return nil, false
			}
			out[i] = t.num
		}
		return out, true
	}
	nextLine := func() {
		tlm = matrix{1, 0, 0, 1, 0, -gs.tl}.mul(tlm)
		tm = tlm
	}
	for {
		t, ok, err := l.next()
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		if t.kind != tOp {
			if opStart < 0 {
				opStart = t.start
			}
			ops = append(ops, t)
			continue
		}
		start := t.start
		if opStart >= 0 {
			start = opStart
		}
		switch t.text {
		case "q":
			if len(stack) >= maxGStateDepth {
				return errUnanalyzable
			}
			stack = append(stack, gs)
		case "Q":
			if len(stack) > 0 {
				gs, stack = stack[len(stack)-1], stack[:len(stack)-1]
			}
		case "cm":
			if v, ok := nums(6); ok {
				gs.ctm = matrix{v[0], v[1], v[2], v[3], v[4], v[5]}.mul(gs.ctm)
			}
		case "BT":
			tm, tlm = identity, identity
		case "Tf":
			if v, ok := nums(1); ok {
				gs.fontSize = math.Abs(v[0])
			}
		case "Tr":
			if v, ok := nums(1); ok {
				gs.tr = int(v[0])
			}
		case "TL":
			if v, ok := nums(1); ok {
				gs.tl = v[0]
			}
		case "Td", "TD":
			if v, ok := nums(2); ok {
				if t.text == "TD" {
					gs.tl = -v[1]
				}
				tlm = matrix{1, 0, 0, 1, v[0], v[1]}.mul(tlm)
				tm = tlm
			}
		case "Tm":
			if v, ok := nums(6); ok {
				tlm = matrix{v[0], v[1], v[2], v[3], v[4], v[5]}
				tm = tlm
			}
		case "T*":
			nextLine()
		case "Tj", "TJ":
			show(start, t.end)
		case "'", "\"":
			nextLine()
			show(start, t.end)
		case "BI":
			if err := l.skipInlineImage(); err != nil {
				return err
			}
			pa.cover(gs.ctm)
		case "Do":
			if len(ops) > 0 && ops[len(ops)-1].kind == tName && res != nil {
				kind, content, mtx, fres, fkey, ok := res.xobject(ops[len(ops)-1].text)
				switch {
				case ok && kind == "Image":
					pa.cover(gs.ctm)
				case ok && kind == "Form" && !pa.formSeen[fkey]:
					pa.formSeen[fkey] = true
					if err := pa.interpret(content, fkey, mtx.mul(gs.ctm), fres, depth+1); err != nil {
						return err
					}
				}
			}
		}
		ops, opStart = ops[:0], -1
	}
}

// cover records the page fraction covered by the unit square under ctm.
func (pa *pageAnalysis) cover(ctm matrix) {
	xs, ys := make([]float64, 4), make([]float64, 4)
	for i, p := range [][2]float64{{0, 0}, {1, 0}, {0, 1}, {1, 1}} {
		xs[i], ys[i] = ctm.apply(p[0], p[1])
	}
	b := Box{min(xs[0], xs[1], xs[2], xs[3]), min(ys[0], ys[1], ys[2], ys[3]), max(xs[0], xs[1], xs[2], xs[3]), max(ys[0], ys[1], ys[2], ys[3])}
	in := Box{math.Max(b.X0, pa.box.X0), math.Max(b.Y0, pa.box.Y0), math.Min(b.X1, pa.box.X1), math.Min(b.Y1, pa.box.Y1)}
	if a := pa.box.area(); a > 0 {
		pa.imgCover = math.Max(pa.imgCover, in.area()/a)
	}
}

// ocrLayer reports whether the page looks like a scanned page with an OCR text layer:
// a near-full-page image and every hidden run being invisible render mode.
func (pa *pageAnalysis) ocrLayer() bool {
	if pa.imgCover < ocrCoverage {
		return false
	}
	any := false
	for _, ed := range pa.edits {
		for _, r := range ed.runs {
			if r.reason != ReasonRenderMode {
				return false
			}
			any = true
		}
	}
	return any
}

// apply deletes the hidden runs from b (replacing them with spaces keeps offsets of
// unrelated bytes irrelevant; the stream is re-encoded afterwards).
func (ed *streamEdits) apply(b []byte) []byte {
	out := bytes.Clone(b)
	for _, r := range ed.runs {
		for i := r.start; i < r.end && i < len(out); i++ {
			out[i] = ' '
		}
	}
	return out
}
