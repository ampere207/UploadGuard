package svg

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func cfg() Config {
	return Config{Mode: "sanitize", RasterSize: 256, MaxBytes: 1 << 20, MaxDepth: 32, MaxTokens: 50000}
}

const head = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="10" height="10">`

func run(t *testing.T, c Config, in string) (verdict.Result, string) {
	t.Helper()
	var out bytes.Buffer
	res, err := Sanitize(c, strings.NewReader(in), int64(len(in)), &out)
	if err != nil {
		t.Fatal(err)
	}
	return res, out.String()
}

func TestSanitize(t *testing.T) {
	deep := head + strings.Repeat("<g>", 40) + strings.Repeat("</g>", 40) + "</svg>"
	cases := []struct {
		name     string
		in       string
		verdict  verdict.Verdict
		code     verdict.ReasonCode
		removed  []string // categories that must be reported
		mustNot  []string // substrings that must not survive
		mustHave []string
	}{
		{"clean", head + `<rect width="10" height="10" fill="#f00"/></svg>`, verdict.Clean, "", nil, nil, []string{`<rect fill="#f00" height="10" width="10"/>`}},
		{"script element", head + `<script>alert('ug-test')</script><rect width="1" height="1"/></svg>`, verdict.Sanitized, verdict.SVGContentRemoved, []string{"script"}, []string{"script", "alert"}, []string{"<rect"}},
		{"event handler", head + `<rect onload="alert(1)" onclick="x" width="1"/></svg>`, verdict.Sanitized, "", []string{"event_handler"}, []string{"onload", "onclick", "alert"}, nil},
		{"javascript href on a", head + `<a href="javascript:alert(1)"><rect width="1"/></a></svg>`, verdict.Sanitized, "", []string{"a"}, []string{"javascript", "<a"}, nil},
		{"foreignObject", head + `<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">x</div></foreignObject></svg>`, verdict.Sanitized, "", []string{"foreignObject"}, []string{"foreignObject", "div"}, nil},
		{"SMIL set on href", head + `<use href="#r"><set attributeName="href" to="javascript:alert(1)"/></use><rect id="r" width="1"/></svg>`, verdict.Sanitized, "", []string{"animation"}, []string{"set", "javascript"}, []string{`<use href="#r"`}},
		{"style element", head + `<style>@import url(https://example.invalid/x.css)</style></svg>`, verdict.Sanitized, "", []string{"style"}, []string{"@import", "example.invalid"}, nil},
		{"css url and import in attr", head + `<rect style="fill:url(https://example.invalid/a);stroke:#000;background:url(x)" width="1"/></svg>`, verdict.Sanitized, "", []string{"external_reference"}, []string{"example.invalid"}, []string{`style="stroke:#000"`}},
		{"fill url fragment kept", head + `<defs><linearGradient id="g1"/></defs><rect fill="url(#g1)" width="1"/></svg>`, verdict.Clean, "", nil, nil, []string{`fill="url(#g1)"`}},
		{"external image", head + `<image href="https://example.invalid/p.png"/></svg>`, verdict.Sanitized, "", []string{"image"}, []string{"example.invalid"}, nil},
		{"xlink href to external", head + `<use xlink:href="https://example.invalid/s.svg#x"/></svg>`, verdict.Sanitized, "", []string{"href"}, []string{"example.invalid"}, nil},
		{"use to missing id", head + `<use href="#nope"/></svg>`, verdict.Sanitized, "", []string{"href"}, []string{"#nope"}, nil},
		{"use chain (use bomb)", head + `<g id="a"><use href="#b"/></g><g id="b"><rect width="1"/></g><use href="#a"/></svg>`, verdict.Sanitized, "", []string{"href"}, []string{`href="#a"`}, []string{`href="#b"`}},
		{"doctype", `<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x "y">]>` + head + `</svg>`, verdict.Rejected, verdict.SVGDTD, nil, nil, nil},
		{"entity only", `<!ENTITY x "y">` + head + `</svg>`, verdict.Rejected, verdict.SVGDTD, nil, nil, nil},
		{"xml-stylesheet PI", `<?xml-stylesheet href="https://example.invalid/x.css"?>` + head + `</svg>`, verdict.Rejected, verdict.SVGMalformed, nil, nil, nil},
		{"non-utf8 encoding", `<?xml version="1.0" encoding="ISO-8859-1"?>` + head + `</svg>`, verdict.Rejected, verdict.SVGMalformed, nil, nil, nil},
		{"html root", `<html><body>x</body></html>`, verdict.Rejected, verdict.SVGMalformed, nil, nil, nil},
		{"svg without namespace", `<svg><rect/></svg>`, verdict.Rejected, verdict.SVGMalformed, nil, nil, nil},
		{"truncated", head + `<rect width="1"`, verdict.Rejected, verdict.SVGMalformed, nil, nil, nil},
		{"too deep", deep, verdict.Rejected, verdict.SVGLimits, nil, nil, nil},
		{"too many attributes", head + `<rect ` + strings.Repeat(`x="1" `, 1)[0:0] + manyAttrs(70) + `/></svg>`, verdict.Rejected, verdict.SVGLimits, nil, nil, nil},
		{"title text escaped", head + `<title>a &lt;b&gt; &amp; "c"</title></svg>`, verdict.Clean, "", nil, []string{"<b>"}, []string{"<title>a &lt;b&gt; &amp; &#34;c&#34;</title>"}},
		{"stray text dropped", head + `hello<rect width="1"/></svg>`, verdict.Sanitized, "", []string{"text"}, []string{"hello"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, out := run(t, cfg(), c.in)
			if res.Verdict != c.verdict {
				t.Fatalf("verdict %s %v, want %s; out=%s", res.Verdict, res.Reasons, c.verdict, out)
			}
			if c.code != "" && !slices.Contains(res.Reasons, c.code) {
				t.Fatalf("reasons %v, want %s", res.Reasons, c.code)
			}
			if c.verdict == verdict.Rejected {
				if out != "" {
					t.Fatal("rejected input produced output")
				}
				return
			}
			for _, r := range c.removed {
				if !slices.ContainsFunc(res.Removed, func(i verdict.RemovedItem) bool { return i.Category == r }) {
					t.Errorf("removed %v missing %q", res.Removed, r)
				}
			}
			for _, s := range c.mustNot {
				if strings.Contains(out, s) {
					t.Errorf("output contains %q: %s", s, out)
				}
			}
			for _, s := range c.mustHave {
				if !strings.Contains(out, s) {
					t.Errorf("output lacks %q: %s", s, out)
				}
			}
			if err := ValidateOutput([]byte(out), 50000, 32); err != nil {
				t.Fatalf("independent validator rejects output: %v\n%s", err, out)
			}
			if d := detect.Detect(strings.NewReader(out), int64(len(out)), detect.Limits{}); !d.OK() || d.Type != detect.TypeSVG {
				t.Fatalf("output does not re-detect as SVG: %+v", d)
			}
			// Idempotence: sanitize(sanitize(x)) == sanitize(x), and it is CLEAN.
			res2, out2 := run(t, cfg(), out)
			if out2 != out || res2.Verdict != verdict.Clean {
				t.Fatalf("not idempotent (%s):\n%s\n%s", res2.Verdict, out, out2)
			}
		})
	}
}

func manyAttrs(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(`a` + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + `="1" `)
	}
	return b.String()
}

func TestValidatorCatchesBadOutput(t *testing.T) {
	bad := []string{
		`<svg xmlns="` + NS + `"><script/></svg>`,
		`<svg xmlns="` + NS + `"><rect onload="x"/></svg>`,
		`<svg xmlns="` + NS + `"><rect fill="url(https://example.invalid)"/></svg>`,
		`<svg xmlns="` + NS + `"><!-- c --></svg>`,
		`<svg xmlns="` + NS + `"><rect href="#a"/></svg>`,
		`<svg><rect/></svg>`,
	}
	for _, b := range bad {
		if ValidateOutput([]byte(b), 100, 10) == nil {
			t.Errorf("validator accepted %s", b)
		}
	}
}

func FuzzSVGSanitize(f *testing.F) {
	for _, s := range []string{
		head + `<rect width="1"/></svg>`,
		head + `<script>alert(1)</script><use xlink:href="#r"/><rect id="r" style="fill:url(#r)"/></svg>`,
		`<?xml version="1.0"?>` + head + `<title>t</title><g><path d="M0 0L1 1"/></g></svg>`,
	} {
		f.Add([]byte(s))
	}
	c := cfg()
	f.Fuzz(func(t *testing.T, b []byte) {
		var out bytes.Buffer
		res, err := Sanitize(c, bytes.NewReader(b), int64(len(b)), &out)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict == verdict.Rejected {
			if len(res.Reasons) == 0 || out.Len() != 0 {
				t.Fatal("bad rejection")
			}
			return
		}
		o := out.Bytes()
		if err := ValidateOutput(o, c.MaxTokens, c.MaxDepth); err != nil {
			t.Fatalf("validator: %v\n%s", err, o)
		}
		var out2 bytes.Buffer
		res2, _ := Sanitize(c, bytes.NewReader(o), int64(len(o)), &out2)
		if res2.Verdict != verdict.Clean || !bytes.Equal(o, out2.Bytes()) {
			t.Fatalf("not idempotent:\n%s\n%s", o, out2.Bytes())
		}
	})
}
