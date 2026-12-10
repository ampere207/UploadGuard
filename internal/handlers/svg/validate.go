package svg

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Independent allowlist for the validator. It is deliberately duplicated from the
// sanitizer's tables so a sanitizer bug cannot validate itself (spec §14.2 prop. 4).
var validatorElements = map[string]bool{
	"svg": true, "g": true, "defs": true, "title": true, "desc": true, "symbol": true, "path": true,
	"rect": true, "circle": true, "ellipse": true, "line": true, "polyline": true, "polygon": true,
	"linearGradient": true, "radialGradient": true, "stop": true, "clipPath": true, "mask": true, "use": true,
}

var forbiddenValueParts = []string{"javascript:", "data:", "expression", "@import", "\\", "<", ">"}

// ValidateOutput checks that b is a canonical, script-free SVG as produced by
// Sanitize. It returns nil only if every rule holds.
func ValidateOutput(b []byte, maxTokens, maxDepth int) error {
	if !bytes.HasPrefix(b, []byte(`<svg xmlns="`+NS+`"`)) {
		return errors.New("output does not start with the canonical svg root")
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = true
	depth, tokens := 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("not well-formed: %w", err)
		}
		if tokens++; tokens > maxTokens {
			return errors.New("too many tokens")
		}
		switch t := tok.(type) {
		case xml.Directive, xml.ProcInst, xml.Comment:
			return errors.New("directive, processing instruction or comment present")
		case xml.StartElement:
			if depth++; depth > maxDepth {
				return errors.New("too deep")
			}
			if t.Name.Space != NS || !validatorElements[t.Name.Local] {
				return fmt.Errorf("element %q not allowed", t.Name.Local)
			}
			for _, a := range t.Attr {
				n, lv := a.Name.Local, strings.ToLower(a.Value)
				if a.Name.Space != "" && !(a.Name.Space == "xmlns") && !(a.Name.Local == "xmlns") {
					return fmt.Errorf("namespaced attribute %q", n)
				}
				if strings.HasPrefix(strings.ToLower(n), "on") {
					return errors.New("event handler attribute")
				}
				if n == "href" && (t.Name.Local != "use" || !strings.HasPrefix(a.Value, "#")) {
					return errors.New("href outside use or not a fragment")
				}
				for _, f := range forbiddenValueParts {
					if strings.Contains(lv, f) {
						return fmt.Errorf("forbidden value content %q", f)
					}
				}
				if i := strings.Index(lv, "url("); i >= 0 && !strings.HasPrefix(lv[i:], "url(#") {
					return errors.New("non-fragment url()")
				}
			}
		case xml.EndElement:
			depth--
		}
	}
	return nil
}
