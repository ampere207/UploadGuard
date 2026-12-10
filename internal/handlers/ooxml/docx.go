package ooxml

import (
	"encoding/xml"
	"sort"
	"strings"

	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// docxText holds what one WordprocessingML part yielded.
type docxText struct {
	text       strings.Builder
	hiddenRuns int
	deletions  int
	insertions int
	external   int // INCLUDETEXT/INCLUDEPICTURE/LINK-style fields (flagged)
}

func isOn(se xml.StartElement) bool {
	v, ok := attr(se, "val")
	if !ok {
		return true
	}
	switch strings.ToLower(v) {
	case "0", "false", "off":
		return false
	}
	return true
}

func checkField(instr string, t *docxText) error {
	f := strings.Fields(strings.ToUpper(instr))
	if len(f) == 0 {
		return nil
	}
	switch f[0] {
	case "DDE", "DDEAUTO":
		return fail(verdict.OOXMLDDE, "DDE field code")
	case "INCLUDETEXT", "INCLUDEPICTURE", "LINK", "IMPORT":
		t.external++
	}
	return nil
}

// extractWML streams a WordprocessingML part: runs marked w:vanish are excluded and
// counted, deleted text (w:delText) is excluded, field instructions are checked for
// DDE. Only elements in the WordprocessingML namespaces are interpreted.
func extractWML(data []byte, maxChars int) (*docxText, error) {
	t := &docxText{}
	var (
		inRun, inRPr, runHidden, inT, inInstr bool
		instr                                 strings.Builder
		para                                  strings.Builder
	)
	err := walkXML(data, func(tok xml.Token) error {
		switch e := tok.(type) {
		case xml.StartElement:
			if !mainNS[e.Name.Space] {
				return nil
			}
			switch e.Name.Local {
			case "p":
				para.Reset()
			case "r":
				inRun, runHidden = true, false
			case "rPr":
				inRPr = inRun
			case "vanish", "specVanish":
				if inRPr && isOn(e) {
					runHidden = true
				}
			case "t":
				inT = inRun
			case "delText":
				t.deletions++
			case "ins":
				t.insertions++
			case "instrText":
				inInstr = true
				instr.Reset()
			case "fldSimple":
				v, _ := attr(e, "instr")
				if err := checkField(v, t); err != nil {
					return err
				}
			case "tab":
				if inRun && !runHidden {
					para.WriteByte('\t')
				}
			case "br", "cr":
				if inRun && !runHidden {
					para.WriteByte('\n')
				}
			}
		case xml.EndElement:
			if !mainNS[e.Name.Space] {
				return nil
			}
			switch e.Name.Local {
			case "r":
				inRun, runHidden = false, false
			case "rPr":
				inRPr = false
			case "t":
				inT = false
			case "instrText":
				inInstr = false
				if err := checkField(instr.String(), t); err != nil {
					return err
				}
			case "p":
				t.text.WriteString(para.String())
				t.text.WriteByte('\n')
			}
		case xml.CharData:
			switch {
			case inInstr:
				if instr.Len() < 4096 {
					instr.Write(e)
				}
			case inT && runHidden:
				t.hiddenRuns++
			case inT:
				para.Write(e)
			}
		}
		if t.text.Len()+para.Len() > maxChars {
			return fail(verdict.OOXMLLimits, "document text exceeds budget")
		}
		return nil
	})
	return t, err
}

var partKinds = []struct{ prefix, kind string }{
	{"word/document.xml", "body"}, {"word/header", "header"}, {"word/footer", "footer"},
	{"word/footnotes.xml", "notes"}, {"word/endnotes.xml", "notes"},
}

func (p *pkg) docx(b *ingest.Builder) error {
	if _, ok := p.parts["word/document.xml"]; !ok {
		return fail(verdict.OOXMLMalformed, "missing word/document.xml")
	}
	maxChars := int(p.c.MaxTotal)
	var names []string
	for n := range p.parts {
		names = append(names, n)
	}
	sort.Strings(names)
	hidden, deletions, insertions, external := 0, 0, 0, 0
	for _, pk := range partKinds {
		for _, n := range names {
			if !strings.HasPrefix(n, pk.prefix) || !strings.HasSuffix(n, ".xml") || strings.Contains(n, "/_rels/") {
				continue
			}
			t, err := extractWML(p.parts[n], maxChars)
			if err != nil {
				return err
			}
			hidden += t.hiddenRuns
			deletions += t.deletions
			insertions += t.insertions
			external += t.external
			if strings.TrimSpace(t.text.String()) == "" {
				continue
			}
			id := strings.TrimSuffix(strings.TrimPrefix(n, "word/"), ".xml")
			var flags []string
			if t.hiddenRuns > 0 {
				flags = append(flags, "hidden_text_removed")
			}
			b.AddText(id, pk.kind, map[string]any{"part": n}, t.text.String(), flags...)
		}
	}
	if hidden > 0 {
		b.AddRemoved(ingest.Removed{Category: "hidden_text", Count: hidden}, true)
	}
	if deletions > 0 {
		b.AddRemoved(ingest.Removed{Category: "tracked_deletions", Count: deletions}, false)
	}
	if n := p.countComments(); n > 0 {
		b.AddRemoved(ingest.Removed{Category: "comments", Count: n}, false)
	}
	if insertions > 0 {
		p.flags["tracked_insertions"] = insertions
	}
	if external > 0 {
		p.flags["external_include_fields"] = external
	}
	return nil
}

func (p *pkg) countComments() int {
	n := 0
	for name, data := range p.parts {
		if !strings.HasPrefix(name, "word/comments") {
			continue
		}
		_ = walkXML(data, func(tok xml.Token) error {
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "comment" {
				n++
			}
			return nil
		})
	}
	return n
}
