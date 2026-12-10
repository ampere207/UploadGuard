// Package ooxml implements OOXML validate-and-reject (spec §8.7.5) and text
// extraction for the Ingest Envelope (spec §8.8): DOCX body/header/footer/notes text
// excluding w:vanish runs and tracked deletions, and XLSX cached values only, with
// hidden and veryHidden sheets and hidden rows/columns excluded.
//
// The container goes through the ZIP handler's validated reader; every XML part is
// tokenized with encoding/xml (strict) under token caps and any DOCTYPE/ENTITY
// directive is rejected (invariant 12). Nothing is reconstructed: OOXML only ever
// yields an envelope, never a served file.
//
// Handles untrusted input: YES. Runs only inside the sandboxed ug-worker.
package ooxml

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/handlers/archive"
	"github.com/ampere207/uploadguard/internal/ingest"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Handler identity.
const (
	Name    = "ooxml"
	Version = "1"
)

// DefaultMaxTokensPerPart bounds XML tokens in any single part.
const DefaultMaxTokensPerPart = 5_000_000

// Config for the OOXML handler.
type Config struct {
	MaxEntries         int           `json:"max_entries"`
	MaxTotal           int64         `json:"max_total_uncompressed"`
	MaxPart            int64         `json:"max_part_uncompressed"`
	MaxRatio           int           `json:"max_ratio"`
	RejectMacros       bool          `json:"reject_macros"`
	RejectExternalRels bool          `json:"reject_external_rels"`
	ExternalHyperlinks string        `json:"external_hyperlinks"` // allow | flag | reject
	MaxCells           int           `json:"max_cells"`
	IncludeHidden      bool          `json:"include_hidden"`
	Ingest             ingest.Config `json:"ingest"`
}

func fail(c verdict.ReasonCode, msg string) error { return verdict.Errorf(c, "%s", msg) }

func codeOf(err error) verdict.ReasonCode {
	var ve *verdict.Error
	if errors.As(err, &ve) {
		return ve.Code
	}
	return verdict.OOXMLMalformed
}

// pkg holds the decompressed parts of interest.
type pkg struct {
	c     Config
	r     *archive.Reader
	parts map[string][]byte // all XML parts (already DTD-scanned)
	flags map[string]int    // signals: external_hyperlinks, tracked_insertions, …
}

var mainNS = map[string]bool{
	"http://schemas.openxmlformats.org/wordprocessingml/2006/main":        true,
	"http://purl.oclc.org/ooxml/wordprocessingml/main":                    true,
	"http://schemas.openxmlformats.org/spreadsheetml/2006/main":           true,
	"http://purl.oclc.org/ooxml/spreadsheetml/main":                       true,
	"http://schemas.openxmlformats.org/officeDocument/2006/relationships": true,
	"http://purl.oclc.org/ooxml/officeDocument/relationships":             true,
}

// walkXML tokenizes data strictly. Directives (DOCTYPE/ENTITY) → UG-OOXML-005; any
// processing instruction other than the XML declaration or malformed XML →
// UG-OOXML-007; more than maxTokens tokens → UG-OOXML-006.
func walkXML(data []byte, visit func(xml.Token) error) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	for n := 0; ; n++ {
		if n > DefaultMaxTokensPerPart {
			return fail(verdict.OOXMLLimits, "too many XML tokens")
		}
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fail(verdict.OOXMLMalformed, "malformed XML part")
		}
		switch t := tok.(type) {
		case xml.Directive:
			return fail(verdict.OOXMLDTD, "DTD/entity directive in XML part")
		case xml.ProcInst:
			if t.Target != "xml" {
				return fail(verdict.OOXMLMalformed, "processing instruction in XML part")
			}
		}
		if visit != nil {
			if err := visit(tok); err != nil {
				return err
			}
		}
	}
}

func attr(se xml.StartElement, local string) (string, bool) {
	for _, a := range se.Attr {
		if a.Name.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

func looksXML(name string, data []byte) bool {
	if strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".rels") || strings.HasSuffix(name, ".vml") {
		return true
	}
	t := bytes.TrimLeft(data, " \t\r\n\xef\xbb\xbf")
	return bytes.HasPrefix(t, []byte("<"))
}

// Dangerous relationship types (spec §8.7.5 step 4), matched on the type URI suffix.
var dangerousRel = []string{"/attachedTemplate", "/oleObject", "/frame", "/subDocument", "/externalLink",
	"/externalLinkPath", "/aFChunk"}

// Process validates the package and writes the envelope candidate to out.
func Process(c Config, in io.ReaderAt, size int64, inType string, out io.Writer) verdict.Result {
	if c.MaxEntries <= 0 || c.MaxTotal <= 0 || c.MaxPart <= 0 || c.MaxRatio <= 0 || c.MaxCells <= 0 {
		return verdict.Reject(verdict.SysInfra)
	}
	d := detect.Detect(in, size, detect.Limits{MaxBytes: size, MaxZipEntries: c.MaxEntries})
	if !d.OK() {
		return verdict.Reject(d.Reasons...)
	}
	if d.Type != inType || (d.Type != detect.TypeDOCX && d.Type != detect.TypeXLSX) {
		return verdict.Reject(verdict.TypeNoHandler)
	}
	r, err := archive.Open(in, size, c.MaxEntries, c.MaxTotal, c.MaxRatio)
	if err != nil {
		return verdict.Reject(codeOf(err))
	}
	p := &pkg{c: c, r: r, parts: map[string][]byte{}, flags: map[string]int{}}
	if err := p.validate(); err != nil {
		return verdict.Reject(codeOf(err))
	}

	b := ingest.NewBuilder(c.Ingest, map[string]any{"detected_type": d.Type})
	if d.Type == detect.TypeDOCX {
		err = p.docx(b)
	} else {
		err = p.xlsx(b)
	}
	if err != nil {
		return verdict.Reject(codeOf(err))
	}
	env := b.Finish()
	raw, err := json.Marshal(env)
	if err != nil {
		return verdict.Reject(verdict.SysInfra)
	}
	if _, err := out.Write(raw); err != nil {
		return verdict.Reject(verdict.SbxInvalidResult)
	}
	res := verdict.Result{Verdict: verdict.Clean, Reasons: env.Reasons(), OutputType: ingest.ContentType,
		Signals: map[string]any{}}
	for k, v := range p.flags {
		res.Signals[k] = v
	}
	if len(env.Removed) > 0 {
		res.Verdict = verdict.Sanitized
		for _, rm := range env.Removed {
			res.Removed = append(res.Removed, verdict.RemovedItem{Category: rm.Category, Count: max(rm.Count, 1)})
		}
	}
	return res
}

// validate reads every part once (bounded), DTD-scans all XML, and applies the
// macro / ActiveX / OLE / external relationship rules.
func (p *pkg) validate() error {
	for _, name := range p.r.Names() {
		low := strings.ToLower(name)
		switch {
		case p.c.RejectMacros && (strings.Contains(low, "vbaproject") || strings.Contains(low, "vbadata") ||
			strings.HasSuffix(low, ".bin") && strings.Contains(low, "/vba")):
			return fail(verdict.OOXMLMacros, "macro part present")
		case strings.Contains(low, "activex/"):
			return fail(verdict.OOXMLActiveX, "ActiveX part present")
		case strings.Contains(low, "embeddings/") && (strings.HasSuffix(low, ".bin") || strings.Contains(low, "oleobject")):
			return fail(verdict.OOXMLActiveX, "OLE embedding present")
		case strings.HasPrefix(low, "xl/externallinks/") || low == "xl/connections.xml":
			if p.c.RejectExternalRels {
				return fail(verdict.OOXMLExternalRel, "external workbook link or data connection")
			}
		}
		data, err := p.r.Read(name, p.c.MaxPart)
		if err != nil {
			return err
		}
		if !looksXML(name, data) {
			continue // media and other binary parts are never interpreted
		}
		if err := walkXML(data, nil); err != nil {
			return err
		}
		p.parts[name] = data
	}
	ct, ok := p.parts["[Content_Types].xml"]
	if !ok {
		return fail(verdict.OOXMLMalformed, "missing [Content_Types].xml")
	}
	if err := walkXML(ct, func(tok xml.Token) error {
		se, ok := tok.(xml.StartElement)
		if !ok {
			return nil
		}
		v, _ := attr(se, "ContentType")
		lv := strings.ToLower(v)
		switch {
		case p.c.RejectMacros && (strings.Contains(lv, "macroenabled") || strings.Contains(lv, "vbaproject")):
			return fail(verdict.OOXMLMacros, "macro-enabled content type")
		case strings.Contains(lv, "activex") || strings.Contains(lv, "oleobject"):
			return fail(verdict.OOXMLActiveX, "ActiveX/OLE content type")
		}
		return nil
	}); err != nil {
		return err
	}
	for name, data := range p.parts {
		if !strings.HasSuffix(name, ".rels") {
			continue
		}
		if err := walkXML(data, func(tok xml.Token) error {
			se, ok := tok.(xml.StartElement)
			if !ok || se.Name.Local != "Relationship" {
				return nil
			}
			typ, _ := attr(se, "Type")
			mode, _ := attr(se, "TargetMode")
			if !strings.EqualFold(mode, "External") {
				return nil
			}
			for _, d := range dangerousRel {
				if strings.HasSuffix(typ, d) && p.c.RejectExternalRels {
					return fail(verdict.OOXMLExternalRel, "dangerous external relationship")
				}
			}
			if strings.HasSuffix(typ, "/hyperlink") {
				switch p.c.ExternalHyperlinks {
				case "reject":
					return fail(verdict.OOXMLExternalRel, "external hyperlink")
				case "flag":
					p.flags["external_hyperlinks"]++
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// relTargets maps relationship ids to package part names for a source part.
func (p *pkg) relTargets(source string) (map[string]string, error) {
	relsName := path.Join(path.Dir(source), "_rels", path.Base(source)+".rels")
	out := map[string]string{}
	data, ok := p.parts[relsName]
	if !ok {
		return out, nil
	}
	err := walkXML(data, func(tok xml.Token) error {
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Relationship" {
			return nil
		}
		id, _ := attr(se, "Id")
		target, _ := attr(se, "Target")
		mode, _ := attr(se, "TargetMode")
		if strings.EqualFold(mode, "External") || id == "" {
			return nil
		}
		t := target
		if strings.HasPrefix(t, "/") {
			t = strings.TrimPrefix(t, "/")
		} else {
			t = path.Join(path.Dir(source), t)
		}
		out[id] = path.Clean(t)
		return nil
	})
	return out, err
}
