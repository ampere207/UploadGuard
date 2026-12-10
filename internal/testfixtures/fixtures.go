// Package testfixtures generates small benign fixtures in code (no binary blobs) for
// tests, fuzz seeds and eval/corpus/gen.
//
// Handles untrusted input: no.
package testfixtures

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/color/palette"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"sort"
	"strings"
)

func img(w, h int) *image.NRGBA {
	m := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			m.Set(x, y, color.NRGBA{uint8(x * 16), uint8(y * 16), 128, 255})
		}
	}
	return m
}

// PNG returns a valid 16x16 PNG.
func PNG() []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, img(16, 16))
	return b.Bytes()
}

// JPEG returns a valid 16x16 baseline JPEG.
func JPEG() []byte {
	var b bytes.Buffer
	_ = jpeg.Encode(&b, img(16, 16), &jpeg.Options{Quality: 80})
	return b.Bytes()
}

// GIF returns a valid 8x8 GIF with the given number of frames (>= 1).
func GIF(frames int) []byte {
	g := &gif.GIF{}
	for i := 0; i < frames; i++ {
		p := image.NewPaletted(image.Rect(0, 0, 8, 8), palette.Plan9)
		p.SetColorIndex(i%8, i%8, uint8(i))
		g.Image = append(g.Image, p)
		g.Delay = append(g.Delay, 10)
	}
	var b bytes.Buffer
	_ = gif.EncodeAll(&b, g)
	return b.Bytes()
}

// ZIP returns a ZIP with the given name → content entries (in order).
func ZIP(entries ...[2]string) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		f, _ := w.Create(e[0])
		_, _ = f.Write([]byte(e[1]))
	}
	_ = w.Close()
	return b.Bytes()
}

// DOCX returns a minimal OOXML word-processing package (structure only).
func DOCX() []byte {
	return ZIP(
		[2]string{"[Content_Types].xml", `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`},
		[2]string{"_rels/.rels", `<?xml version="1.0"?><Relationships/>`},
		[2]string{"word/document.xml", `<?xml version="1.0"?><w:document/>`},
	)
}

// PDF returns a minimal PDF skeleton (header, xref, trailer, %%EOF).
func PDF() []byte {
	return []byte("%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\nxref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer<</Size 2/Root 1 0 R>>\nstartxref\n43\n%%EOF\n")
}

// SVG returns a benign SVG document.
func SVG() []byte {
	return []byte(`<?xml version="1.0"?>` + "\n" + `<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>` + "\n")
}

// Text returns plain UTF-8 text.
func Text() []byte { return []byte("hello, world\nsecond line — ünïcode\n") }

// AppendZIP returns b with a ZIP archive appended (polyglot-style).
func AppendZIP(b []byte) []byte {
	return append(append([]byte{}, b...), ZIP([2]string{"payload.txt", "benign test payload"})...)
}

// PixelBombPNG returns a structurally valid PNG (correct CRCs) whose IHDR declares
// w×h pixels while carrying almost no data: a header-level decompression bomb.
func PixelBombPNG(w, h uint32) []byte {
	chunk := func(typ string, data []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint32(len(data)))
		b.WriteString(typ)
		b.Write(data)
		_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), data...)))
		return b.Bytes()
	}
	ihdr := binary.BigEndian.AppendUint32(nil, w)
	ihdr = binary.BigEndian.AppendUint32(ihdr, h)
	ihdr = append(ihdr, 8, 2, 0, 0, 0) // 8-bit RGB
	out := []byte("\x89PNG\r\n\x1a\n")
	out = append(out, chunk("IHDR", ihdr)...)
	out = append(out, chunk("IDAT", []byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01})...)
	return append(out, chunk("IEND", nil)...)
}

// LargeGrayPNG returns a w×h all-zero grayscale PNG: tiny on disk, w*h*5 bytes once
// decoded and converted to NRGBA (a decompression bomb within dimension limits).
func LargeGrayPNG(w, h int) []byte {
	var b bytes.Buffer
	_ = (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&b, image.NewGray(image.Rect(0, 0, w, h)))
	return b.Bytes()
}

// OOXML namespaces used by the builders below.
const (
	wNS = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`
	sNS = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"`
)

// DOCXBody builds a DOCX whose word/document.xml body is bodyXML (WordprocessingML
// paragraphs). extra adds or overrides parts (name → content).
func DOCXBody(bodyXML string, extra map[string]string) []byte {
	parts := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
		"_rels/.rels":         `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`,
		"word/document.xml":   `<?xml version="1.0" encoding="UTF-8"?><w:document ` + wNS + `><w:body>` + bodyXML + `</w:body></w:document>`,
	}
	for k, v := range extra {
		parts[k] = v
	}
	return zipParts(parts)
}

// XLSXSheets builds an XLSX with the given sheets (name, state, sheetData XML) and
// shared strings.
func XLSXSheets(shared []string, sheets [][3]string, extra map[string]string) []byte {
	var wb, rels, ct, sst strings.Builder
	wb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><workbook ` + sNS + `><sheets>`)
	rels.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	ct.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/>`)
	parts := map[string]string{}
	for i, s := range sheets {
		state := ""
		if s[1] != "" {
			state = ` state="` + s[1] + `"`
		}
		fmt.Fprintf(&wb, `<sheet name="%s" sheetId="%d"%s r:id="rId%d"/>`, s[0], i+1, state, i+1)
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, i+1, i+1)
		parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1)] = `<?xml version="1.0" encoding="UTF-8"?><worksheet ` + sNS + `>` + s[2] + `</worksheet>`
	}
	wb.WriteString(`</sheets></workbook>`)
	rels.WriteString(`</Relationships>`)
	ct.WriteString(`</Types>`)
	sst.WriteString(`<?xml version="1.0" encoding="UTF-8"?><sst ` + sNS + `>`)
	for _, s := range shared {
		sst.WriteString(`<si><t>` + s + `</t></si>`)
	}
	sst.WriteString(`</sst>`)
	parts["[Content_Types].xml"] = ct.String()
	parts["_rels/.rels"] = `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`
	parts["xl/workbook.xml"] = wb.String()
	parts["xl/_rels/workbook.xml.rels"] = rels.String()
	parts["xl/sharedStrings.xml"] = sst.String()
	for k, v := range extra {
		parts[k] = v
	}
	return zipParts(parts)
}

func zipParts(parts map[string]string) []byte {
	names := make([]string, 0, len(parts))
	for n := range parts {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, n := range names {
		f, _ := w.Create(n)
		_, _ = f.Write([]byte(parts[n]))
	}
	_ = w.Close()
	return b.Bytes()
}

// JPEGWithEXIF encodes img and inserts an APP1/Exif segment with the given
// orientation (1–8) and, if gps, a GPS IFD pointer (benign: no coordinates).
func JPEGWithEXIF(img image.Image, quality int, orientation uint16, gps bool) []byte {
	var j bytes.Buffer
	_ = jpeg.Encode(&j, img, &jpeg.Options{Quality: quality})
	n := uint16(1)
	if gps {
		n = 2
	}
	t := []byte("II*\x00\x08\x00\x00\x00")
	t = binary.LittleEndian.AppendUint16(t, n)
	t = binary.LittleEndian.AppendUint16(t, 0x0112)
	t = binary.LittleEndian.AppendUint16(t, 3)
	t = binary.LittleEndian.AppendUint32(t, 1)
	t = binary.LittleEndian.AppendUint32(t, uint32(orientation))
	if gps {
		t = binary.LittleEndian.AppendUint16(t, 0x8825)
		t = binary.LittleEndian.AppendUint16(t, 4)
		t = binary.LittleEndian.AppendUint32(t, 1)
		t = binary.LittleEndian.AppendUint32(t, 0)
	}
	t = append(t, 0, 0, 0, 0)
	seg := append([]byte("Exif\x00\x00"), t...)
	b := j.Bytes()
	out := append([]byte{}, b[:2]...)
	out = append(out, 0xFF, 0xE1)
	out = binary.BigEndian.AppendUint16(out, uint16(len(seg)+2))
	out = append(out, seg...)
	return append(out, b[2:]...)
}

// ZIPEntry is one raw entry for ZIPRaw.
type ZIPEntry struct {
	Name   string
	Data   []byte
	Header func(*zip.FileHeader) // optional mutation (mode, flags, method)
	Raw    bool                  // write Data as-is with CreateRaw (sizes/CRC from Header)
}

// ZIPRaw builds an archive entry by entry, allowing hostile headers for corpus cases.
func ZIPRaw(entries ...ZIPEntry) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		fh := &zip.FileHeader{Name: e.Name, Method: zip.Deflate}
		if e.Header != nil {
			e.Header(fh)
		}
		var f io.Writer
		if e.Raw {
			f, _ = w.CreateRaw(fh)
		} else {
			f, _ = w.CreateHeader(fh)
		}
		_, _ = f.Write(e.Data)
	}
	_ = w.Close()
	return b.Bytes()
}
