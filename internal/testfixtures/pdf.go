package testfixtures

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
)

// PDFSpec describes a small single-page PDF. Object numbers are fixed:
// 1 catalog, 2 pages, 3 page, 4 content, 5 font (Helvetica), 6 info, 7.. Extra.
type PDFSpec struct {
	Catalog      string   // extra catalog entries, e.g. "/OpenAction 7 0 R"
	Page         string   // extra page entries, e.g. "/AA << … >>"
	Resources    string   // extra resource entries, e.g. "/XObject << /Im1 7 0 R >>"
	Content      string   // page content stream (default: one visible line)
	FlateContent bool     // compress the content stream
	MediaBox     string   // default "[0 0 612 792]"
	Info         string   // info dict entries (default Producer/Creator)
	Extra        []string // object bodies for 7, 8, …
	Trailer      string   // extra trailer entries
	Incremental  int      // appended incremental updates (each rewrites the info dict)
}

// DefaultContent is visible text on the page.
const DefaultContent = "BT /F1 12 Tf 72 720 Td (Visible page text) Tj ET"

// PDFDoc writes the described PDF with a correct xref table.
func PDFDoc(s PDFSpec) []byte {
	if s.Content == "" {
		s.Content = DefaultContent
	}
	if s.MediaBox == "" {
		s.MediaBox = "[0 0 612 792]"
	}
	if s.Info == "" {
		s.Info = "/Producer (UG fixture) /Creator (testfixtures) /CreationDate (D:20260101000000Z)"
	}
	content := []byte(s.Content)
	filter := ""
	if s.FlateContent {
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		w.Write(content)
		w.Close()
		content, filter = z.Bytes(), " /Filter /FlateDecode"
	}
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R " + s.Catalog + " >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox " + s.MediaBox + " /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> " + s.Resources + " >> " + s.Page + " >>",
		fmt.Sprintf("<< /Length %d%s >>\nstream\n%s\nendstream", len(content), filter, content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< " + s.Info + " >>",
	}
	objs = append(objs, s.Extra...)

	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offs := make([]int, len(objs)+1)
	for i, o := range objs {
		offs[i+1] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offs[i])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R %s >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, s.Trailer, xref)
	prev := xref
	for u := 0; u < s.Incremental; u++ {
		off := b.Len()
		fmt.Fprintf(&b, "6 0 obj\n<< /Producer (update %d) >>\nendobj\n", u+1)
		x := b.Len()
		fmt.Fprintf(&b, "xref\n6 1\n%010d 00000 n \ntrailer\n<< /Size %d /Root 1 0 R /Info 6 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n",
			off, len(objs)+1, prev, x)
		prev = x
	}
	return b.Bytes()
}

// ImageXObject is a 1×1 grey image object body (for OCR-layer style pages).
const ImageXObject = "<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x80\nendstream"

// FlateBombContent returns content that decompresses to n bytes of spaces.
func FlateBombContent(n int) string { return "BT ET" + strings.Repeat(" ", n) }

// PDFPages writes a PDF with one page per content stream (all on mediaBox, default
// US Letter), sharing one Helvetica font. Info carries benign producer metadata.
func PDFPages(contents []string, mediaBox string) []byte {
	if mediaBox == "" {
		mediaBox = "[0 0 612 792]"
	}
	n := len(contents)
	// 1 catalog, 2 pages, 3 font, 4 info, then (page, content) pairs.
	var kids []string
	for i := 0; i < n; i++ {
		kids = append(kids, fmt.Sprintf("%d 0 R", 5+2*i))
	}
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Producer (UG corpus) /Creator (eval/corpus/gen) >>",
	}
	for i, c := range contents {
		objs = append(objs,
			fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox %s /Contents %d 0 R /Resources << /Font << /F1 3 0 R >> >> >>", mediaBox, 6+2*i),
			fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(c), c))
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offs := make([]int, len(objs)+1)
	for i, o := range objs {
		offs[i+1] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offs[i])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 4 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x)
	return b.Bytes()
}

// TextContent lays out lines of text as a page content stream (PDF string-escaped).
func TextContent(lines []string) string {
	var b strings.Builder
	b.WriteString("BT /F1 11 Tf 14 TL 72 720 Td")
	for _, l := range lines {
		l = strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`).Replace(l)
		b.WriteString(" (" + l + ") '")
	}
	b.WriteString(" ET")
	return b.String()
}
