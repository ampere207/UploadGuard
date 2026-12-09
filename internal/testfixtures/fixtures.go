// Package testfixtures generates small benign fixtures in code (no binary blobs) for
// tests, fuzz seeds and eval/corpus/gen.
//
// Handles untrusted input: no.
package testfixtures

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/color/palette"
	"image/gif"
	"image/jpeg"
	"image/png"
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
