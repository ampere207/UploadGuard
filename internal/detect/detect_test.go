package detect

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"slices"
	"testing"
	"time"

	tf "github.com/ampere207/uploadguard/internal/testfixtures"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func cat(bs ...[]byte) []byte { return bytes.Join(bs, nil) }

// flipCRC corrupts the CRC of the first PNG chunk (IHDR).
func flipCRC(b []byte) []byte {
	c := slices.Clone(b)
	c[8+8+13] ^= 0xFF
	return c
}

// webp builds a RIFF/WEBP container with a VP8L chunk of n payload bytes.
func webp(n int) []byte {
	body := cat([]byte("WEBPVP8L"), binary.LittleEndian.AppendUint32(nil, uint32(n)), make([]byte, n))
	return cat([]byte("RIFF"), binary.LittleEndian.AppendUint32(nil, uint32(len(body))), body)
}

func TestDetect(t *testing.T) {
	png, jpg, gif, pdf := tf.PNG(), tf.JPEG(), tf.GIF(3), tf.PDF()
	cases := []struct {
		name string
		in   []byte
		lim  Limits
		typ  string
		code verdict.ReasonCode // "" = must be OK
	}{
		{"png valid", png, Limits{}, TypePNG, ""},
		{"png truncated", png[:len(png)-6], Limits{}, TypePNG, verdict.ImgCorrupt},
		{"png trailing data", cat(png, []byte("xx")), Limits{}, TypePNG, verdict.TypeAmbiguous},
		{"png bad crc", flipCRC(png), Limits{}, TypePNG, verdict.ImgCorrupt},
		{"png appended zip", tf.AppendZIP(png), Limits{}, TypePNG, verdict.TypeAmbiguous},
		{"png bytes inserted between chunks", cat(png[:len(png)-12], []byte("<SCRIPT>"), png[len(png)-12:]), Limits{}, TypePNG, verdict.ImgCorrupt},
		{"png tEXt chunk with markup", insertChunk(png, "tEXt", []byte("Comment\x00<SCRIPT>alert('ug-test')</script>")), Limits{}, TypePNG, verdict.TypeAmbiguous},
		{"png IDAT data containing <svg (pixel data, not markup)", insertChunk(png, "IDAT", []byte("xx<svg<html<script")), Limits{}, TypePNG, ""},
		{"png with zip hidden in a chunk (EOCD reaches EOF)", zipInChunk(png), Limits{}, TypePNG, verdict.TypeAmbiguous},
		{"jpeg COM segment with html", cat(jpg[:2], []byte{0xFF, 0xFE, 0x00, 0x1C}, []byte("<html><body>ug-test</body>"), jpg[2:]), Limits{}, TypeJPEG, verdict.TypeAmbiguous},
		{"png signature only", png[:8], Limits{}, TypePNG, verdict.ImgCorrupt},
		{"jpeg valid", jpg, Limits{}, TypeJPEG, ""},
		{"jpeg truncated", jpg[:len(jpg)-10], Limits{}, TypeJPEG, verdict.ImgCorrupt},
		{"jpeg trailing data", cat(jpg, []byte("tail")), Limits{}, TypeJPEG, verdict.TypeAmbiguous},
		{"jpeg appended pdf", cat(jpg, pdf), Limits{}, TypeJPEG, verdict.TypeAmbiguous},
		{"jpeg bad segment length", cat(jpg[:4], []byte{0xFF, 0xFF}, jpg[6:]), Limits{}, TypeJPEG, verdict.ImgCorrupt},
		{"gif valid 3 frames", gif, Limits{}, TypeGIF, ""},
		{"gif too many frames", gif, Limits{MaxFrames: 2}, TypeGIF, verdict.ImgFrames},
		{"gif truncated", gif[:len(gif)-3], Limits{}, TypeGIF, verdict.ImgCorrupt},
		{"gif trailing data", cat(gif, []byte("x")), Limits{}, TypeGIF, verdict.TypeAmbiguous},
		{"webp valid", webp(10), Limits{}, TypeWebP, ""},
		{"webp trailing", cat(webp(10), []byte("zz")), Limits{}, TypeWebP, verdict.TypeAmbiguous},
		{"pdf valid", pdf, Limits{}, TypePDF, ""},
		{"pdf missing eof", pdf[:len(pdf)-7], Limits{}, TypePDF, verdict.PDFMalformed},
		{"pdf prefixed (not at offset 0)", cat([]byte("junk"), pdf), Limits{}, TypeText, ""},
		{"zip plain", tf.ZIP([2]string{"a.txt", "hi"}), Limits{}, TypeZIP, ""},
		{"zip trailing data", cat(tf.ZIP([2]string{"a.txt", "hi"}), []byte("x")), Limits{}, TypeZIP, verdict.TypeAmbiguous},
		{"zip too many entries", tf.ZIP([2]string{"a", ""}, [2]string{"b", ""}), Limits{MaxZipEntries: 1}, TypeZIP, verdict.ZipBomb},
		{"docx", tf.DOCX(), Limits{}, TypeDOCX, ""},
		{"svg", tf.SVG(), Limits{}, TypeSVG, ""},
		{"svg with doctype", []byte(`<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg">&x;</svg>`), Limits{}, TypeSVG, verdict.SVGDTD},
		{"text", tf.Text(), Limits{}, TypeText, ""},
		{"text long line", bytes.Repeat([]byte("a"), 100), Limits{MaxLineBytes: 50}, TypeText, verdict.TxtEncoding},
		{"text with NUL late", cat(bytes.Repeat([]byte("a\n"), 3000), []byte{0}), Limits{}, TypeText, verdict.TxtEncoding},
		{"binary garbage", []byte{0x00, 0x01, 0x02, 0xFE}, Limits{}, "", verdict.TypeUnrecognized},
		{"invalid utf8", []byte("abc\xff\xfe"), Limits{}, "", verdict.TypeUnrecognized},
		{"wrong magic", cat([]byte{0x89, 'P', 'N', 'X'}, png[4:]), Limits{}, "", verdict.TypeUnrecognized},
		{"empty", nil, Limits{}, "", verdict.TypeUnrecognized},
		{"oversized", png, Limits{MaxBytes: 10}, "", verdict.SizeExceeded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Detect(bytes.NewReader(c.in), int64(len(c.in)), c.lim)
			if r.Type != c.typ {
				t.Errorf("type = %q, want %q (detail %q)", r.Type, c.typ, r.Detail)
			}
			if c.code == "" && !r.OK() {
				t.Errorf("want OK, got reasons %v (%s)", r.Reasons, r.Detail)
			}
			if c.code != "" && !slices.Contains(r.Reasons, c.code) {
				t.Errorf("reasons = %v, want %s (%s)", r.Reasons, c.code, r.Detail)
			}
		})
	}
}

// insertChunk adds a chunk (correct CRC) just before IEND.
func insertChunk(png []byte, typ string, data []byte) []byte {
	c := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	c = append(c, typ...)
	c = append(c, data...)
	c = binary.BigEndian.AppendUint32(c, crc32.ChecksumIEEE(append([]byte(typ), data...)))
	return cat(png[:len(png)-12], c, png[len(png)-12:])
}

// zipInChunk hides a ZIP in an ancillary chunk and sizes the EOCD comment so that it
// ends exactly at EOF (covering the chunk CRC and IEND): a ZIP reader accepts the file.
func zipInChunk(png []byte) []byte {
	z := tf.ZIP([2]string{"x.txt", "ug-test"})
	z = z[:len(z)-2]     // drop the zero comment length
	z = append(z, 16, 0) // comment = CRC (4) + IEND chunk (12)
	data := z
	return insertChunk(png, "zzZz", data)
}

func checkResult(t *testing.T, r Result) {
	t.Helper()
	if len(r.Reasons) == 0 && !slices.Contains(knownTypes, r.Type) {
		t.Fatalf("no reasons and unknown type %q", r.Type)
	}
	for _, c := range r.Reasons {
		if !c.Known() {
			t.Fatalf("unknown reason code %q", c)
		}
	}
}

var knownTypes = []string{TypeJPEG, TypePNG, TypeGIF, TypeWebP, TypeSVG, TypePDF, TypeZIP, TypeDOCX, TypeXLSX, TypePPTX, TypeText}

func FuzzDetect(f *testing.F) {
	for _, s := range [][]byte{tf.PNG(), tf.JPEG(), tf.GIF(2), tf.PDF(), tf.DOCX(), tf.SVG(), tf.Text(), webp(4), tf.AppendZIP(tf.PNG())} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		start := time.Now()
		r := Detect(bytes.NewReader(b), int64(len(b)), Limits{MaxBytes: 1 << 20})
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("detection took %v", d)
		}
		checkResult(t, r)
	})
}

func FuzzPNGWalk(f *testing.F) {
	f.Add(tf.PNG())
	f.Add(flipCRC(tf.PNG()))
	f.Fuzz(func(t *testing.T, b []byte) {
		// Force the PNG walker regardless of the signature to exercise chunk parsing.
		in := cat(sigPNG, b)
		var r Result
		start := time.Now()
		err := walkPNG(bytes.NewReader(in), int64(len(in)), Limits{}.withDefaults(), &r)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("walk took %v", d)
		}
		if err != nil {
			r.fail(err)
			if len(r.Reasons) != 1 || !r.Reasons[0].Known() || r.Reasons[0] == verdict.TypeUnrecognized {
				t.Fatalf("walker error without a specific reason code: %v", err)
			}
		}
	})
}

func TestDeclaredMatches(t *testing.T) {
	cases := []struct {
		declared, detected string
		want               bool
	}{
		{"image/png", TypePNG, true},
		{"IMAGE/PNG", TypePNG, true},
		{"text/csv; charset=utf-8", TypeText, true},
		{"text/markdown", TypeText, true},
		{"text/plain", TypeText, true},
		{"text/html", TypeText, false},
		{"image/jpeg", TypePNG, false},
		{"text/csv", TypePNG, false},
		{"", TypePNG, false},
	}
	for _, c := range cases {
		if got := DeclaredMatches(c.declared, c.detected); got != c.want {
			t.Errorf("DeclaredMatches(%q, %q) = %v", c.declared, c.detected, got)
		}
	}
}
