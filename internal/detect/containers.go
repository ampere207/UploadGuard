package detect

import (
	"bytes"
	"encoding/binary"
	"io"
	"unicode/utf8"

	"github.com/ampere207/uploadguard/internal/verdict"
)

// walkPDF performs the lightweight checks from spec §8.4: header at offset 0 (checked
// by the caller), and `startxref` plus a final `%%EOF` in the tail followed only by
// whitespace. Object-graph validation happens in the sandboxed PDF handler.
func walkPDF(tail []byte) error {
	eof := bytes.LastIndex(tail, []byte("%%EOF"))
	if eof < 0 {
		return verdict.Errorf(verdict.PDFMalformed, "missing %%%%EOF")
	}
	if !bytes.Contains(tail[:eof], []byte("startxref")) {
		return verdict.Errorf(verdict.PDFMalformed, "missing startxref")
	}
	if len(bytes.TrimLeft(tail[eof+5:], "\r\n\t \x00")) != 0 {
		return verdict.Errorf(verdict.TypeAmbiguous, "data after final %%%%EOF")
	}
	return nil
}

const (
	eocdLen       = 22
	cdHeaderLen   = 46
	maxZIPComment = 0xFFFF
)

var (
	sigEOCD    = []byte("PK\x05\x06")
	sigZIP64L  = []byte("PK\x06\x07")
	sigCDEntry = []byte("PK\x01\x02")
)

// ooxmlMain maps an OOXML main part to its MIME type.
var ooxmlMain = map[string]string{
	"word/document.xml":    TypeDOCX,
	"xl/workbook.xml":      TypeXLSX,
	"ppt/presentation.xml": TypePPTX,
}

// walkZIP locates exactly one EOCD with nothing after its comment, rejects ZIP64 and
// prepended data, then walks the central directory (bounded by entry count and the
// CD size) looking only at entry names to classify OOXML. Local-header consistency,
// names and decompression are checked in the sandboxed archive handler.
func walkZIP(r io.ReaderAt, size int64, tail []byte, tailOff int64, lim Limits) (string, error) {
	if size < eocdLen+4 {
		return "", verdict.Errorf(verdict.ZipHeaderMismatch, "too small for a ZIP")
	}
	// The EOCD must lie within the last 22+65535 bytes, which the 64 KiB tail may not
	// fully cover; read that window explicitly (bounded).
	winOff := max(0, size-(eocdLen+maxZIPComment))
	win := tail
	if winOff < tailOff {
		var err error
		if win, err = readAt(r, winOff, size-winOff); err != nil {
			return "", verdict.Errorf(verdict.ZipHeaderMismatch, "read error")
		}
	} else {
		win = tail[winOff-tailOff:]
	}
	if n := bytes.Count(win, sigEOCD); n != 1 {
		return "", verdict.Errorf(verdict.TypeAmbiguous, "%d end-of-central-directory records", n)
	}
	if bytes.Contains(win, sigZIP64L) {
		return "", verdict.Errorf(verdict.ZipEncrypted, "ZIP64 is not supported")
	}
	i := bytes.Index(win, sigEOCD)
	if len(win)-i < eocdLen {
		return "", verdict.Errorf(verdict.ZipHeaderMismatch, "truncated EOCD")
	}
	e := win[i : i+eocdLen]
	eocdOff := winOff + int64(i)
	disk, cdDisk := binary.LittleEndian.Uint16(e[4:6]), binary.LittleEndian.Uint16(e[6:8])
	entriesDisk, entries := binary.LittleEndian.Uint16(e[8:10]), binary.LittleEndian.Uint16(e[10:12])
	cdSize, cdOff := int64(binary.LittleEndian.Uint32(e[12:16])), int64(binary.LittleEndian.Uint32(e[16:20]))
	comment := int64(binary.LittleEndian.Uint16(e[20:22]))
	if eocdOff+eocdLen+comment != size {
		return "", verdict.Errorf(verdict.TypeAmbiguous, "data after ZIP end-of-central-directory")
	}
	if disk != 0 || cdDisk != 0 || entriesDisk != entries {
		return "", verdict.Errorf(verdict.ZipHeaderMismatch, "multi-disk ZIP")
	}
	if entries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOff == 0xFFFFFFFF {
		return "", verdict.Errorf(verdict.ZipEncrypted, "ZIP64 is not supported")
	}
	if int(entries) > lim.MaxZipEntries {
		return "", verdict.Errorf(verdict.ZipBomb, "ZIP entry count exceeds %d", lim.MaxZipEntries)
	}
	if cdOff+cdSize != eocdOff {
		// Gap or overlap between CD and EOCD: prepended/embedded data (polyglot).
		return "", verdict.Errorf(verdict.TypeAmbiguous, "central directory does not end at EOCD")
	}

	s := newSReader(r, size)
	if err := s.skip(cdOff, nil); err != nil {
		return "", verdict.Errorf(verdict.ZipHeaderMismatch, "central directory out of bounds")
	}
	hasCT := false
	mainType := ""
	var h [cdHeaderLen]byte
	var nameBuf [64]byte
	for k := 0; k < int(entries); k++ {
		if s.off+cdHeaderLen > eocdOff {
			return "", verdict.Errorf(verdict.ZipHeaderMismatch, "central directory shorter than entry count")
		}
		if err := s.readFull(h[:]); err != nil || !bytes.Equal(h[:4], sigCDEntry) {
			return "", verdict.Errorf(verdict.ZipHeaderMismatch, "bad central directory entry %d", k)
		}
		nl := int64(binary.LittleEndian.Uint16(h[28:30]))
		rest := nl + int64(binary.LittleEndian.Uint16(h[30:32])) + int64(binary.LittleEndian.Uint16(h[32:34]))
		if s.off+rest > eocdOff {
			return "", verdict.Errorf(verdict.ZipHeaderMismatch, "central directory entry %d overruns", k)
		}
		// Only short names can match the OOXML parts we look for; skip the rest.
		if nl <= int64(len(nameBuf)) {
			name := nameBuf[:nl]
			if err := s.readFull(name); err != nil {
				return "", verdict.Errorf(verdict.ZipHeaderMismatch, "read error")
			}
			if !utf8.Valid(name) {
				return "", verdict.Errorf(verdict.ZipUnsafeName, "entry name is not UTF-8")
			}
			switch n := string(name); {
			case n == "[Content_Types].xml":
				hasCT = true
			case ooxmlMain[n] != "":
				if mainType != "" {
					return "", verdict.Errorf(verdict.TypeAmbiguous, "multiple OOXML main parts")
				}
				mainType = ooxmlMain[n]
			}
			rest -= nl
		}
		if err := s.skip(rest, nil); err != nil {
			return "", verdict.Errorf(verdict.ZipHeaderMismatch, "read error")
		}
	}
	if s.off != eocdOff {
		return "", verdict.Errorf(verdict.ZipHeaderMismatch, "central directory size mismatch")
	}
	if hasCT && mainType != "" {
		return mainType, nil
	}
	return TypeZIP, nil
}

// walkText validates the whole input as UTF-8 text (BOM allowed at start only), with
// no NUL or C0 control characters other than TAB, LF, CR, FF, and a line-length cap.
// If the first significant markup in the head is an <svg> root it is an SVG candidate,
// and any DOCTYPE/ENTITY directive anywhere in it is UG-SVG-001.
func walkText(r io.ReaderAt, size int64, head []byte, lim Limits) (string, error) {
	t := TypeText
	if isSVGCandidate(head) {
		t = TypeSVG
	}
	s := newSReader(r, size)
	line := 0
	var win [9]byte // rolling lowercase window for "<!doctype" / "<!entity"
	first := true
	for {
		c, n, err := s.br.ReadRune()
		if err == io.EOF {
			return t, nil
		}
		if err != nil {
			return "", verdict.Errorf(verdict.TxtEncoding, "read error")
		}
		s.off += int64(n)
		if c == utf8.RuneError && n == 1 {
			return "", verdict.Errorf(verdict.TypeUnrecognized, "not valid UTF-8 at offset %d", s.off-1)
		}
		if c == 0xFEFF {
			if !first {
				return t, verdict.Errorf(verdict.TxtEncoding, "byte-order mark after start")
			}
			first = false
			continue
		}
		first = false
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' || c == 0x7F {
			if s.off <= headSize {
				// Control bytes this early mean binary data, not damaged text.
				return "", verdict.Errorf(verdict.TypeUnrecognized, "binary data at offset %d", s.off-1)
			}
			return t, verdict.Errorf(verdict.TxtEncoding, "control character at offset %d", s.off-1)
		}
		if c == '\n' {
			line = 0
		} else if line += n; line > lim.MaxLineBytes {
			return t, verdict.Errorf(verdict.TxtEncoding, "line exceeds %d bytes", lim.MaxLineBytes)
		}
		if t == TypeSVG {
			copy(win[:], win[1:])
			b := byte(c)
			if c >= 'A' && c <= 'Z' {
				b += 'a' - 'A'
			} else if c >= 0x80 {
				b = 0
			}
			win[8] = b
			if string(win[:]) == "<!doctype" || string(win[1:]) == "<!entity" {
				return t, verdict.Errorf(verdict.SVGDTD, "DTD/entity directive in SVG")
			}
		}
	}
}

// isSVGCandidate reports whether the first element in head (after an optional BOM,
// whitespace, XML declaration, comments and a DOCTYPE) is <svg.
func isSVGCandidate(head []byte) bool {
	b := bytes.TrimPrefix(head, []byte("\xEF\xBB\xBF"))
	for range 64 { // bounded number of prolog items
		b = bytes.TrimLeft(b, " \t\r\n")
		switch {
		case bytes.HasPrefix(b, []byte("<?")):
			i := bytes.Index(b, []byte("?>"))
			if i < 0 {
				return false
			}
			b = b[i+2:]
		case bytes.HasPrefix(b, []byte("<!--")):
			i := bytes.Index(b[4:], []byte("-->"))
			if i < 0 {
				return false
			}
			b = b[4+i+3:]
		case len(b) >= 9 && bytes.EqualFold(b[:9], []byte("<!doctype")):
			i := bytes.IndexAny(b, "[>")
			if i >= 0 && b[i] == '[' { // internal subset: skip to "]" then ">"
				j := bytes.IndexByte(b[i:], ']')
				if j < 0 {
					return false
				}
				i += j
				j = bytes.IndexByte(b[i:], '>')
				if j < 0 {
					return false
				}
				i += j
			}
			if i < 0 {
				return false
			}
			b = b[i+1:]
		default:
			if len(b) < 5 || !bytes.EqualFold(b[:4], []byte("<svg")) {
				return false
			}
			switch b[4] {
			case ' ', '\t', '\r', '\n', '>', '/':
				return true
			}
			return false
		}
	}
	return false
}
