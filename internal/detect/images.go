package detect

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"

	"github.com/ampere207/uploadguard/internal/verdict"
)

// sreader is a buffered sequential reader over [0,size) that tracks its offset.
type sreader struct {
	br  *bufio.Reader
	off int64
}

func newSReader(r io.ReaderAt, size int64) *sreader {
	return &sreader{br: bufio.NewReaderSize(io.NewSectionReader(r, 0, size), 32<<10)}
}

func (s *sreader) readFull(p []byte) error {
	n, err := io.ReadFull(s.br, p)
	s.off += int64(n)
	return err
}

func (s *sreader) byte() (byte, error) {
	b, err := s.br.ReadByte()
	if err == nil {
		s.off++
	}
	return b, err
}

// skip discards n bytes, optionally hashing them.
func (s *sreader) skip(n int64, h io.Writer) error {
	if h == nil {
		h = io.Discard
	}
	k, err := io.CopyN(h, s.br, n)
	s.off += k
	return err
}

func corrupt(err error, what string) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return verdict.Errorf(verdict.ImgCorrupt, "truncated %s", what)
	}
	if err != nil {
		return verdict.Errorf(verdict.ImgCorrupt, "read error in %s", what)
	}
	return verdict.Errorf(verdict.ImgCorrupt, "invalid %s", what)
}

func trailing(off, size int64) error {
	if off != size {
		return verdict.Errorf(verdict.TypeAmbiguous, "%d trailing bytes after end marker", size-off)
	}
	return nil
}

// walkPNG walks every chunk: lengths in bounds, CRCs valid, IHDR first, at least one
// IDAT, IEND last with no trailing bytes, no unknown critical chunks.
func walkPNG(r io.ReaderAt, size int64, lim Limits, res *Result) error {
	s := newSReader(r, size)
	if err := s.skip(int64(len(sigPNG)), nil); err != nil {
		return corrupt(err, "PNG signature")
	}
	var hdr [8]byte
	var crcBuf [4]byte
	sawIDAT := false
	for i := 0; ; i++ {
		if i >= lim.MaxChunks {
			return verdict.Errorf(verdict.ImgCorrupt, "PNG chunk count exceeds %d", lim.MaxChunks)
		}
		if err := s.readFull(hdr[:]); err != nil {
			return corrupt(err, "PNG chunk header")
		}
		n := int64(binary.BigEndian.Uint32(hdr[:4]))
		typ := string(hdr[4:8])
		if n > 1<<31-1 || n+4 > size-s.off {
			return verdict.Errorf(verdict.ImgCorrupt, "PNG chunk %d length out of bounds", i)
		}
		for _, c := range hdr[4:8] {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				return verdict.Errorf(verdict.ImgCorrupt, "PNG chunk %d has invalid type", i)
			}
		}
		if (i == 0) != (typ == "IHDR") {
			return verdict.Errorf(verdict.ImgCorrupt, "IHDR must be the first and only header chunk")
		}
		h := crc32.NewIEEE()
		h.Write(hdr[4:8])
		switch typ {
		case "IHDR":
			if n != 13 {
				return verdict.Errorf(verdict.ImgCorrupt, "IHDR length must be 13")
			}
			var d [13]byte
			if err := s.readFull(d[:]); err != nil {
				return corrupt(err, "IHDR")
			}
			h.Write(d[:])
			w, ht := binary.BigEndian.Uint32(d[0:4]), binary.BigEndian.Uint32(d[4:8])
			if w == 0 || ht == 0 || w > 1<<31-1 || ht > 1<<31-1 {
				return verdict.Errorf(verdict.ImgCorrupt, "IHDR dimensions invalid")
			}
			res.Width, res.Height = int(w), int(ht)
		case "IDAT":
			sawIDAT = true
			fallthrough
		default:
			if typ[0] >= 'A' && typ[0] <= 'Z' && typ != "IDAT" && typ != "PLTE" && typ != "IEND" {
				return verdict.Errorf(verdict.ImgCorrupt, "PNG chunk %d is an unknown critical chunk", i)
			}
			if typ != "IDAT" && typ != "PLTE" && typ != "IEND" {
				res.addSpan(s.off, n) // ancillary chunk data (tEXt, iTXt, eXIf, …)
			}
			if err := s.skip(n, h); err != nil {
				return corrupt(err, "PNG chunk data")
			}
		}
		if err := s.readFull(crcBuf[:]); err != nil {
			return corrupt(err, "PNG CRC")
		}
		if binary.BigEndian.Uint32(crcBuf[:]) != h.Sum32() {
			return verdict.Errorf(verdict.ImgCorrupt, "PNG chunk %d CRC mismatch", i)
		}
		if typ == "IEND" {
			if n != 0 {
				return verdict.Errorf(verdict.ImgCorrupt, "IEND must be empty")
			}
			if !sawIDAT {
				return verdict.Errorf(verdict.ImgCorrupt, "PNG has no IDAT")
			}
			return trailing(s.off, size)
		}
	}
}

// walkJPEG walks marker segments and entropy-coded data up to EOI; requires a SOF
// before the first SOS and at least one SOS; data after EOI is ambiguous.
func walkJPEG(r io.ReaderAt, size int64, lim Limits, res *Result) error {
	s := newSReader(r, size)
	var b2 [2]byte
	if err := s.readFull(b2[:]); err != nil || b2 != [2]byte{0xFF, 0xD8} {
		return corrupt(err, "JPEG SOI")
	}
	sawSOF, sawSOS := false, false
	var m byte
	pending := false // a marker was already read while scanning entropy data
	for seg := 0; ; seg++ {
		if seg >= lim.MaxSegments {
			return verdict.Errorf(verdict.ImgCorrupt, "JPEG segment count exceeds %d", lim.MaxSegments)
		}
		if !pending {
			b, err := s.byte()
			if err != nil || b != 0xFF {
				return corrupt(err, "JPEG marker")
			}
			// Skip fill bytes (each consumes input, so bounded by size).
			for {
				if m, err = s.byte(); err != nil {
					return corrupt(err, "JPEG marker")
				}
				if m != 0xFF {
					break
				}
			}
		}
		pending = false
		switch {
		case m == 0xD9: // EOI
			if !sawSOS {
				return verdict.Errorf(verdict.ImgCorrupt, "JPEG has no scan")
			}
			return trailing(s.off, size)
		case m == 0xD8 || m == 0x00 || (m >= 0xD0 && m <= 0xD7):
			return verdict.Errorf(verdict.ImgCorrupt, "unexpected JPEG marker at offset %d", s.off)
		case m == 0x01: // TEM, standalone
			continue
		}
		if err := s.readFull(b2[:]); err != nil {
			return corrupt(err, "JPEG segment length")
		}
		n := int64(binary.BigEndian.Uint16(b2[:]))
		if n < 2 || n-2 > size-s.off {
			return verdict.Errorf(verdict.ImgCorrupt, "JPEG segment length out of bounds at offset %d", s.off)
		}
		isSOF := m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC
		switch {
		case isSOF:
			if n < 8 {
				return verdict.Errorf(verdict.ImgCorrupt, "JPEG SOF too short")
			}
			var d [5]byte
			if err := s.readFull(d[:]); err != nil {
				return corrupt(err, "JPEG SOF")
			}
			if sawSOF {
				return verdict.Errorf(verdict.ImgCorrupt, "multiple JPEG frames")
			}
			sawSOF = true
			res.Height = int(binary.BigEndian.Uint16(d[1:3]))
			res.Width = int(binary.BigEndian.Uint16(d[3:5]))
			if res.Width == 0 {
				return verdict.Errorf(verdict.ImgCorrupt, "JPEG width is zero")
			}
			if err := s.skip(n-2-5, nil); err != nil {
				return corrupt(err, "JPEG SOF")
			}
		case m == 0xDA: // SOS: header, then entropy-coded data until the next marker
			if !sawSOF {
				return verdict.Errorf(verdict.ImgCorrupt, "JPEG SOS before SOF")
			}
			sawSOS = true
			if err := s.skip(n-2, nil); err != nil {
				return corrupt(err, "JPEG SOS")
			}
			for {
				b, err := s.byte()
				if err != nil {
					return corrupt(err, "JPEG entropy data")
				}
				if b != 0xFF {
					continue
				}
				if m, err = s.byte(); err != nil {
					return corrupt(err, "JPEG entropy data")
				}
				for m == 0xFF { // fill bytes
					if m, err = s.byte(); err != nil {
						return corrupt(err, "JPEG entropy data")
					}
				}
				if m == 0x00 || (m >= 0xD0 && m <= 0xD7) {
					continue // stuffed byte or restart marker
				}
				pending = true
				break
			}
		default:
			if (m >= 0xE0 && m <= 0xEF) || m == 0xFE {
				res.addSpan(s.off, n-2) // APPn / COM metadata
			}
			if err := s.skip(n-2, nil); err != nil {
				return corrupt(err, "JPEG segment")
			}
		}
	}
}

// walkGIF walks the block structure to the trailer, counting frames.
func walkGIF(r io.ReaderAt, size int64, lim Limits, res *Result) error {
	s := newSReader(r, size)
	var hdr [13]byte // 6 signature + 7 logical screen descriptor
	if err := s.readFull(hdr[:]); err != nil {
		return corrupt(err, "GIF header")
	}
	res.Width = int(binary.LittleEndian.Uint16(hdr[6:8]))
	res.Height = int(binary.LittleEndian.Uint16(hdr[8:10]))
	if res.Width == 0 || res.Height == 0 {
		return verdict.Errorf(verdict.ImgCorrupt, "GIF dimensions are zero")
	}
	if hdr[10]&0x80 != 0 {
		if err := s.skip(3<<((hdr[10]&7)+1), nil); err != nil {
			return corrupt(err, "GIF global color table")
		}
	}
	subBlocks := func(what string) error {
		for {
			n, err := s.byte()
			if err != nil {
				return corrupt(err, what)
			}
			if n == 0 {
				return nil
			}
			if err := s.skip(int64(n), nil); err != nil {
				return corrupt(err, what)
			}
		}
	}
	for {
		b, err := s.byte()
		if err != nil {
			return corrupt(err, "GIF block")
		}
		switch b {
		case 0x2C: // image descriptor
			var d [9]byte
			if err := s.readFull(d[:]); err != nil {
				return corrupt(err, "GIF image descriptor")
			}
			if d[8]&0x80 != 0 {
				if err := s.skip(3<<((d[8]&7)+1), nil); err != nil {
					return corrupt(err, "GIF local color table")
				}
			}
			lzw, err := s.byte()
			if err != nil || lzw < 2 || lzw > 8 {
				return corrupt(err, "GIF LZW code size")
			}
			if err := subBlocks("GIF image data"); err != nil {
				return err
			}
			res.Frames++
			if res.Frames > lim.MaxFrames {
				return verdict.Errorf(verdict.ImgFrames, "GIF frame count exceeds %d", lim.MaxFrames)
			}
		case 0x21: // extension
			if _, err := s.byte(); err != nil {
				return corrupt(err, "GIF extension label")
			}
			start := s.off
			if err := subBlocks("GIF extension"); err != nil {
				return err
			}
			res.addSpan(start, s.off-start) // comment/application/plain-text extensions
		case 0x3B: // trailer
			if res.Frames == 0 {
				return verdict.Errorf(verdict.ImgCorrupt, "GIF has no frames")
			}
			return trailing(s.off, size)
		default:
			return verdict.Errorf(verdict.ImgCorrupt, "unknown GIF block at offset %d", s.off-1)
		}
	}
}

// walkWebP checks the RIFF length against the file size and the first chunk FourCC,
// and records non-image chunks (EXIF, XMP, unknown) as metadata spans. Full VP8/VP8L
// validation happens in the sandboxed decoder.
func walkWebP(r io.ReaderAt, head []byte, size int64, res *Result) error {
	if len(head) < 16 {
		return verdict.Errorf(verdict.ImgCorrupt, "truncated WebP header")
	}
	riff := int64(binary.LittleEndian.Uint32(head[4:8])) + 8
	riff += riff & 1
	if riff > size {
		return verdict.Errorf(verdict.ImgCorrupt, "truncated WebP (RIFF length exceeds file)")
	}
	if err := trailing(riff, size); err != nil {
		return err
	}
	switch string(head[12:16]) {
	case "VP8 ", "VP8L", "VP8X":
	default:
		return verdict.Errorf(verdict.ImgCorrupt, "unknown WebP chunk")
	}
	off := int64(12)
	for i := 0; off+8 <= size; i++ {
		if i > 1024 {
			return verdict.Errorf(verdict.ImgCorrupt, "too many WebP chunks")
		}
		h, err := readAt(r, off, 8)
		if err != nil {
			return corrupt(err, "WebP chunk")
		}
		n := int64(binary.LittleEndian.Uint32(h[4:8]))
		if n > size-off-8 {
			return verdict.Errorf(verdict.ImgCorrupt, "WebP chunk overruns file")
		}
		switch string(h[:4]) {
		case "VP8 ", "VP8L", "VP8X", "ALPH", "ANIM", "ANMF":
		default:
			res.addSpan(off+8, n)
		}
		off += 8 + n + n&1
	}
	return nil
}
