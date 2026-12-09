package image

import (
	"bytes"
	"encoding/binary"
	"io"
	"sort"

	"github.com/ampere207/uploadguard/internal/detect"
)

// Bounds for metadata scanning. Inputs were already structurally validated by
// detect, but this code still never trusts declared lengths.
const (
	maxMetaSegments = 4096
	maxEXIFEntries  = 512
	maxRIFFChunks   = 256
	maxGIFBlocks    = 1 << 16
)

// metaInfo is what the metadata scan found. Everything listed is dropped by
// re-encoding; the scan exists for explainability (Removed) and EXIF orientation.
type metaInfo struct {
	categories  map[string]bool
	orientation int // 1..8, 0 if absent
}

func (m *metaInfo) add(c string) {
	if m.categories == nil {
		m.categories = map[string]bool{}
	}
	m.categories[c] = true
}

func (m *metaInfo) list() []string {
	out := make([]string, 0, len(m.categories))
	for c := range m.categories {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func readN(r io.ReaderAt, off, n, size int64) []byte {
	if off < 0 || n <= 0 || off+n > size {
		return nil
	}
	b := make([]byte, n)
	if k, _ := r.ReadAt(b, off); int64(k) != n {
		return nil
	}
	return b
}

// scanMeta inventories metadata for the given (already detected) type.
func scanMeta(typ string, r io.ReaderAt, size int64) metaInfo {
	var m metaInfo
	switch typ {
	case detect.TypeJPEG:
		scanJPEG(r, size, &m)
	case detect.TypePNG:
		scanPNG(r, size, &m)
	case detect.TypeGIF:
		scanGIF(r, size, &m)
	case detect.TypeWebP:
		scanWebP(r, size, &m)
	}
	return m
}

func scanJPEG(r io.ReaderAt, size int64, m *metaInfo) {
	off := int64(2)
	for i := 0; i < maxMetaSegments; i++ {
		h := readN(r, off, 4, size)
		if h == nil || h[0] != 0xFF {
			return
		}
		mk := h[1]
		if mk == 0xDA || mk == 0xD9 { // SOS / EOI: metadata segments precede the scan
			return
		}
		n := int64(binary.BigEndian.Uint16(h[2:4]))
		if n < 2 {
			return
		}
		body := off + 4
		switch {
		case mk == 0xE1:
			seg := readN(r, body, n-2, size) // ≤ 65533 bytes by construction
			switch {
			case bytes.HasPrefix(seg, []byte("Exif\x00\x00")):
				m.add("exif")
				o, gps := parseEXIF(seg[6:])
				if gps {
					m.add("gps")
				}
				if m.orientation == 0 {
					m.orientation = o
				}
			case bytes.HasPrefix(seg, []byte("http://ns.adobe.com/")):
				m.add("xmp")
			}
		case mk == 0xE2:
			if p := readN(r, body, min(n-2, 12), size); bytes.HasPrefix(p, []byte("ICC_PROFILE")) {
				m.add("icc")
			}
		case mk == 0xED:
			m.add("iptc")
		case mk == 0xFE:
			m.add("comment")
		case mk >= 0xE3 && mk <= 0xEF:
			m.add("app_segment")
		}
		off = body + n - 2
	}
}

// parseEXIF reads IFD0 of a TIFF structure for Orientation (0x0112) and the GPS IFD
// pointer (0x8825). Every offset is bounds-checked; malformed data yields zero values.
func parseEXIF(t []byte) (orientation int, gps bool) {
	if len(t) < 8 {
		return 0, false
	}
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 0, false
	}
	if bo.Uint16(t[2:4]) != 42 {
		return 0, false
	}
	ifd := int64(bo.Uint32(t[4:8]))
	if ifd < 8 || ifd+2 > int64(len(t)) {
		return 0, false
	}
	n := int(bo.Uint16(t[ifd : ifd+2]))
	for i := 0; i < n && i < maxEXIFEntries; i++ {
		e := ifd + 2 + int64(i)*12
		if e+12 > int64(len(t)) {
			break
		}
		tag, typ, cnt := bo.Uint16(t[e:e+2]), bo.Uint16(t[e+2:e+4]), bo.Uint32(t[e+4:e+8])
		switch {
		case tag == 0x0112 && typ == 3 && cnt == 1:
			if v := int(bo.Uint16(t[e+8 : e+10])); v >= 1 && v <= 8 {
				orientation = v
			}
		case tag == 0x8825:
			gps = true
		}
	}
	return orientation, gps
}

func scanPNG(r io.ReaderAt, size int64, m *metaInfo) {
	off := int64(8)
	for i := 0; i < detect.DefaultMaxChunks; i++ {
		h := readN(r, off, 8, size)
		if h == nil {
			return
		}
		n := int64(binary.BigEndian.Uint32(h[:4]))
		switch string(h[4:8]) {
		case "eXIf":
			m.add("exif")
		case "iCCP", "sRGB", "gAMA", "cHRM":
			m.add("icc")
		case "tEXt", "zTXt":
			m.add("text")
		case "iTXt":
			if k := readN(r, off+8, min(n, 17), size); bytes.Equal(k, []byte("XML:com.adobe.xmp")) {
				m.add("xmp")
			} else {
				m.add("text")
			}
		case "tIME":
			m.add("timestamp")
		case "IEND":
			return
		}
		off += 12 + n
	}
}

func scanGIF(r io.ReaderAt, size int64, m *metaInfo) {
	h := readN(r, 0, 13, size)
	if h == nil {
		return
	}
	off := int64(13)
	if h[10]&0x80 != 0 {
		off += 3 << ((h[10] & 7) + 1)
	}
	skipSub := func(o int64) int64 {
		for i := 0; i < maxGIFBlocks; i++ {
			b := readN(r, o, 1, size)
			if b == nil {
				return -1
			}
			o++
			if b[0] == 0 {
				return o
			}
			o += int64(b[0])
		}
		return -1
	}
	for i := 0; i < maxGIFBlocks && off >= 0; i++ {
		b := readN(r, off, 2, size)
		if b == nil {
			return
		}
		switch b[0] {
		case 0x21:
			switch b[1] {
			case 0xFE:
				m.add("comment")
			case 0xFF:
				if id := readN(r, off+3, 11, size); bytes.Equal(id, []byte("XMP DataXMP")) {
					m.add("xmp")
				}
			}
			off = skipSub(off + 2)
		case 0x2C:
			d := readN(r, off+1, 9, size)
			if d == nil {
				return
			}
			off += 10
			if d[8]&0x80 != 0 {
				off += 3 << ((d[8] & 7) + 1)
			}
			off = skipSub(off + 1)
		default:
			return
		}
	}
}

func scanWebP(r io.ReaderAt, size int64, m *metaInfo) {
	off := int64(12)
	for i := 0; i < maxRIFFChunks; i++ {
		h := readN(r, off, 8, size)
		if h == nil {
			return
		}
		switch string(h[:4]) {
		case "EXIF":
			m.add("exif")
		case "XMP ":
			m.add("xmp")
		case "ICCP":
			m.add("icc")
		}
		n := int64(binary.LittleEndian.Uint32(h[4:8]))
		off += 8 + n + n&1
	}
}
