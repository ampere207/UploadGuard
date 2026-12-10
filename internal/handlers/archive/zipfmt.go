package archive

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/ampere207/uploadguard/internal/verdict"
)

const (
	eocdLen      = 22
	cdHeaderLen  = 46
	lhHeaderLen  = 30
	maxComment   = 0xFFFF
	flagEncrypt  = 1 << 0
	flagDataDesc = 1 << 3
	flagStrong   = 1 << 6
	flagUTF8     = 1 << 11
	methodStore  = 0
	methodFlate  = 8
	maxNameLen   = 255
)

var (
	sigEOCD = []byte("PK\x05\x06")
	sigCD   = []byte("PK\x01\x02")
	sigLH   = []byte("PK\x03\x04")
	sigDD   = []byte("PK\x07\x08")
)

// entry is one central-directory record plus what the local-header walk found.
type entry struct {
	name         string
	madeBy       uint16
	flags        uint16
	method       uint16
	modTime      uint16
	modDate      uint16
	crc          uint32
	csize, usize int64
	extAttrs     uint32
	cdExtra      int
	cdComment    int
	lhOffset     int64
	dataOffset   int64 // set by the local-header walk
	lhExtra      int
}

func zerr(c verdict.ReasonCode, msg string) error { return verdict.Errorf(c, "%s", msg) }

func readAt(r io.ReaderAt, off, n, size int64) ([]byte, bool) {
	if off < 0 || n < 0 || off+n > size {
		return nil, false
	}
	b := make([]byte, n)
	if k, _ := r.ReadAt(b, off); int64(k) != n {
		return nil, false
	}
	return b, true
}

// parseZIP reads the EOCD and central directory and walks every local header in file
// order. Everything is cross-checked; the returned entries are safe to decompress
// using dataOffset/csize. maxEntries bounds the work.
func parseZIP(r io.ReaderAt, size int64, maxEntries int) ([]*entry, int, error) {
	win := min(size, eocdLen+maxComment)
	tail, ok := readAt(r, size-win, win, size)
	if !ok {
		return nil, 0, zerr(verdict.ZipHeaderMismatch, "truncated archive")
	}
	if bytes.Count(tail, sigEOCD) != 1 {
		return nil, 0, zerr(verdict.TypeAmbiguous, "not exactly one EOCD")
	}
	i := bytes.Index(tail, sigEOCD)
	if len(tail)-i < eocdLen {
		return nil, 0, zerr(verdict.ZipHeaderMismatch, "truncated EOCD")
	}
	e := tail[i : i+eocdLen]
	eocdOff := size - win + int64(i)
	le := binary.LittleEndian
	n := int(le.Uint16(e[10:12]))
	cdSize, cdOff := int64(le.Uint32(e[12:16])), int64(le.Uint32(e[16:20]))
	comment := int(le.Uint16(e[20:22]))
	if le.Uint16(e[4:6]) != 0 || le.Uint16(e[6:8]) != 0 || int(le.Uint16(e[8:10])) != n {
		return nil, 0, zerr(verdict.ZipHeaderMismatch, "multi-disk archive")
	}
	if n == 0xFFFF || cdSize == 0xFFFFFFFF || cdOff == 0xFFFFFFFF {
		return nil, 0, zerr(verdict.ZipEncrypted, "ZIP64 not supported")
	}
	if eocdOff+eocdLen+int64(comment) != size || cdOff+cdSize != eocdOff {
		return nil, 0, zerr(verdict.TypeAmbiguous, "data outside the archive structure")
	}
	if n > maxEntries {
		return nil, 0, zerr(verdict.ZipBomb, "too many entries")
	}

	entries := make([]*entry, 0, n)
	off := cdOff
	for k := 0; k < n; k++ {
		h, ok := readAt(r, off, cdHeaderLen, eocdOff)
		if !ok || !bytes.Equal(h[:4], sigCD) {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "bad central directory entry")
		}
		nl, xl, cl := int64(le.Uint16(h[28:30])), int(le.Uint16(h[30:32])), int(le.Uint16(h[32:34]))
		if le.Uint16(h[34:36]) != 0 {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "multi-disk entry")
		}
		name, ok := readAt(r, off+cdHeaderLen, nl, eocdOff)
		if !ok {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "central directory overrun")
		}
		en := &entry{
			name: string(name), madeBy: le.Uint16(h[4:6]), flags: le.Uint16(h[8:10]), method: le.Uint16(h[10:12]),
			modTime: le.Uint16(h[12:14]), modDate: le.Uint16(h[14:16]), crc: le.Uint32(h[16:20]),
			csize: int64(le.Uint32(h[20:24])), usize: int64(le.Uint32(h[24:28])),
			extAttrs: le.Uint32(h[38:42]), lhOffset: int64(le.Uint32(h[42:46])), cdExtra: xl, cdComment: cl,
		}
		if en.csize == 0xFFFFFFFF || en.usize == 0xFFFFFFFF || en.lhOffset == 0xFFFFFFFF {
			return nil, 0, zerr(verdict.ZipEncrypted, "ZIP64 entry not supported")
		}
		entries = append(entries, en)
		off += cdHeaderLen + nl + int64(xl) + int64(cl)
	}
	if off != eocdOff {
		return nil, 0, zerr(verdict.ZipHeaderMismatch, "central directory size mismatch")
	}

	// Sequential local-header walk: entries must tile [0, cdOff) exactly, in order.
	byOffset := make([]*entry, len(entries))
	copy(byOffset, entries)
	sortByOffset(byOffset)
	expect := int64(0)
	for _, en := range byOffset {
		if en.lhOffset != expect {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "gap, overlap or hidden data between entries")
		}
		h, ok := readAt(r, en.lhOffset, lhHeaderLen, cdOff)
		if !ok || !bytes.Equal(h[:4], sigLH) {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "bad local header")
		}
		nl, xl := int64(le.Uint16(h[26:28])), int64(le.Uint16(h[28:30]))
		lname, ok := readAt(r, en.lhOffset+lhHeaderLen, nl, cdOff)
		if !ok || string(lname) != en.name {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "local/central name mismatch")
		}
		lflags, lmethod := le.Uint16(h[6:8]), le.Uint16(h[8:10])
		if lmethod != en.method || (lflags&(flagEncrypt|flagDataDesc|flagUTF8)) != (en.flags&(flagEncrypt|flagDataDesc|flagUTF8)) {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "local/central method or flags mismatch")
		}
		lcrc, lcs, lus := le.Uint32(h[14:18]), int64(le.Uint32(h[18:22])), int64(le.Uint32(h[22:26]))
		en.dataOffset = en.lhOffset + lhHeaderLen + nl + xl
		en.lhExtra = int(xl)
		next := en.dataOffset + en.csize
		if next > cdOff {
			return nil, 0, zerr(verdict.ZipHeaderMismatch, "entry data overruns central directory")
		}
		if en.flags&flagDataDesc == 0 {
			if lcrc != en.crc || lcs != en.csize || lus != en.usize {
				return nil, 0, zerr(verdict.ZipHeaderMismatch, "local/central sizes or CRC mismatch")
			}
		} else {
			if (lcrc != 0 && lcrc != en.crc) || (lcs != 0 && lcs != en.csize) || (lus != 0 && lus != en.usize) {
				return nil, 0, zerr(verdict.ZipHeaderMismatch, "local/central sizes or CRC mismatch")
			}
			dd, ok := readAt(r, next, 16, cdOff)
			if ok && bytes.Equal(dd[:4], sigDD) {
				dd = dd[4:]
				next += 16
			} else if dd, ok = readAt(r, next, 12, cdOff); ok {
				next += 12
			} else {
				return nil, 0, zerr(verdict.ZipHeaderMismatch, "truncated data descriptor")
			}
			if le.Uint32(dd[0:4]) != en.crc || int64(le.Uint32(dd[4:8])) != en.csize || int64(le.Uint32(dd[8:12])) != en.usize {
				return nil, 0, zerr(verdict.ZipHeaderMismatch, "data descriptor mismatch")
			}
		}
		expect = next
	}
	if expect != cdOff {
		return nil, 0, zerr(verdict.ZipHeaderMismatch, "hidden data before central directory")
	}
	return entries, comment, nil
}

func sortByOffset(es []*entry) {
	for i := 1; i < len(es); i++ { // insertion sort: n ≤ maxEntries, avoids sort import churn
		for j := i; j > 0 && es[j].lhOffset < es[j-1].lhOffset; j-- {
			es[j], es[j-1] = es[j-1], es[j]
		}
	}
}

// checkName enforces spec §8.7.4 step 4 on one raw entry name.
func checkName(e *entry) error {
	n := e.name
	bad := func() error { return zerr(verdict.ZipUnsafeName, "unsafe entry name") }
	if n == "" || len(n) > maxNameLen || !utf8.ValidString(n) {
		return bad()
	}
	if e.flags&flagUTF8 == 0 {
		for i := 0; i < len(n); i++ {
			if n[i] >= 0x80 { // CP437 vs UTF-8 is ambiguous
				return bad()
			}
		}
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7F || r == '\\' || r == ':' {
			return bad()
		}
	}
	if strings.HasPrefix(n, "/") {
		return bad()
	}
	segs := strings.Split(strings.TrimSuffix(n, "/"), "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return bad()
		}
	}
	return nil
}

// checkType rejects symlinks and special files (Unix modes) → UG-ZIP-002.
func checkType(e *entry) error {
	if e.madeBy>>8 == 3 { // Unix
		switch (e.extAttrs >> 16) & 0xF000 {
		case 0, 0x8000, 0x4000: // unset, regular, directory
		default:
			return zerr(verdict.ZipSpecialEntry, "symlink or special entry")
		}
	}
	if strings.HasSuffix(e.name, "/") && (e.usize != 0 || e.csize > 2) {
		return zerr(verdict.ZipSpecialEntry, "directory entry with data")
	}
	return nil
}

// checkMethod rejects encryption and unsupported compression → UG-ZIP-003.
func checkMethod(e *entry) error {
	if e.flags&(flagEncrypt|flagStrong) != 0 {
		return zerr(verdict.ZipEncrypted, "encrypted entry")
	}
	if e.method != methodStore && e.method != methodFlate {
		return zerr(verdict.ZipEncrypted, "unsupported compression method")
	}
	if e.method == methodStore && e.csize != e.usize {
		return zerr(verdict.ZipHeaderMismatch, "stored entry size mismatch")
	}
	return nil
}
