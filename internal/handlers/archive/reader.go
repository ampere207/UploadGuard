package archive

import (
	"io"
	"strings"

	"github.com/ampere207/uploadguard/internal/verdict"
)

// Reader is a validated ZIP container for handlers of ZIP-based formats (OOXML). Open
// applies every structural check of the ZIP handler (single EOCD, central directory
// vs. local-header walk, names, entry types, encryption and methods, case-insensitive
// collisions); entries are only ever decompressed into memory with actual-byte caps.
type Reader struct {
	in     io.ReaderAt
	byName map[string]*entry
	names  []string
	total  int64
	totalC int64
	maxRat int64
	maxTot int64
}

// Open validates the container. maxTotal and maxRatio bound everything later read.
func Open(in io.ReaderAt, size int64, maxEntries int, maxTotal int64, maxRatio int) (*Reader, error) {
	entries, _, err := parseZIP(in, size, maxEntries)
	if err != nil {
		return nil, err
	}
	r := &Reader{in: in, byName: map[string]*entry{}, maxRat: int64(maxRatio), maxTot: maxTotal}
	seen := map[string]bool{}
	for _, e := range entries {
		for _, check := range []func(*entry) error{checkName, checkType, checkMethod} {
			if err := check(e); err != nil {
				return nil, err
			}
		}
		k := strings.ToLower(strings.TrimSuffix(e.name, "/"))
		if seen[k] {
			return nil, zerr(verdict.ZipUnsafeName, "case-insensitive name collision")
		}
		seen[k] = true
		if !strings.HasSuffix(e.name, "/") {
			r.byName[e.name] = e
			r.names = append(r.names, e.name)
		}
	}
	return r, nil
}

// Names lists regular entries in central-directory order.
func (r *Reader) Names() []string { return r.names }

// Has reports whether an entry exists.
func (r *Reader) Has(name string) bool { _, ok := r.byName[name]; return ok }

// Read decompresses one entry (at most limit bytes), enforcing the container-wide
// total and ratio budgets. Errors carry ZIP reason codes.
func (r *Reader) Read(name string, limit int64) ([]byte, error) {
	e, ok := r.byName[name]
	if !ok {
		return nil, zerr(verdict.ZipHeaderMismatch, "no such entry")
	}
	data, err := inflate(r.in, e, min(limit, r.maxTot-r.total))
	if err != nil {
		return nil, err
	}
	r.total += int64(len(data))
	r.totalC += e.csize
	if r.total > r.maxTot || r.total > r.maxRat*max(r.totalC, 1) {
		return nil, zerr(verdict.ZipBomb, "decompression budget exceeded")
	}
	return data, nil
}
