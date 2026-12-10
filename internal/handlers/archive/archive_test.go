package archive

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/ampere207/uploadguard/internal/detect"
	imgh "github.com/ampere207/uploadguard/internal/handlers/image"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func cfg(mode string) Config {
	return Config{MaxDepth: 1, MaxEntries: 50, MaxTotal: 64 << 20, MaxEntry: 32 << 20, MaxRatio: 100, Mode: mode,
		AllowedTypes: []string{detect.TypePNG, detect.TypeJPEG, detect.TypeText, detect.TypePDF, detect.TypeZIP},
		Image: &imgh.Config{MaxWidth: 4096, MaxHeight: 4096, MaxPixels: 4_000_000, GIFMode: "first_frame", MaxFrames: 10,
			Output: "auto", JPEGQuality: 85, ApplyEXIFOrientation: true}}
}

type ent struct {
	name   string
	data   []byte
	mutate func(*zip.FileHeader)
}

func build(t testing.TB, es ...ent) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range es {
		fh := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mutate != nil {
			e.mutate(fh)
		}
		f, err := w.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		f.Write(e.data)
	}
	w.Close()
	return b.Bytes()
}

// raw writes an entry without compression, with header fields as given.
func raw(t testing.TB, name string, method uint16, flags uint16, data []byte, declaredC uint64) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	fh := &zip.FileHeader{Name: name, Method: method, Flags: flags, CRC32: crc32.ChecksumIEEE(data),
		CompressedSize64: declaredC, UncompressedSize64: uint64(len(data))}
	f, err := w.CreateRaw(fh)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(data)
	w.Close()
	return b.Bytes()
}

func patchLocalName(z []byte) []byte {
	c := slices.Clone(z)
	c[30] ^= 0x01 // first byte of the first local header's name
	return c
}

func TestProcess(t *testing.T) {
	png, jpg := tf.PNG(), tf.JPEG()
	bomb := bytes.Repeat([]byte{0}, 8<<20)
	cases := []struct {
		name    string
		in      []byte
		mode    string
		verdict verdict.Verdict
		code    verdict.ReasonCode
		entries []string
	}{
		{"images re-encoded", build(t, ent{name: "a/photo.png", data: png}, ent{name: "b.jpeg", data: jpg}), "strict", verdict.Clean, "", []string{"a/photo.jpg", "b.jpg"}},
		{"directory entries ok", build(t, ent{name: "dir/", data: nil}, ent{name: "dir/x.png", data: png}), "strict", verdict.Clean, "", []string{"dir/x.jpg"}},
		{"traversal ../", build(t, ent{name: "../evil.png", data: png}), "strict", verdict.Rejected, verdict.ZipUnsafeName, nil},
		{"absolute path", build(t, ent{name: "/etc/x.png", data: png}), "strict", verdict.Rejected, verdict.ZipUnsafeName, nil},
		{"backslash", build(t, ent{name: `a\..\x.png`, data: png}), "strict", verdict.Rejected, verdict.ZipUnsafeName, nil},
		{"drive letter", build(t, ent{name: "C:/x.png", data: png}), "strict", verdict.Rejected, verdict.ZipUnsafeName, nil},
		{"dot segment", build(t, ent{name: "a/./x.png", data: png}), "strict", verdict.Rejected, verdict.ZipUnsafeName, nil},
		{"NUL in name", build(t, ent{name: "x\x00.png", data: png}), "strict", verdict.Rejected, verdict.ZipUnsafeName, nil},
		{"case collision", build(t, ent{name: "A.png", data: png}, ent{name: "a.PNG", data: png}), "strict", verdict.Rejected, verdict.ZipUnsafeName, nil},
		{"symlink", build(t, ent{name: "link", data: []byte("/etc/passwd"), mutate: func(fh *zip.FileHeader) { fh.SetMode(fs.ModeSymlink | 0o777) }}), "strict", verdict.Rejected, verdict.ZipSpecialEntry, nil},
		{"encrypted flag", raw(t, "x.png", zip.Store, 0x1, png, uint64(len(png))), "strict", verdict.Rejected, verdict.ZipEncrypted, nil},
		{"unsupported method", raw(t, "x.png", 99, 0, png, uint64(len(png))), "strict", verdict.Rejected, verdict.ZipEncrypted, nil},
		{"local/central name mismatch", patchLocalName(build(t, ent{name: "x.png", data: png})), "strict", verdict.Rejected, verdict.ZipHeaderMismatch, nil},
		{"hidden data after entry", raw(t, "x.png", zip.Store, 0, append(slices.Clone(png), "hidden"...), uint64(len(png))), "strict", verdict.Rejected, verdict.ZipHeaderMismatch, nil},
		{"ratio bomb", build(t, ent{name: "zeros.txt", data: bomb}), "strict", verdict.Rejected, verdict.ZipBomb, nil},
		{"nested archive", build(t, ent{name: "inner.zip", data: build(t, ent{name: "x.png", data: png})}), "drop_disallowed", verdict.Rejected, verdict.ZipDepth, nil},
		{"too many entries", build(t, manyEntries(png, 60)...), "strict", verdict.Rejected, verdict.ZipBomb, nil},
		{"data after EOCD", append(build(t, ent{name: "x.png", data: png}), "tail"...), "strict", verdict.Rejected, verdict.TypeAmbiguous, nil},
		{"prepended data (polyglot)", append([]byte("GIF89a-junk"), build(t, ent{name: "x.png", data: png})...), "strict", verdict.Rejected, "", nil},
		{"strict: unsupported type", build(t, ent{name: "x.png", data: png}, ent{name: "doc.pdf", data: tf.PDF()}), "strict", verdict.Rejected, verdict.TypeNoHandler, nil},
		{"drop: unsupported + disallowed dropped", build(t, ent{name: "x.png", data: png}, ent{name: "doc.pdf", data: tf.PDF()}, ent{name: "a.gif", data: tf.GIF(1)}), "drop_disallowed", verdict.Sanitized, "", []string{"x.jpg"}},
		{"drop: nothing left", build(t, ent{name: "doc.pdf", data: tf.PDF()}), "drop_disallowed", verdict.Rejected, verdict.TypeNoHandler, nil},
		{"invalid image entry strict", build(t, ent{name: "x.png", data: png[:40]}), "strict", verdict.Rejected, verdict.ImgCorrupt, nil},
		{"rename collision", build(t, ent{name: "a.png", data: png}, ent{name: "a.jpeg", data: jpg}), "strict", verdict.Clean, "", []string{"a-2.jpg", "a.jpg"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			res := Process(cfg(c.mode), bytes.NewReader(c.in), int64(len(c.in)), &out)
			if res.Verdict != c.verdict {
				t.Fatalf("verdict %s %v, want %s", res.Verdict, res.Reasons, c.verdict)
			}
			if c.code != "" && !slices.Contains(res.Reasons, c.code) {
				t.Fatalf("reasons %v, want %s", res.Reasons, c.code)
			}
			if res.Verdict == verdict.Rejected {
				if len(res.Reasons) == 0 || out.Len() != 0 {
					t.Fatal("rejection must have reasons and no output")
				}
				return
			}
			o := out.Bytes()
			zr, err := zip.NewReader(bytes.NewReader(o), int64(len(o)))
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, f := range zr.File {
				names = append(names, f.Name)
				if len(f.Extra) != 0 || f.Comment != "" || f.Method != zip.Deflate {
					t.Fatalf("entry %s not canonical", f.Name)
				}
			}
			if !slices.Equal(names, c.entries) {
				t.Fatalf("entries %v, want %v", names, c.entries)
			}
			if d := detect.Detect(bytes.NewReader(o), int64(len(o)), detect.Limits{}); !d.OK() || d.Type != detect.TypeZIP {
				t.Fatalf("output does not re-detect as zip: %+v", d)
			}
			if err := Verify(cfg(c.mode), bytes.NewReader(o), int64(len(o))); err != nil {
				t.Fatalf("Verify rejects own output: %v", err)
			}
			// Re-processing our own output keeps the same structure (names, count).
			var out2 bytes.Buffer
			if r2 := Process(cfg(c.mode), bytes.NewReader(o), int64(len(o)), &out2); r2.Verdict == verdict.Rejected || r2.Stats.Entries != len(names) {
				t.Fatalf("re-process of canonical output: %s %v", r2.Verdict, r2.Reasons)
			}
		})
	}
}

func manyEntries(png []byte, n int) []ent {
	var es []ent
	for i := 0; i < n; i++ {
		es = append(es, ent{name: "f" + strings.Repeat("x", i) + ".png", data: png})
	}
	return es
}

func TestVerifyRejectsNonCanonical(t *testing.T) {
	png := tf.PNG()
	for name, z := range map[string][]byte{
		"original names/ext":    build(t, ent{name: "x.png", data: png}),
		"stored entry":          raw(t, "x.png", zip.Store, 0, png, uint64(len(png))),
		"comment-free but text": build(t, ent{name: "x.jpg", data: []byte("not an image")}),
	} {
		if Verify(cfg("strict"), bytes.NewReader(z), int64(len(z))) == nil {
			t.Errorf("%s: Verify accepted a non-canonical archive", name)
		}
	}
}

func FuzzZIP(f *testing.F) {
	png := tf.PNG()
	f.Add(build(f, ent{name: "a.png", data: png}))
	f.Add(build(f, ent{name: "../x", data: []byte("x")}))
	f.Add(raw(f, "x.png", zip.Store, 0, png, uint64(len(png))))
	c := cfg("drop_disallowed")
	c.MaxTotal, c.MaxEntry = 4<<20, 2<<20
	f.Fuzz(func(t *testing.T, b []byte) {
		var out bytes.Buffer
		res := Process(c, bytes.NewReader(b), int64(len(b)), &out)
		if res.Verdict == verdict.Rejected {
			if len(res.Reasons) == 0 {
				t.Fatal("rejected without reason")
			}
			return
		}
		o := out.Bytes()
		if err := Verify(c, bytes.NewReader(o), int64(len(o))); err != nil {
			t.Fatalf("output fails Verify: %v", err)
		}
		// §14.2 property 5: output within the total budget.
		if int64(len(o)) > c.MaxTotal+1<<20 {
			t.Fatalf("output %d bytes over budget", len(o))
		}
		// §14.2 property 3 (structural): re-processing keeps the entry set.
		var again bytes.Buffer
		if r2 := Process(c, bytes.NewReader(o), int64(len(o)), &again); r2.Verdict == verdict.Rejected || r2.Stats.Entries != res.Stats.Entries {
			t.Fatalf("re-processing canonical output: %s %v (%d vs %d entries)", r2.Verdict, r2.Reasons, r2.Stats.Entries, res.Stats.Entries)
		}
	})
}
