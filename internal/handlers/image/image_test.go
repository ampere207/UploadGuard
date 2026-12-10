package image

import (
	"bytes"
	"encoding/binary"
	stdimage "image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"slices"
	"testing"

	"github.com/ampere207/uploadguard/internal/detect"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func cfg() Config {
	return Config{MaxWidth: 4096, MaxHeight: 4096, MaxPixels: 4_000_000, GIFMode: "first_frame", MaxFrames: 10,
		Output: "auto", JPEGQuality: 85, ApplyEXIFOrientation: true}
}

func pic(w, h int, alpha uint8) *stdimage.NRGBA {
	m := stdimage.NewNRGBA(stdimage.Rect(0, 0, w, h))
	for i := 0; i < len(m.Pix); i += 4 {
		m.Pix[i], m.Pix[i+1], m.Pix[i+2], m.Pix[i+3] = byte(i), 100, 200, alpha
	}
	return m
}

func encPNG(m stdimage.Image) []byte { var b bytes.Buffer; _ = png.Encode(&b, m); return b.Bytes() }
func encJPEG(m stdimage.Image) []byte {
	var b bytes.Buffer
	_ = jpeg.Encode(&b, m, &jpeg.Options{Quality: 90})
	return b.Bytes()
}

// withEXIF inserts an APP1/Exif segment (orientation o, optional GPS pointer) after SOI.
func withEXIF(j []byte, o uint16, gps bool) []byte {
	n := uint16(1)
	if gps {
		n = 2
	}
	t := []byte("II*\x00\x08\x00\x00\x00")
	t = binary.LittleEndian.AppendUint16(t, n)
	t = binary.LittleEndian.AppendUint16(t, 0x0112)
	t = binary.LittleEndian.AppendUint16(t, 3)
	t = binary.LittleEndian.AppendUint32(t, 1)
	t = binary.LittleEndian.AppendUint32(t, uint32(o))
	if gps {
		t = binary.LittleEndian.AppendUint16(t, 0x8825)
		t = binary.LittleEndian.AppendUint16(t, 4)
		t = binary.LittleEndian.AppendUint32(t, 1)
		t = binary.LittleEndian.AppendUint32(t, 0)
	}
	t = append(t, 0, 0, 0, 0)
	seg := append([]byte("Exif\x00\x00"), t...)
	app := append([]byte{0xFF, 0xE1}, binary.BigEndian.AppendUint16(nil, uint16(len(seg)+2))...)
	return slices.Concat(j[:2], app, seg, j[2:])
}

func run(t *testing.T, c Config, in []byte, typ string) (verdict.Result, []verdict.OutputMeta, [][]byte) {
	t.Helper()
	names := VariantNames(c)
	bufs := make([]*bytes.Buffer, len(names))
	outs := make([]Output, len(names))
	for i, n := range names {
		bufs[i] = &bytes.Buffer{}
		outs[i] = Output{Variant: n, W: bufs[i]}
	}
	res, metas := Process(c, bytes.NewReader(in), int64(len(in)), typ, outs)
	var raw [][]byte
	for _, b := range bufs {
		raw = append(raw, b.Bytes())
	}
	return res, metas, raw
}

func TestProcess(t *testing.T) {
	opaque, alpha := pic(40, 20, 255), pic(40, 20, 128)
	animated := tf.GIF(3)
	big := cfg()
	big.MaxWidth = 10
	resize := cfg()
	resize.MaxLongEdge, resize.Variants = 16, []int{8}
	floor := resize
	floor.MinLongEdgePreserve = 32
	rejectAnim := cfg()
	rejectAnim.GIFMode = "reject_animated"

	cases := []struct {
		name    string
		c       Config
		in      []byte
		typ     string
		verdict verdict.Verdict
		code    verdict.ReasonCode
		outType string
		w, h    int
		removed []string
	}{
		{"png opaque → jpeg", cfg(), encPNG(opaque), detect.TypePNG, verdict.Clean, "", detect.TypeJPEG, 40, 20, nil},
		{"png alpha → png", cfg(), encPNG(alpha), detect.TypePNG, verdict.Clean, "", detect.TypePNG, 40, 20, nil},
		{"jpeg exif orientation 6 + gps", cfg(), withEXIF(encJPEG(opaque), 6, true), detect.TypeJPEG, verdict.Sanitized, "", detect.TypeJPEG, 20, 40, []string{"exif", "gps"}},
		{"jpeg exif orientation off", func() Config { c := cfg(); c.ApplyEXIFOrientation = false; return c }(), withEXIF(encJPEG(opaque), 6, false), detect.TypeJPEG, verdict.Sanitized, "", detect.TypeJPEG, 40, 20, []string{"exif"}},
		{"gif animated → first frame", cfg(), animated, detect.TypeGIF, verdict.Sanitized, "", detect.TypeJPEG, 8, 8, []string{"extra_frames"}},
		{"gif reject_animated", rejectAnim, animated, detect.TypeGIF, verdict.Rejected, verdict.ImgFrames, "", 0, 0, nil},
		{"dimensions over limit", big, encPNG(opaque), detect.TypePNG, verdict.Rejected, verdict.ImgDimensions, "", 0, 0, nil},
		{"resize + variant", resize, encPNG(opaque), detect.TypePNG, verdict.Sanitized, "", detect.TypeJPEG, 16, 8, nil},
		{"legibility floor", floor, encPNG(opaque), detect.TypePNG, verdict.Sanitized, "", detect.TypeJPEG, 32, 16, nil},
		{"truncated png", cfg(), encPNG(opaque)[:50], detect.TypePNG, verdict.Rejected, verdict.ImgCorrupt, "", 0, 0, nil},
		{"trailing bytes", cfg(), append(encPNG(opaque), 'x'), detect.TypePNG, verdict.Rejected, verdict.TypeAmbiguous, "", 0, 0, nil},
		{"type claim mismatch", cfg(), encPNG(opaque), detect.TypeJPEG, verdict.Rejected, verdict.TypeAmbiguous, "", 0, 0, nil},
		{"not an image", cfg(), tf.Text(), detect.TypePNG, verdict.Rejected, "", "", 0, 0, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, metas, raw := run(t, c.c, c.in, c.typ)
			if res.Verdict != c.verdict {
				t.Fatalf("verdict = %s %v, want %s", res.Verdict, res.Reasons, c.verdict)
			}
			if c.code != "" && !slices.Contains(res.Reasons, c.code) {
				t.Fatalf("reasons = %v, want %s", res.Reasons, c.code)
			}
			if c.verdict == verdict.Rejected {
				if len(res.Reasons) == 0 || metas != nil {
					t.Fatalf("rejection must carry reasons and no outputs")
				}
				return
			}
			if res.OutputType != c.outType || metas[0].Width != c.w || metas[0].Height != c.h {
				t.Fatalf("output %s %dx%d, want %s %dx%d", res.OutputType, metas[0].Width, metas[0].Height, c.outType, c.w, c.h)
			}
			var got []string
			for _, r := range res.Removed {
				got = append(got, r.Category)
			}
			if !slices.Equal(got, c.removed) {
				t.Fatalf("removed = %v, want %v", got, c.removed)
			}
			for i, b := range raw { // every output re-detects as the canonical type
				d := detect.Detect(bytes.NewReader(b), int64(len(b)), detect.Limits{})
				if !d.OK() || d.Type != c.outType || d.Width != metas[i].Width {
					t.Fatalf("output %d does not re-detect: %+v", i, d)
				}
			}
		})
	}
}

func TestPNGIdempotent(t *testing.T) {
	c := cfg()
	c.Output = "png"
	_, _, first := run(t, c, encPNG(pic(30, 30, 200)), detect.TypePNG)
	res, _, second := run(t, c, first[0], detect.TypePNG)
	if res.Verdict != verdict.Clean || !bytes.Equal(first[0], second[0]) {
		t.Fatalf("process(process(x)) != process(x) (verdict %s)", res.Verdict)
	}
}

func TestOrient(t *testing.T) {
	// 2x1 image: left red, right blue. Orientation 6 (90° CW) → 1x2, red on top.
	m := stdimage.NewNRGBA(stdimage.Rect(0, 0, 2, 1))
	m.Set(0, 0, color.NRGBA{255, 0, 0, 255})
	m.Set(1, 0, color.NRGBA{0, 0, 255, 255})
	for o, want := range map[int][2]color.NRGBA{
		6: {{255, 0, 0, 255}, {0, 0, 255, 255}},
		8: {{0, 0, 255, 255}, {255, 0, 0, 255}},
	} {
		r := orient(m, o)
		if r.Rect.Dx() != 1 || r.Rect.Dy() != 2 || r.NRGBAAt(0, 0) != want[0] || r.NRGBAAt(0, 1) != want[1] {
			t.Fatalf("orientation %d wrong", o)
		}
	}
}

func TestParseEXIF(t *testing.T) {
	good := withEXIF(encJPEG(pic(2, 2, 255)), 3, true)
	tiff := good[2+4+6:]
	cases := []struct {
		name string
		in   []byte
		o    int
		gps  bool
	}{
		{"valid", tiff, 3, true},
		{"truncated header", tiff[:6], 0, false},
		{"truncated entries", tiff[:14], 0, false},
		{"bad byte order", append([]byte("XX"), tiff[2:]...), 0, false},
		{"ifd offset out of range", append(append([]byte{}, tiff[:4]...), 0xFF, 0xFF, 0xFF, 0x7F), 0, false},
		{"empty", nil, 0, false},
	}
	for _, c := range cases {
		if o, g := parseEXIF(c.in); o != c.o || g != c.gps {
			t.Errorf("%s: got %d,%v want %d,%v", c.name, o, g, c.o, c.gps)
		}
	}
}

func FuzzImage(f *testing.F) {
	for _, s := range [][]byte{encPNG(pic(8, 8, 255)), encJPEG(pic(8, 8, 255)), tf.GIF(2), withEXIF(encJPEG(pic(4, 2, 255)), 6, true)} {
		f.Add(s)
	}
	c := cfg()
	c.MaxWidth, c.MaxHeight, c.MaxPixels = 512, 512, 65536
	f.Fuzz(func(t *testing.T, b []byte) {
		d := detect.Detect(bytes.NewReader(b), int64(len(b)), detect.Limits{})
		if !d.OK() || !slices.Contains(Types, d.Type) {
			return
		}
		var out bytes.Buffer
		res, metas := Process(c, bytes.NewReader(b), int64(len(b)), d.Type, []Output{{Variant: "original", W: &out}})
		if res.Verdict == verdict.Rejected {
			if len(res.Reasons) == 0 {
				t.Fatal("rejected without reason")
			}
			return
		}
		o := out.Bytes()
		od := detect.Detect(bytes.NewReader(o), int64(len(o)), detect.Limits{})
		if !od.OK() || od.Type != res.OutputType || metas[0].Width != od.Width {
			t.Fatalf("output does not re-detect as %s", res.OutputType)
		}
		if od.Width > c.MaxWidth || od.Height > c.MaxHeight {
			t.Fatal("output exceeds dimension cap")
		}
		// §14.2 property 5: output within the size cap (uncompressed RGBA bound + slack).
		if int64(len(o)) > int64(c.MaxWidth*c.MaxHeight*4)+64<<10 {
			t.Fatalf("output %d bytes exceeds cap", len(o))
		}
		// §14.2 property 3: idempotence for the lossless canonical encoder (PNG).
		if res.OutputType == detect.TypePNG {
			var again bytes.Buffer
			r2, _ := Process(c, bytes.NewReader(o), int64(len(o)), detect.TypePNG, []Output{{Variant: "original", W: &again}})
			if r2.Verdict != verdict.Clean || !bytes.Equal(o, again.Bytes()) {
				t.Fatalf("PNG output not idempotent (%s)", r2.Verdict)
			}
		}
	})
}

var _ = gif.Decode
