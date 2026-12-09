// Package image implements raster image CDR (spec §8.7.1): decode JPEG/PNG/GIF/WebP
// to pixels, apply EXIF orientation, optionally resize, and re-encode to canonical
// PNG or JPEG. Every metadata chunk, trailing byte and extra frame is dropped by
// construction because only pixels survive.
//
// Handles untrusted input: YES. Runs only inside the sandboxed ug-worker. Memory is
// bounded by the DecodeConfig dimension check and, as the hard cap, by the job cgroup.
package image

import (
	"errors"
	"fmt"
	stdimage "image"
	"image/color"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"slices"

	xdraw "golang.org/x/image/draw"
	"golang.org/x/image/webp"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/verdict"
)

// Handler identity. Bumping Version invalidates cached verdicts.
const (
	Name    = "image"
	Version = "1"
)

// Types are the input types this handler accepts.
var Types = []string{detect.TypeJPEG, detect.TypePNG, detect.TypeGIF, detect.TypeWebP}

// OutputTypes are the only types this handler may produce.
var OutputTypes = []string{detect.TypePNG, detect.TypeJPEG}

// Config is the handler configuration derived from the policy's image block.
type Config struct {
	MaxWidth             int    `json:"max_width"`
	MaxHeight            int    `json:"max_height"`
	MaxPixels            int64  `json:"max_pixels"`
	GIFMode              string `json:"gif_mode"`
	MaxFrames            int    `json:"max_frames"`
	Output               string `json:"output"`
	JPEGQuality          int    `json:"jpeg_quality"`
	ApplyEXIFOrientation bool   `json:"apply_exif_orientation"`
	MaxLongEdge          int    `json:"max_long_edge"`
	MinLongEdgePreserve  int    `json:"min_long_edge_preserve"`
	Variants             []int  `json:"variants"`
}

// ConfigFromPolicy builds a Config from an effective policy image block.
func ConfigFromPolicy(im *policy.Image) Config {
	c := Config{
		MaxWidth: im.MaxWidth, MaxHeight: im.MaxHeight, MaxPixels: im.MaxPixels,
		GIFMode: im.GIFMode, MaxFrames: im.MaxFrames, Output: im.Output, JPEGQuality: im.JPEGQuality,
		ApplyEXIFOrientation: im.ApplyEXIFOrientation != nil && *im.ApplyEXIFOrientation,
		MinLongEdgePreserve:  im.MinLongEdgePreserve,
		MaxLongEdge:          im.DownscaleLongEdge,
	}
	if im.Resize != nil {
		c.MaxLongEdge = im.Resize.MaxLongEdge
		c.Variants = slices.Clone(im.Resize.Variants)
	}
	return c
}

// Validate rejects configs that cannot be enforced.
func (c Config) Validate() error {
	if c.MaxWidth <= 0 || c.MaxHeight <= 0 || c.MaxPixels <= 0 || c.MaxFrames <= 0 {
		return errors.New("image config: limits must be positive")
	}
	if c.JPEGQuality < 1 || c.JPEGQuality > 100 {
		return errors.New("image config: jpeg_quality out of range")
	}
	if !slices.Contains([]string{"auto", "png", "jpeg"}, c.Output) ||
		!slices.Contains([]string{"first_frame", "reject_animated"}, c.GIFMode) {
		return errors.New("image config: bad enum")
	}
	return nil
}

// VariantNames returns the output variant names in fd order: "original", then
// "w<N>" per configured variant.
func VariantNames(c Config) []string {
	names := []string{"original"}
	for _, v := range c.Variants {
		names = append(names, fmt.Sprintf("w%d", v))
	}
	return names
}

// Output is one destination for an encoded variant.
type Output struct {
	Variant string
	W       io.Writer
}

func reject(c verdict.ReasonCode) (verdict.Result, []verdict.OutputMeta) {
	return verdict.Reject(c), nil
}

// Process runs the CDR pipeline. outs must match VariantNames(c) in order. On
// REJECTED nothing meaningful has been written. Size and SHA-256 of outputs are
// filled in by the caller (it owns the writers).
func Process(c Config, in io.ReaderAt, size int64, inType string, outs []Output) (verdict.Result, []verdict.OutputMeta) {
	if err := c.Validate(); err != nil || len(outs) != len(VariantNames(c)) {
		return reject(verdict.SysInfra)
	}
	// Re-detect inside the sandbox: never trust the orchestrator's claim alone.
	d := detect.Detect(in, size, detect.Limits{MaxBytes: size, MaxFrames: c.MaxFrames})
	if !d.OK() {
		return verdict.Reject(d.Reasons...), nil
	}
	if d.Type != inType || !slices.Contains(Types, d.Type) {
		return reject(verdict.TypeAmbiguous)
	}
	if d.Type == detect.TypeGIF && c.GIFMode == "reject_animated" && d.Frames > 1 {
		return reject(verdict.ImgFrames)
	}

	sr := func() io.Reader { return io.NewSectionReader(in, 0, size) }
	var (
		cfg stdimage.Config
		err error
	)
	switch d.Type {
	case detect.TypeJPEG:
		cfg, err = jpeg.DecodeConfig(sr())
	case detect.TypePNG:
		cfg, err = png.DecodeConfig(sr())
	case detect.TypeGIF:
		cfg, err = gif.DecodeConfig(sr())
	case detect.TypeWebP:
		cfg, err = webp.DecodeConfig(sr())
	}
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return reject(verdict.ImgCorrupt)
	}
	if cfg.Width > c.MaxWidth || cfg.Height > c.MaxHeight || int64(cfg.Width)*int64(cfg.Height) > c.MaxPixels {
		return reject(verdict.ImgDimensions)
	}

	meta := scanMeta(d.Type, in, size)

	var src stdimage.Image
	switch d.Type {
	case detect.TypeJPEG:
		src, err = jpeg.Decode(sr())
	case detect.TypePNG:
		src, err = png.Decode(sr())
	case detect.TypeGIF:
		src, err = gif.Decode(sr()) // first frame only
	case detect.TypeWebP:
		src, err = webp.Decode(sr())
	}
	if err != nil {
		return reject(verdict.ImgCorrupt)
	}
	b := src.Bounds()
	if b.Dx() <= 0 || b.Dy() <= 0 || b.Dx() > cfg.Width || b.Dy() > cfg.Height {
		return reject(verdict.ImgCorrupt)
	}
	px := stdimage.NewNRGBA(stdimage.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(px, px.Bounds(), src, b.Min, draw.Src)
	src = nil

	removed := meta.list()
	if d.Frames > 1 {
		removed = append(removed, "extra_frames")
	}
	signals := map[string]any{}
	changed := len(removed) > 0
	if c.ApplyEXIFOrientation && meta.orientation > 1 {
		px = orient(px, meta.orientation)
		signals["orientation_applied"] = meta.orientation
		changed = true
	}
	if long := targetLongEdge(c); long > 0 && max(px.Rect.Dx(), px.Rect.Dy()) > long {
		px = fit(px, long)
		signals["resized"] = true
		changed = true
	}

	format := c.Output
	if format == "auto" {
		format = "jpeg"
		if !px.Opaque() {
			format = "png"
		}
	}
	outType := detect.TypeJPEG
	if format == "png" {
		outType = detect.TypePNG
	}

	metas := make([]verdict.OutputMeta, 0, len(outs))
	for i, o := range outs {
		img := px
		if i > 0 {
			img = fit(px, c.Variants[i-1])
		}
		if err := encode(o.W, img, format, c.JPEGQuality); err != nil {
			// Writes fail only when the output exceeds RLIMIT_FSIZE or the fd is bad.
			return reject(verdict.SbxInvalidResult)
		}
		metas = append(metas, verdict.OutputMeta{
			Variant: o.Variant, Type: outType, Width: img.Rect.Dx(), Height: img.Rect.Dy(),
		})
	}

	res := verdict.Result{
		Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, OutputType: outType,
		Signals: signals,
		Stats:   verdict.Stats{Width: px.Rect.Dx(), Height: px.Rect.Dy(), Frames: d.Frames, Bytes: size},
	}
	for _, r := range removed {
		res.Removed = append(res.Removed, verdict.RemovedItem{Category: r})
	}
	if changed {
		res.Verdict = verdict.Sanitized
	}
	return res, metas
}

// targetLongEdge is the resize target honouring the legibility floor.
func targetLongEdge(c Config) int {
	t := c.MaxLongEdge
	if t > 0 && c.MinLongEdgePreserve > t {
		t = c.MinLongEdgePreserve
	}
	return t
}

// fit scales src so its long edge is at most long (never upscales).
func fit(src *stdimage.NRGBA, long int) *stdimage.NRGBA {
	w, h := src.Rect.Dx(), src.Rect.Dy()
	m := max(w, h)
	if long <= 0 || m <= long {
		return src
	}
	nw, nh := max(1, w*long/m), max(1, h*long/m)
	dst := stdimage.NewNRGBA(stdimage.Rect(0, 0, nw, nh))
	xdraw.CatmullRom.Scale(dst, dst.Rect, src, src.Rect, xdraw.Src, nil)
	return dst
}

func encode(w io.Writer, img *stdimage.NRGBA, format string, q int) error {
	if format == "png" {
		return (&png.Encoder{CompressionLevel: png.DefaultCompression}).Encode(w, img)
	}
	var out stdimage.Image = img
	if !img.Opaque() { // forced JPEG: flatten alpha onto white
		flat := stdimage.NewRGBA(img.Rect)
		draw.Draw(flat, flat.Rect, &stdimage.Uniform{C: color.White}, stdimage.Point{}, draw.Src)
		draw.Draw(flat, flat.Rect, img, stdimage.Point{}, draw.Over)
		out = flat
	}
	return jpeg.Encode(w, out, &jpeg.Options{Quality: q})
}

// orient applies EXIF orientation o (2..8) to the pixels.
func orient(src *stdimage.NRGBA, o int) *stdimage.NRGBA {
	w, h := src.Rect.Dx(), src.Rect.Dy()
	dw, dh := w, h
	if o >= 5 {
		dw, dh = h, w
	}
	dst := stdimage.NewNRGBA(stdimage.Rect(0, 0, dw, dh))
	for y := 0; y < dh; y++ {
		for x := 0; x < dw; x++ {
			var sx, sy int
			switch o {
			case 2:
				sx, sy = w-1-x, y
			case 3:
				sx, sy = w-1-x, h-1-y
			case 4:
				sx, sy = x, h-1-y
			case 5:
				sx, sy = y, x
			case 6:
				sx, sy = y, h-1-x
			case 7:
				sx, sy = w-1-y, h-1-x
			case 8:
				sx, sy = w-1-y, x
			default:
				sx, sy = x, y
			}
			si, di := src.PixOffset(sx, sy), dst.PixOffset(x, y)
			copy(dst.Pix[di:di+4], src.Pix[si:si+4])
		}
	}
	return dst
}
