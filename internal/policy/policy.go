// Package policy loads, validates and resolves profile policies (spec §8.5, §11).
//
// Handles untrusted input: no. Policy YAML is operator/tenant-admin input; it is still
// size-capped, strictly decoded (unknown keys and duplicate keys are errors) and
// validated, because a loose policy silently weakens every other control.
//
// Every limit field carries a `ug` struct tag that drives validation, global caps and
// tenant tightening in one place:
//
//	max          numeric limit, > 0; a tenant override must be <= the base value
//	free         numeric setting, >= 0; a tenant may change it within global caps
//	enum=a|b|c   ordered loosest → tightest; a tenant may only move right
//	set=a|b      unordered enum; a tenant may pick any member
//	tight=true   bool where true is the safer value (tight=false: false is safer)
//	freebool     bool a tenant may change freely
//	types        allowed MIME list; a tenant override must be a subset
//	weights      risk weights; keys from a fixed set, values in [0,1], may only increase
//	fixed        cannot be set by a tenant override
//
// A field without a tag cannot be overridden (fail closed).
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/ampere207/uploadguard/internal/detect"
	"go.yaml.in/yaml/v3"
)

// MaxPolicyFileBytes bounds the size of a policy file.
const MaxPolicyFileBytes = 1 << 20

// Policy is one profile policy (spec §11). Optional blocks are pointers; Effective
// fills defaults for the blocks relevant to AllowedTypes.
type Policy struct {
	Profile                string       `yaml:"profile" json:"profile" ug:"fixed"`
	TenantID               string       `yaml:"tenant_id,omitempty" json:"tenant_id,omitempty" ug:"fixed"`
	Version                int          `yaml:"version" json:"version" ug:"fixed"`
	MaxInputBytes          ByteSize     `yaml:"max_input_bytes" json:"max_input_bytes" ug:"max"`
	SyncMaxBytes           ByteSize     `yaml:"sync_max_bytes,omitempty" json:"sync_max_bytes" ug:"max"`
	OnDeclaredTypeMismatch string       `yaml:"on_declared_type_mismatch,omitempty" json:"on_declared_type_mismatch" ug:"enum=warn|reject"`
	AllowedTypes           []string     `yaml:"allowed_types" json:"allowed_types" ug:"types"`
	Sandbox                *Sandbox     `yaml:"sandbox" json:"sandbox"`
	Image                  *Image       `yaml:"image,omitempty" json:"image,omitempty"`
	SVG                    *SVG         `yaml:"svg,omitempty" json:"svg,omitempty"`
	PDF                    *PDF         `yaml:"pdf,omitempty" json:"pdf,omitempty"`
	Archive                *Archive     `yaml:"archive,omitempty" json:"archive,omitempty"`
	OOXML                  *OOXML       `yaml:"ooxml,omitempty" json:"ooxml,omitempty"`
	Spreadsheet            *Spreadsheet `yaml:"spreadsheet,omitempty" json:"spreadsheet,omitempty"`
	Text                   *Text        `yaml:"text,omitempty" json:"text,omitempty"`
	Ingest                 *Ingest      `yaml:"ingest,omitempty" json:"ingest,omitempty"`
	Serving                *Serving     `yaml:"serving" json:"serving"`
	Forensics              *Forensics   `yaml:"forensics,omitempty" json:"forensics,omitempty"`

	// Digest is the hex SHA-256 of the source YAML (set by Load; not part of the YAML).
	Digest string `yaml:"-" json:"content_sha256,omitempty"`
}

// Sandbox limits for the worker (spec §8.6).
type Sandbox struct {
	MemoryMax      ByteSize `yaml:"memory_max" json:"memory_max" ug:"max"`
	CPUSeconds     int      `yaml:"cpu_seconds" json:"cpu_seconds" ug:"max"`
	WallSeconds    int      `yaml:"wall_seconds" json:"wall_seconds" ug:"max"`
	PidsMax        int      `yaml:"pids_max" json:"pids_max" ug:"max"`
	OutputMaxBytes ByteSize `yaml:"output_max_bytes" json:"output_max_bytes" ug:"max"`
}

// Image is the raster image policy (spec §8.7.1).
type Image struct {
	MaxWidth             int     `yaml:"max_width,omitempty" json:"max_width" ug:"max"`
	MaxHeight            int     `yaml:"max_height,omitempty" json:"max_height" ug:"max"`
	MaxPixels            int64   `yaml:"max_pixels,omitempty" json:"max_pixels" ug:"max"`
	GIFMode              string  `yaml:"gif_mode,omitempty" json:"gif_mode" ug:"enum=first_frame|reject_animated"`
	MaxFrames            int     `yaml:"max_frames,omitempty" json:"max_frames" ug:"max"`
	Output               string  `yaml:"output,omitempty" json:"output" ug:"set=auto|png|jpeg"`
	JPEGQuality          int     `yaml:"jpeg_quality,omitempty" json:"jpeg_quality" ug:"free"`
	ApplyEXIFOrientation *bool   `yaml:"apply_exif_orientation,omitempty" json:"apply_exif_orientation" ug:"freebool"`
	Resize               *Resize `yaml:"resize,omitempty" json:"resize,omitempty"`
	MinLongEdgePreserve  int     `yaml:"min_long_edge_preserve,omitempty" json:"min_long_edge_preserve,omitempty" ug:"free"`
	DownscaleLongEdge    int     `yaml:"downscale_long_edge,omitempty" json:"downscale_long_edge,omitempty" ug:"free"`
}

// Resize configures optional resizing and variants.
type Resize struct {
	MaxLongEdge int   `yaml:"max_long_edge" json:"max_long_edge" ug:"free"`
	Variants    []int `yaml:"variants,omitempty" json:"variants,omitempty" ug:"freeints"`
}

// SVG policy (spec §8.7.2).
type SVG struct {
	Mode       string   `yaml:"mode,omitempty" json:"mode" ug:"enum=sanitize|rasterize"`
	RasterSize int      `yaml:"raster_size,omitempty" json:"raster_size" ug:"free"`
	MaxBytes   ByteSize `yaml:"max_bytes,omitempty" json:"max_bytes" ug:"max"`
	MaxDepth   int      `yaml:"max_depth,omitempty" json:"max_depth" ug:"max"`
	MaxTokens  int      `yaml:"max_tokens,omitempty" json:"max_tokens" ug:"max"`
}

// PDF policy (spec §8.7.3).
type PDF struct {
	Mode                  string   `yaml:"mode,omitempty" json:"mode" ug:"enum=strict_validate|rasterize"`
	MaxPages              int      `yaml:"max_pages,omitempty" json:"max_pages" ug:"max"`
	MaxObjects            int      `yaml:"max_objects,omitempty" json:"max_objects" ug:"max"`
	MaxDecompressedBytes  ByteSize `yaml:"max_decompressed_bytes,omitempty" json:"max_decompressed_bytes" ug:"max"`
	MaxIncrementalUpdates int      `yaml:"max_incremental_updates,omitempty" json:"max_incremental_updates" ug:"max"`
	RejectEncrypted       *bool    `yaml:"reject_encrypted,omitempty" json:"reject_encrypted" ug:"tight=true"`
	URIActions            string   `yaml:"uri_actions,omitempty" json:"uri_actions" ug:"enum=allow|flag|reject"`
	RasterizeDPI          int      `yaml:"rasterize_dpi,omitempty" json:"rasterize_dpi" ug:"free"`
	EmitIntegritySignals  *bool    `yaml:"emit_integrity_signals,omitempty" json:"emit_integrity_signals" ug:"freebool"`
	ExtractText           *bool    `yaml:"extract_text,omitempty" json:"extract_text" ug:"freebool"`
	DetectHiddenText      *bool    `yaml:"detect_hidden_text,omitempty" json:"detect_hidden_text" ug:"tight=true"`
}

// Archive (ZIP) policy (spec §8.7.4).
type Archive struct {
	MaxDepth             int      `yaml:"max_depth,omitempty" json:"max_depth" ug:"max"`
	MaxEntries           int      `yaml:"max_entries,omitempty" json:"max_entries" ug:"max"`
	MaxTotalUncompressed ByteSize `yaml:"max_total_uncompressed,omitempty" json:"max_total_uncompressed" ug:"max"`
	MaxEntryUncompressed ByteSize `yaml:"max_entry_uncompressed,omitempty" json:"max_entry_uncompressed" ug:"max"`
	MaxRatio             int      `yaml:"max_ratio,omitempty" json:"max_ratio" ug:"max"`
	Mode                 string   `yaml:"mode,omitempty" json:"mode" ug:"enum=drop_disallowed|strict"`
}

// OOXML policy (spec §8.7.5).
type OOXML struct {
	RejectMacros       *bool  `yaml:"reject_macros,omitempty" json:"reject_macros" ug:"tight=true"`
	RejectExternalRels *bool  `yaml:"reject_external_rels,omitempty" json:"reject_external_rels" ug:"tight=true"`
	ExternalHyperlinks string `yaml:"external_hyperlinks,omitempty" json:"external_hyperlinks" ug:"enum=allow|flag|reject"`
}

// Spreadsheet policy (XLSX/CSV).
type Spreadsheet struct {
	MaxCells            int   `yaml:"max_cells,omitempty" json:"max_cells" ug:"max"`
	IncludeHiddenSheets *bool `yaml:"include_hidden_sheets,omitempty" json:"include_hidden_sheets" ug:"tight=false"`
	ValuesOnly          *bool `yaml:"values_only,omitempty" json:"values_only" ug:"tight=true"`
}

// Text policy (spec §8.7.6).
type Text struct {
	StripInvisibleUnicode *bool  `yaml:"strip_invisible_unicode,omitempty" json:"strip_invisible_unicode" ug:"tight=true"`
	Normalize             string `yaml:"normalize,omitempty" json:"normalize" ug:"set=NFC"`
	DefangExternalImages  *bool  `yaml:"defang_external_images,omitempty" json:"defang_external_images" ug:"tight=true"`
	MaxLineBytes          int    `yaml:"max_line_bytes,omitempty" json:"max_line_bytes" ug:"max"`
}

// Ingest configures the AI Ingest Envelope (spec §8.8).
type Ingest struct {
	EmitEnvelope  *bool          `yaml:"emit_envelope,omitempty" json:"emit_envelope" ug:"freebool"`
	InjectionRisk *InjectionRisk `yaml:"injection_risk,omitempty" json:"injection_risk,omitempty"`
}

// InjectionRisk configures heuristic risk scoring.
type InjectionRisk struct {
	Weights         map[string]float64 `yaml:"weights" json:"weights" ug:"weights"`
	ReviewThreshold float64            `yaml:"review_threshold" json:"review_threshold" ug:"max"`
	RejectThreshold float64            `yaml:"reject_threshold" json:"reject_threshold" ug:"max"`
}

// Serving controls how outputs are served (spec §8.10).
type Serving struct {
	Access        string `yaml:"access" json:"access" ug:"enum=public|private|none"`
	Disposition   string `yaml:"disposition,omitempty" json:"disposition,omitempty" ug:"enum=inline|attachment,opt"`
	URLTTLSeconds int    `yaml:"url_ttl_seconds,omitempty" json:"url_ttl_seconds,omitempty" ug:"max,opt"`
}

// Forensics controls retention of rejected inputs.
type Forensics struct {
	RetainRejected *bool `yaml:"retain_rejected" json:"retain_rejected" ug:"freebool"`
	RetentionDays  int   `yaml:"retention_days,omitempty" json:"retention_days,omitempty" ug:"free"`
}

// RiskWeightKeys is the fixed set of injection-risk weight names.
var RiskWeightKeys = []string{"instruction_override_phrase", "role_marker", "hidden_content", "exfil_url_pattern"}

// KnownTypes is the set of MIME types a policy may allow.
var KnownTypes = []string{
	detect.TypeJPEG, detect.TypePNG, detect.TypeGIF, detect.TypeWebP, detect.TypeSVG,
	detect.TypePDF, detect.TypeZIP, detect.TypeDOCX, detect.TypeXLSX, detect.TypePPTX,
	detect.TypeText, detect.TypeCSV, detect.TypeMarkdown,
}

var profileRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Load reads and strictly decodes a policy file. It does not validate; use LoadProfile
// or Validate.
func Load(path string) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open policy: %w", err)
	}
	defer f.Close()
	return Parse(f)
}

// Parse strictly decodes one YAML policy document from r (bounded to MaxPolicyFileBytes).
func Parse(r io.Reader) (*Policy, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	if len(raw) > MaxPolicyFileBytes {
		return nil, fmt.Errorf("policy exceeds %d bytes", MaxPolicyFileBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode policy: multiple YAML documents are not allowed")
	}
	sum := sha256.Sum256(raw)
	p.Digest = hex.EncodeToString(sum[:])
	return &p, nil
}

// LoadProfile loads a base profile policy, fills defaults, and validates it against
// the global maximums. The returned policy is the effective policy.
func LoadProfile(path string) (*Policy, error) {
	p, err := Load(path)
	if err != nil {
		return nil, err
	}
	if p.TenantID != "" {
		return nil, errors.New("profile policy must not set tenant_id (use a tenant override)")
	}
	p.Effective()
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) allows(types ...string) bool {
	for _, a := range p.AllowedTypes {
		for _, t := range types {
			if a == t {
				return true
			}
		}
	}
	return false
}

// Allows reports whether MIME type t is in the allowlist.
func (p *Policy) Allows(t string) bool { return p.allows(t) }

// AllowsDetected reports whether a detected type is allowed. The detector reports all
// UTF-8 text as text/plain because TXT, CSV and Markdown cannot be told apart
// structurally, so text/plain is allowed if any text type is (ADR 0001).
func (p *Policy) AllowsDetected(t string) bool {
	if t == detect.TypeText {
		return p.allows(detect.TypeText, detect.TypeCSV, detect.TypeMarkdown)
	}
	return p.allows(t)
}

func bptr(b bool) *bool { return &b }

func setInt(v *int, d int) {
	if *v == 0 {
		*v = d
	}
}

func setSize(v *ByteSize, d ByteSize) {
	if *v == 0 {
		*v = d
	}
}

func setStr(v *string, d string) {
	if *v == "" {
		*v = d
	}
}

func setBool(v **bool, d bool) {
	if *v == nil {
		*v = bptr(d)
	}
}

// Effective fills defaults in place for unset fields and for the blocks relevant to
// AllowedTypes. Defaults lean safe; see DefaultMaxFrames and friends.
func (p *Policy) Effective() {
	if p.SyncMaxBytes == 0 {
		p.SyncMaxBytes = min(DefaultSyncMaxBytes, p.MaxInputBytes)
	}
	setStr(&p.OnDeclaredTypeMismatch, "reject")
	if p.Serving == nil {
		p.Serving = &Serving{Access: "none"}
	}
	if p.Serving.Access == "private" {
		setInt(&p.Serving.URLTTLSeconds, DefaultURLTTLSeconds)
	}
	if p.Serving.Access != "none" {
		setStr(&p.Serving.Disposition, "attachment")
	}
	if p.allows(detect.TypeJPEG, detect.TypePNG, detect.TypeGIF, detect.TypeWebP, detect.TypeSVG) || p.Image != nil {
		if p.Image == nil {
			p.Image = &Image{}
		}
		im := p.Image
		setInt(&im.MaxWidth, DefaultMaxImageSide)
		setInt(&im.MaxHeight, DefaultMaxImageSide)
		if im.MaxPixels == 0 {
			im.MaxPixels = DefaultMaxPixels
		}
		setStr(&im.GIFMode, "first_frame")
		setInt(&im.MaxFrames, DefaultMaxFrames)
		setStr(&im.Output, "auto")
		setInt(&im.JPEGQuality, DefaultJPEGQuality)
		setBool(&im.ApplyEXIFOrientation, true)
	}
	if p.allows(detect.TypeSVG) || p.SVG != nil {
		if p.SVG == nil {
			p.SVG = &SVG{}
		}
		setStr(&p.SVG.Mode, "rasterize")
		setInt(&p.SVG.RasterSize, 1024)
		setSize(&p.SVG.MaxBytes, 1<<20)
		setInt(&p.SVG.MaxDepth, 32)
		setInt(&p.SVG.MaxTokens, 50000)
	}
	if p.allows(detect.TypePDF) || p.PDF != nil {
		if p.PDF == nil {
			p.PDF = &PDF{}
		}
		d := p.PDF
		setStr(&d.Mode, "strict_validate")
		setInt(&d.MaxPages, 50)
		setInt(&d.MaxObjects, 200000)
		setSize(&d.MaxDecompressedBytes, 200<<20)
		setInt(&d.MaxIncrementalUpdates, 5)
		setBool(&d.RejectEncrypted, true)
		setStr(&d.URIActions, "flag")
		setInt(&d.RasterizeDPI, 150)
		setBool(&d.EmitIntegritySignals, true)
		setBool(&d.ExtractText, false)
		setBool(&d.DetectHiddenText, true)
	}
	if p.allows(detect.TypeZIP, detect.TypeDOCX, detect.TypeXLSX, detect.TypePPTX) || p.Archive != nil {
		if p.Archive == nil {
			p.Archive = &Archive{}
		}
		a := p.Archive
		setInt(&a.MaxDepth, 1)
		setInt(&a.MaxEntries, 200)
		setSize(&a.MaxTotalUncompressed, 200<<20)
		setSize(&a.MaxEntryUncompressed, 50<<20)
		setInt(&a.MaxRatio, 100)
		setStr(&a.Mode, "strict")
	}
	if p.allows(detect.TypeDOCX, detect.TypeXLSX, detect.TypePPTX) || p.OOXML != nil {
		if p.OOXML == nil {
			p.OOXML = &OOXML{}
		}
		setBool(&p.OOXML.RejectMacros, true)
		setBool(&p.OOXML.RejectExternalRels, true)
		setStr(&p.OOXML.ExternalHyperlinks, "flag")
	}
	if p.allows(detect.TypeXLSX, detect.TypeCSV) || p.Spreadsheet != nil {
		if p.Spreadsheet == nil {
			p.Spreadsheet = &Spreadsheet{}
		}
		setInt(&p.Spreadsheet.MaxCells, 2000000)
		setBool(&p.Spreadsheet.IncludeHiddenSheets, false)
		setBool(&p.Spreadsheet.ValuesOnly, true)
	}
	if p.allows(detect.TypeText, detect.TypeCSV, detect.TypeMarkdown) || p.Text != nil {
		if p.Text == nil {
			p.Text = &Text{}
		}
		setBool(&p.Text.StripInvisibleUnicode, true)
		setStr(&p.Text.Normalize, "NFC")
		setBool(&p.Text.DefangExternalImages, true)
		setInt(&p.Text.MaxLineBytes, DefaultMaxLineBytes)
	}
	if p.Ingest != nil {
		setBool(&p.Ingest.EmitEnvelope, true)
	}
	if p.Forensics == nil {
		p.Forensics = &Forensics{}
	}
	setBool(&p.Forensics.RetainRejected, false)
}

// Validate checks enums, positivity, cross-field rules and the global maximums.
// Call Effective first.
func (p *Policy) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if !profileRe.MatchString(p.Profile) {
		add("profile: must match %s", profileRe)
	}
	if p.Version <= 0 {
		add("version: must be > 0")
	}
	if p.Sandbox == nil {
		add("sandbox: required")
	}
	if len(p.AllowedTypes) == 0 {
		add("allowed_types: must not be empty")
	}
	seen := map[string]bool{}
	for _, t := range p.AllowedTypes {
		if !contains(KnownTypes, t) {
			add("allowed_types: unknown type %q", t)
		}
		if seen[t] {
			add("allowed_types: duplicate %q", t)
		}
		seen[t] = true
	}
	if p.SyncMaxBytes > p.MaxInputBytes {
		add("sync_max_bytes: must be <= max_input_bytes")
	}
	if s := p.Sandbox; s != nil {
		if s.WallSeconds < s.CPUSeconds {
			add("sandbox.wall_seconds: must be >= cpu_seconds")
		}
	}
	if im := p.Image; im != nil {
		if im.JPEGQuality < 1 || im.JPEGQuality > 100 {
			add("image.jpeg_quality: must be in 1..100")
		}
	}
	if r := p.Ingest; r != nil && r.InjectionRisk != nil {
		ir := r.InjectionRisk
		if ir.ReviewThreshold > ir.RejectThreshold {
			add("ingest.injection_risk: review_threshold must be <= reject_threshold")
		}
	}
	if sv := p.Serving; sv != nil {
		if sv.Access == "private" && sv.URLTTLSeconds == 0 {
			add("serving.url_ttl_seconds: required for private access")
		}
		if sv.Access != "none" && sv.Disposition == "" {
			add("serving.disposition: required unless access is none")
		}
	}
	errs = append(errs, validateTree(reflect.ValueOf(p).Elem(), reflect.ValueOf(globalMax).Elem(), "")...)
	return errors.Join(errs...)
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ByteSize is a byte count that accepts integers or binary-suffixed strings
// ("256Mi", "1Gi", "512Ki") in YAML.
type ByteSize int64

// UnmarshalYAML implements yaml.Unmarshaler.
func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: byte size must be a scalar", n.Line)
	}
	v, err := ParseByteSize(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*b = v
	return nil
}

// ParseByteSize parses "1048576", "256Ki", "256Mi" or "1Gi". Negative and overflowing
// values are errors.
func ParseByteSize(s string) (ByteSize, error) {
	mult := int64(1)
	for suf, m := range map[string]int64{"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30} {
		if strings.HasSuffix(s, suf) {
			mult, s = m, strings.TrimSuffix(s, suf)
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid byte size %q", s)
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("byte size %q overflows", s)
	}
	return ByteSize(n * mult), nil
}
