package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Named defaults used by Effective when a policy leaves a field unset.
const (
	DefaultSyncMaxBytes  ByteSize = 10 << 20
	DefaultURLTTLSeconds          = 120
	DefaultMaxImageSide           = 8192
	DefaultMaxPixels              = 40_000_000
	DefaultMaxFrames              = 300
	DefaultJPEGQuality            = 88
	DefaultMaxLineBytes           = 64 << 10
)

// globalMax holds the absolute ceilings no profile or tenant override may exceed.
// Only numeric fields are meaningful; a zero means "no global cap" for that field.
var globalMax = &Policy{
	MaxInputBytes: 100 << 20,
	SyncMaxBytes:  25 << 20,
	Sandbox:       &Sandbox{MemoryMax: 1 << 30, CPUSeconds: 60, WallSeconds: 120, PidsMax: 64, OutputMaxBytes: 100 << 20},
	Image: &Image{
		MaxWidth: 16384, MaxHeight: 16384, MaxPixels: 100_000_000, MaxFrames: 1000, JPEGQuality: 100,
		MinLongEdgePreserve: 16384, DownscaleLongEdge: 16384, Resize: &Resize{MaxLongEdge: 16384},
	},
	SVG: &SVG{RasterSize: 4096, MaxBytes: 10 << 20, MaxDepth: 64, MaxTokens: 500_000},
	PDF: &PDF{MaxPages: 1000, MaxObjects: 1_000_000, MaxDecompressedBytes: 1 << 30, MaxIncrementalUpdates: 20, RasterizeDPI: 300},
	Archive: &Archive{MaxDepth: 2, MaxEntries: 2000, MaxTotalUncompressed: 1 << 30,
		MaxEntryUncompressed: 256 << 20, MaxRatio: 200},
	Spreadsheet: &Spreadsheet{MaxCells: 10_000_000},
	Text:        &Text{MaxLineBytes: 1 << 20},
	Ingest:      &Ingest{InjectionRisk: &InjectionRisk{ReviewThreshold: 1, RejectThreshold: 10}},
	Serving:     &Serving{URLTTLSeconds: 300},
	Forensics:   &Forensics{RetentionDays: 90},
}

type tag struct {
	mode string   // max, free, freeints, enum, set, tight, freebool, types, weights, fixed, ""
	vals []string // enum/set members; for tight: the safer value
	opt  bool     // zero/empty allowed after Effective
}

func parseTag(f reflect.StructField) tag {
	raw := f.Tag.Get("ug")
	var t tag
	if strings.HasSuffix(raw, ",opt") {
		t.opt, raw = true, strings.TrimSuffix(raw, ",opt")
	}
	mode, arg, _ := strings.Cut(raw, "=")
	t.mode = mode
	if arg != "" {
		t.vals = strings.Split(arg, "|")
	}
	return t
}

func fieldName(f reflect.StructField, path string) string {
	n, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
	if path == "" {
		return n
	}
	return path + "." + n
}

func num(v reflect.Value) (float64, bool) {
	switch v.Kind() {
	case reflect.Int, reflect.Int64:
		return float64(v.Int()), true
	case reflect.Float64:
		return v.Float(), true
	}
	return 0, false
}

func isStructPtr(v reflect.Value) bool {
	return v.Kind() == reflect.Pointer && v.Type().Elem().Kind() == reflect.Struct
}

// validateTree checks every tagged field of v and caps numerics at g (the parallel
// globalMax value; may be invalid when there is no cap for that block).
func validateTree(v, g reflect.Value, path string) []error {
	var errs []error
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.Tag.Get("yaml") == "-" {
			continue
		}
		name := fieldName(sf, path)
		fv := v.Field(i)
		var gv reflect.Value
		if g.IsValid() {
			gv = g.Field(i)
		}
		if isStructPtr(fv) {
			if fv.IsNil() {
				continue
			}
			var gnext reflect.Value
			if gv.IsValid() && !gv.IsNil() {
				gnext = gv.Elem()
			}
			errs = append(errs, validateTree(fv.Elem(), gnext, name)...)
			continue
		}
		tg := parseTag(sf)
		switch tg.mode {
		case "max", "free":
			n, _ := num(fv)
			if tg.mode == "max" && n <= 0 && !(tg.opt && n == 0) {
				errs = append(errs, fmt.Errorf("%s: must be > 0", name))
			}
			if n < 0 {
				errs = append(errs, fmt.Errorf("%s: must be >= 0", name))
			}
			if gv.IsValid() {
				if c, _ := num(gv); c > 0 && n > c {
					errs = append(errs, fmt.Errorf("%s: %v exceeds global maximum %v", name, n, c))
				}
			}
		case "freeints":
			for _, x := range fv.Interface().([]int) {
				if x <= 0 || x > 16384 {
					errs = append(errs, fmt.Errorf("%s: %d out of range 1..16384", name, x))
				}
			}
		case "enum", "set":
			s := fv.String()
			if s == "" && tg.opt {
				continue
			}
			if !slices.Contains(tg.vals, s) {
				errs = append(errs, fmt.Errorf("%s: %q is not one of %s", name, s, strings.Join(tg.vals, "|")))
			}
		case "tight", "freebool":
			if fv.IsNil() {
				errs = append(errs, fmt.Errorf("%s: required", name))
			}
		case "weights":
			for k, w := range fv.Interface().(map[string]float64) {
				if !slices.Contains(RiskWeightKeys, k) {
					errs = append(errs, fmt.Errorf("%s: unknown weight %q", name, k))
				}
				if w < 0 || w > 1 {
					errs = append(errs, fmt.Errorf("%s.%s: must be in [0,1]", name, k))
				}
			}
		}
	}
	return errs
}

// ApplyTenantOverride returns the effective policy for a tenant: base (an effective,
// validated profile policy) with ov applied. An override may only tighten: any field
// that would loosen base, any untagged field, or any block absent from base is an
// error. The result is re-validated against the global maximums.
func ApplyTenantOverride(base, ov *Policy) (*Policy, error) {
	if ov.TenantID == "" {
		return nil, errors.New("tenant override: tenant_id is required")
	}
	if ov.Profile != base.Profile {
		return nil, fmt.Errorf("tenant override: profile %q does not match base %q", ov.Profile, base.Profile)
	}
	out, err := clonePolicy(base)
	if err != nil {
		return nil, err
	}
	if errs := tighten(reflect.ValueOf(out).Elem(), reflect.ValueOf(ov).Elem(), ""); len(errs) > 0 {
		return nil, fmt.Errorf("tenant override: %w", errors.Join(errs...))
	}
	out.TenantID, out.Version, out.Digest = ov.TenantID, ov.Version, ov.Digest
	if err := out.Validate(); err != nil {
		return nil, fmt.Errorf("tenant override: %w", err)
	}
	return out, nil
}

func clonePolicy(p *Policy) (*Policy, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("clone policy: %w", err)
	}
	var out Policy
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("clone policy: %w", err)
	}
	return &out, nil
}

func tighten(dst, ov reflect.Value, path string) []error {
	var errs []error
	bad := func(name, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: "+format, append([]any{name}, a...)...))
	}
	t := dst.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.Tag.Get("yaml") == "-" {
			continue
		}
		name := fieldName(sf, path)
		d, o := dst.Field(i), ov.Field(i)
		if isStructPtr(o) {
			if o.IsNil() {
				continue
			}
			if d.IsNil() {
				bad(name, "block not present in base profile cannot be added by a tenant")
				continue
			}
			errs = append(errs, tighten(d.Elem(), o.Elem(), name)...)
			continue
		}
		if o.IsZero() {
			continue // inherit
		}
		tg := parseTag(sf)
		switch tg.mode {
		case "fixed":
			// handled by ApplyTenantOverride
		case "max":
			on, _ := num(o)
			dn, _ := num(d)
			if dn > 0 && on > dn {
				bad(name, "%v loosens base %v (tenants may only tighten)", on, dn)
				continue
			}
			d.Set(o)
		case "free", "freeints", "freebool":
			d.Set(o)
		case "set":
			if !slices.Contains(tg.vals, o.String()) {
				bad(name, "%q is not one of %s", o.String(), strings.Join(tg.vals, "|"))
				continue
			}
			d.Set(o)
		case "enum":
			oi, di := slices.Index(tg.vals, o.String()), slices.Index(tg.vals, d.String())
			if oi < 0 {
				bad(name, "%q is not one of %s", o.String(), strings.Join(tg.vals, "|"))
				continue
			}
			if oi < di {
				bad(name, "%q loosens base %q (tenants may only tighten)", o.String(), d.String())
				continue
			}
			d.Set(o)
		case "tight":
			safe := tg.vals[0] == "true"
			if !d.IsNil() && d.Elem().Bool() == safe && o.Elem().Bool() != safe {
				bad(name, "changing %v to %v loosens base (tenants may only tighten)", safe, !safe)
				continue
			}
			d.Set(o)
		case "types":
			for _, x := range o.Interface().([]string) {
				if !slices.Contains(d.Interface().([]string), x) {
					bad(name, "%q is not allowed by the base profile", x)
				}
			}
			d.Set(o)
		case "weights":
			merged := map[string]float64{}
			for k, w := range d.Interface().(map[string]float64) {
				merged[k] = w
			}
			for k, w := range o.Interface().(map[string]float64) {
				if w < merged[k] {
					bad(name, "weight %q %v lowers base %v (tenants may only tighten)", k, w, merged[k])
				}
				merged[k] = w
			}
			d.Set(reflect.ValueOf(merged))
		default:
			bad(name, "cannot be overridden by a tenant")
		}
	}
	return errs
}
