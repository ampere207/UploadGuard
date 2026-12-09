// Command ugctl is the UploadGuard CLI. Phase 0 commands:
//
//	ugctl policy lint <policy.yaml> [--base <profile.yaml>]
//	ugctl scan <file> --profile <name> [--policy-dir policies] [--declared-type <mime>]
//
// scan runs only the bounded in-process detector (no CDR yet). Its decision is
// "allow_to_handler" (the file would be handed to the sandboxed handler) or REJECTED.
// Exit codes: 0 ok/allow, 1 usage or I/O error, 2 rejected / invalid policy.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/verdict"
)

const usage = `usage:
  ugctl policy lint <policy.yaml> [--base <profile.yaml>]
  ugctl scan <file> --profile <media|document|ai_ingest> [--policy-dir policies] [--declared-type <mime>]`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) >= 2 && args[0] == "policy" && args[1] == "lint":
		return policyLint(args[2:], stdout, stderr)
	case len(args) >= 1 && args[0] == "scan":
		return scan(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, usage)
	return 1
}

// parseInterspersed parses flags that may appear before or after positionals.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func policyLint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "base profile policy (for tenant overrides; default <dir>/<profile>.yaml)")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(stderr, usage)
		return 1
	}
	p, err := policy.Load(pos[0])
	if err != nil {
		fmt.Fprintf(stderr, "policy invalid: %v\n", err)
		return 2
	}
	var eff *policy.Policy
	if p.TenantID == "" {
		p.Effective()
		if err = p.Validate(); err == nil {
			eff = p
		}
	} else {
		bp := *base
		if bp == "" {
			if !profileRe.MatchString(p.Profile) {
				fmt.Fprintln(stderr, "policy invalid: bad profile name")
				return 2
			}
			bp = filepath.Join(filepath.Dir(pos[0]), p.Profile+".yaml")
		}
		var b *policy.Policy
		if b, err = policy.LoadProfile(bp); err == nil {
			eff, err = policy.ApplyTenantOverride(b, p)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "policy invalid:\n%v\n", err)
		return 2
	}
	writeJSON(stdout, map[string]any{"status": "ok", "effective": eff})
	return 0
}

var profileRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

type reason struct {
	Code        verdict.ReasonCode `json:"code"`
	Description string             `json:"description"`
}

type scanOutput struct {
	Profile       string   `json:"profile"`
	PolicyVersion int      `json:"policy_version"`
	Size          int64    `json:"size"`
	DetectedType  string   `json:"detected_type,omitempty"`
	DeclaredType  string   `json:"declared_type,omitempty"`
	Structure     string   `json:"structure"` // valid | invalid | unknown
	Detail        string   `json:"detail,omitempty"`
	Width         int      `json:"width,omitempty"`
	Height        int      `json:"height,omitempty"`
	Frames        int      `json:"frames,omitempty"`
	Decision      string   `json:"decision"` // allow_to_handler | REJECTED
	Reasons       []reason `json:"reasons"`
	Warnings      []reason `json:"warnings,omitempty"`
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "", "profile name")
	dir := fs.String("policy-dir", "policies", "directory containing <profile>.yaml")
	declared := fs.String("declared-type", "", "declared Content-Type (mismatch reporting only)")
	pos, err := parseInterspersed(fs, args)
	if err != nil || len(pos) != 1 || *profile == "" {
		fmt.Fprintln(stderr, usage)
		return 1
	}
	if !profileRe.MatchString(*profile) {
		fmt.Fprintln(stderr, "invalid profile name")
		return 1
	}
	p, err := policy.LoadProfile(filepath.Join(*dir, *profile+".yaml"))
	if err != nil {
		fmt.Fprintf(stderr, "load policy: %v\n", err)
		return 1
	}
	f, err := os.Open(pos[0])
	if err != nil {
		fmt.Fprintf(stderr, "open input: %v\n", errors.Unwrap(err))
		return 1
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		fmt.Fprintln(stderr, "input must be a regular file")
		return 1
	}

	out := evaluate(p, f, st.Size(), *declared)
	writeJSON(stdout, out)
	if out.Decision != "allow_to_handler" {
		return 2
	}
	return 0
}

// evaluate runs detection and the Phase 0 policy decision. Every path that is not an
// explicit allow ends REJECTED with at least one reason code.
func evaluate(p *policy.Policy, r io.ReaderAt, size int64, declared string) scanOutput {
	lim := detect.Limits{MaxBytes: int64(p.MaxInputBytes)}
	if p.Image != nil {
		lim.MaxFrames = p.Image.MaxFrames
	}
	if p.Text != nil {
		lim.MaxLineBytes = p.Text.MaxLineBytes
	}
	d := detect.Detect(r, size, lim)
	out := scanOutput{
		Profile: p.Profile, PolicyVersion: p.Version, Size: size,
		DetectedType: d.Type, DeclaredType: declared, Detail: d.Detail,
		Width: d.Width, Height: d.Height, Frames: d.Frames, Reasons: []reason{},
	}
	codes := append([]verdict.ReasonCode(nil), d.Reasons...)
	switch {
	case d.OK():
		out.Structure = "valid"
	case d.Type != "":
		out.Structure = "invalid"
	default:
		out.Structure = "unknown"
	}
	if d.OK() {
		if !allowsDetected(p, d.Type) {
			codes = append(codes, verdict.TypeNotAllowed)
		}
		if im := p.Image; im != nil && d.Width > 0 {
			if d.Width > im.MaxWidth || d.Height > im.MaxHeight || int64(d.Width)*int64(d.Height) > im.MaxPixels {
				codes = append(codes, verdict.ImgDimensions)
			}
			if d.Type == detect.TypeGIF && im.GIFMode == "reject_animated" && d.Frames > 1 {
				codes = append(codes, verdict.ImgFrames)
			}
		}
	}
	if declared != "" && d.Type != "" && declared != d.Type {
		if p.OnDeclaredTypeMismatch == "warn" {
			out.Warnings = append(out.Warnings, reason{verdict.TypeDeclaredMismatch, verdict.TypeDeclaredMismatch.Description()})
		} else {
			codes = append(codes, verdict.TypeDeclaredMismatch)
		}
	}
	if len(codes) == 0 && d.OK() {
		out.Decision = "allow_to_handler"
		return out
	}
	if len(codes) == 0 {
		codes = []verdict.ReasonCode{verdict.TypeUnrecognized} // fail closed
	}
	out.Decision = string(verdict.Rejected)
	for _, c := range codes {
		out.Reasons = append(out.Reasons, reason{c, c.Description()})
	}
	return out
}

// allowsDetected maps the detector's generic text/plain onto the profile's text
// types: TXT, CSV and Markdown cannot be told apart structurally, so the specific
// handler is chosen later (ADR 0001).
func allowsDetected(p *policy.Policy, t string) bool {
	if t == detect.TypeText {
		return p.Allows(detect.TypeText) || p.Allows(detect.TypeCSV) || p.Allows(detect.TypeMarkdown)
	}
	return p.Allows(t)
}
