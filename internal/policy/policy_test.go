package policy

import (
	"strings"
	"testing"
)

func mustProfile(t *testing.T, name string) *Policy {
	t.Helper()
	p, err := LoadProfile("../../policies/" + name + ".yaml")
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return p
}

func TestShippedProfilesValid(t *testing.T) {
	for _, n := range []string{"media", "document", "ai_ingest"} {
		mustProfile(t, n)
	}
}

const minimal = `profile: media
version: 1
max_input_bytes: 1048576
allowed_types: [image/png]
sandbox: {memory_max: 64Mi, cpu_seconds: 1, wall_seconds: 2, pids_max: 4, output_max_bytes: 1048576}
serving: {access: public}
`

func TestParseAndValidate(t *testing.T) {
	cases := []struct {
		name, yaml, wantErr string
	}{
		{"minimal ok", minimal, ""},
		{"unknown top-level key", minimal + "bogus: 1\n", "field bogus not found"},
		{"unknown nested key", minimal + "image: {max_widht: 10}\n", "field max_widht not found"},
		{"duplicate key", minimal + "version: 2\n", "already defined"},
		{"multiple documents", minimal + "---\n" + minimal, "multiple YAML documents"},
		{"unknown type", strings.Replace(minimal, "image/png", "text/html", 1), `unknown type "text/html"`},
		{"zero limit", strings.Replace(minimal, "pids_max: 4", "pids_max: 0", 1), "sandbox.pids_max: must be > 0"},
		{"bad enum", minimal + "on_declared_type_mismatch: ignore\n", "not one of warn|reject"},
		{"exceeds global max", strings.Replace(minimal, "1048576\nallowed", "1Gi\nallowed", 1), "exceeds global maximum"},
		{"bad byte size", strings.Replace(minimal, "64Mi", "64MB", 1), "invalid byte size"},
		{"negative size", strings.Replace(minimal, "64Mi", "-1", 1), "invalid byte size"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := Parse(strings.NewReader(c.yaml))
			if err == nil {
				p.Effective()
				err = p.Validate()
			}
			if c.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("error = %v, want containing %q", err, c.wantErr)
			}
		})
	}
}

func TestTenantOverride(t *testing.T) {
	cases := []struct {
		name, yaml, wantErr string
	}{
		{"tighten size and types", "max_input_bytes: 1048576\nsync_max_bytes: 1048576\nallowed_types: [image/png]\n", ""},
		{"tighten enum", "on_declared_type_mismatch: reject\nimage: {gif_mode: reject_animated}\n", ""},
		{"loosen size", "max_input_bytes: 20971520\n", "loosens base"},
		{"loosen sandbox memory", "sandbox: {memory_max: 512Mi}\n", "loosens base"},
		{"add type", "allowed_types: [image/png, application/pdf]\n", "not allowed by the base profile"},
		{"loosen enum", "svg: {mode: sanitize}\n", "loosens base"},
		{"loosen serving", "serving: {access: public, disposition: inline}\n", ""},
		{"add block absent from base", "pdf: {max_pages: 1}\n", "block not present"},
		{"unknown key", "bogus: 1\n", "field bogus not found"},
	}
	base := mustProfile(t, "media")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ov, err := Parse(strings.NewReader("profile: media\ntenant_id: t_1\nversion: 1\n" + c.yaml))
			if err == nil {
				_, err = ApplyTenantOverride(base, ov)
			}
			if c.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("error = %v, want containing %q", err, c.wantErr)
			}
		})
	}

	doc := mustProfile(t, "document")
	ov, _ := Parse(strings.NewReader("profile: document\ntenant_id: t_1\nversion: 1\npdf: {reject_encrypted: false}\nserving: {access: public}\n"))
	if _, err := ApplyTenantOverride(doc, ov); err == nil || !strings.Contains(err.Error(), "reject_encrypted") || !strings.Contains(err.Error(), "serving.access") {
		t.Fatalf("want bool and access loosening rejected, got %v", err)
	}
}
