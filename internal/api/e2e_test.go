//go:build sandbox

// End-to-end (Phase 2 acceptance): upload → sandboxed verdict → content URL → served
// from ug-serve with the exact header policy. Runs the real API, orchestrator
// consumer/bridge (sandboxed workers + resvg) and ug-serve in one process; needs a
// delegated cgroup, so it runs via `make test-sandbox`.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"archive/zip"

	"github.com/google/uuid"

	"github.com/ampere207/uploadguard/internal/audit"
	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/handlers/svg"
	"github.com/ampere207/uploadguard/internal/jobs"
	"github.com/ampere207/uploadguard/internal/queue"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/serve"
	"github.com/ampere207/uploadguard/internal/storage"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
)

// policyDirWithIcons copies the repo policies and adds a private, sanitize-mode SVG
// profile "icons".
func policyDirWithIcons(t *testing.T) string {
	dir := t.TempDir()
	for _, n := range []string{"media", "document", "ai_ingest"} {
		b, err := os.ReadFile("../../policies/" + n + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, n+".yaml"), b, 0o600)
	}
	b, _ := os.ReadFile("../../policies/media.yaml")
	icons := strings.NewReplacer("profile: media", "profile: icons", "mode: rasterize", "mode: sanitize",
		"disposition: inline", "disposition: attachment\n  url_ttl_seconds: 60").Replace(string(b))
	icons = regexp.MustCompile(`access: public[^\n]*`).ReplaceAllString(icons, "access: private")
	os.WriteFile(filepath.Join(dir, "icons.yaml"), []byte(icons), 0o600)
	addScansProfile(t, dir)
	return dir
}

type e2e struct {
	*itEnv
	content *httptest.Server
}

func e2eSetup(t *testing.T) *e2e {
	for _, k := range []string{"UG_WORKER_BIN", "UG_CANARY_BIN", "UG_RESVG_BIN", "UG_ORCH_S3_ACCESS_KEY", "UG_SERVE_S3_ACCESS_KEY"} {
		if os.Getenv(k) == "" {
			t.Skipf("SKIP: %s not set; run `make test-sandbox`", k)
		}
	}
	m, err := sandbox.NewManager("")
	if err != nil {
		t.Skipf("SKIP: no delegated cgroup (%v)", err)
	}
	pdir := policyDirWithIcons(t)
	e := itSetup(t, func(c *Config) { c.PolicyDir = pdir; c.SyncWait = 20 * time.Second })
	e.policyD = pdir
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	orc, _ := storage.New(storage.Config{Endpoint: os.Getenv("UG_S3_ENDPOINT"),
		AccessKey: os.Getenv("UG_ORCH_S3_ACCESS_KEY"), SecretKey: os.Getenv("UG_ORCH_S3_SECRET_KEY")})
	p, err := jobs.New(jobs.Config{PolicyDir: pdir, WorkDir: t.TempDir(), WorkerBin: os.Getenv("UG_WORKER_BIN"),
		ResvgBin: os.Getenv("UG_RESVG_BIN")}, e.db, orc, m, log)
	if err != nil {
		t.Fatal(err)
	}
	rep := sandbox.SelfTest(ctx, m, os.Getenv("UG_CANARY_BIN"), []string{os.Getenv("UG_RESVG_BIN"), "/usr/bin/pdftoppm", "/usr/bin/pdftotext"}, t.TempDir())
	if !rep.OK {
		for _, pr := range rep.Probes {
			if !pr.Pass {
				t.Errorf("probe %s: want %s got %s", pr.Probe, pr.Want, pr.Got)
			}
		}
		t.Fatalf("self-test failed: %s", rep.Error)
	}
	p.SetSelfTest(rep)
	q := queue.New(e.rdb, "e2e-"+uuid.NewString()[:8])
	if err := q.EnsureGroup(ctx); err != nil {
		t.Fatal(err)
	}
	r := &jobs.Runner{P: p, Q: q, RDB: e.rdb, MaxConcurrent: 2}
	go r.Consume(ctx)
	go r.Bridge(ctx)

	srvStore, _ := storage.New(storage.Config{Endpoint: os.Getenv("UG_S3_ENDPOINT"),
		AccessKey: os.Getenv("UG_SERVE_S3_ACCESS_KEY"), SecretKey: os.Getenv("UG_SERVE_S3_SECRET_KEY")})
	ss, err := serve.New(pdir, e.db, srvStore, e.signer, log)
	if err != nil {
		t.Fatal(err)
	}
	content := httptest.NewServer(ss.Handler())
	t.Cleanup(content.Close)
	return &e2e{itEnv: e, content: content}
}

func (e *e2e) upload(t *testing.T, profile, name string, body []byte) (int, map[string]any) {
	t.Helper()
	d := detect.Detect(bytes.NewReader(body), int64(len(body)), detect.Limits{})
	resp, m := e.post(t, e.key, "multipart/form-data; boundary="+bnd,
		bytes.NewReader(rawMultipart(bnd, profilePart(profile), filePart(name, d.Type, body))), nil)
	if resp == nil {
		t.Fatal("no response")
	}
	return resp.StatusCode, m
}

func (e *e2e) get(t *testing.T, path string) (int, map[string]any) {
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+e.key)
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// fetch rewrites the content-site URL to the test server and GETs it.
func (e *e2e) fetch(t *testing.T, raw string) (*http.Response, []byte) {
	u, _ := url.Parse(raw)
	resp, err := http.Get(e.content.URL + u.RequestURI())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func verdictOf(m map[string]any) (string, []any) {
	v, _ := m["verdict"].(map[string]any)
	s, _ := v["verdict"].(string)
	r, _ := v["reasons"].([]any)
	return s, r
}

const hostileSVG = `<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg" width="120" height="60" onload="alert('ug-test')">
<script>alert('ug-test')</script><image href="https://example.invalid/t.png"/>
<rect width="120" height="60" fill="#2a6" style="stroke:#000;fill:url(https://example.invalid/x)"/></svg>`

func TestEndToEnd(t *testing.T) {
	e := e2eSetup(t)

	t.Run("png → public inline image", func(t *testing.T) {
		st, m := e.upload(t, "media", "a.png", tf.PNG())
		if v, _ := verdictOf(m); st != 200 || (v != "CLEAN" && v != "SANITIZED") {
			t.Fatalf("upload: %d %v", st, m)
		}
		id := m["file_id"].(string)
		st, cu := e.get(t, "/v1/files/"+id+"/content-url?variant=w128")
		if st != 200 || !strings.Contains(cu["url"].(string), "/p/"+id+"/w128/") {
			t.Fatalf("content-url: %d %v", st, cu)
		}
		resp, body := e.fetch(t, cu["url"].(string))
		want := map[string]string{"Content-Type": "image/jpeg", "X-Content-Type-Options": "nosniff",
			"Content-Security-Policy": serve.CSP, "Cross-Origin-Resource-Policy": "cross-origin",
			"Referrer-Policy": "no-referrer", "Content-Disposition": "inline",
			"Cache-Control": "public, max-age=31536000, immutable"}
		for k, v := range want {
			if resp.Header.Get(k) != v {
				t.Errorf("%s = %q, want %q", k, resp.Header.Get(k), v)
			}
		}
		if d := detect.Detect(bytes.NewReader(body), int64(len(body)), detect.Limits{}); resp.StatusCode != 200 || !d.OK() || d.Type != detect.TypeJPEG {
			t.Fatalf("served body: %d %+v", resp.StatusCode, d)
		}
		bad := strings.Replace(cu["url"].(string), "/w128/", "/w128/0", 1)
		if r, _ := e.fetch(t, bad); r.StatusCode != 404 {
			t.Fatalf("tampered content address: %d", r.StatusCode)
		}
		if r, _ := http.Post(e.content.URL+"/p/"+id+"/w128/x", "text/plain", nil); r.StatusCode != 405 {
			t.Fatalf("POST to content site: %d", r.StatusCode)
		}
	})

	t.Run("hostile svg → rasterized via resvg", func(t *testing.T) {
		st, m := e.upload(t, "media", "evil.svg", []byte(hostileSVG))
		if v, _ := verdictOf(m); st != 200 || v != "SANITIZED" {
			t.Fatalf("upload: %d %v", st, m)
		}
		if vv := m["verdict"].(map[string]any); vv["detected_type"] != "image/svg+xml" || vv["output_type"] == "image/svg+xml" {
			t.Fatalf("not rasterized: %v", vv)
		}
	})

	t.Run("svg sanitize → private attachment, signed URL", func(t *testing.T) {
		st, m := e.upload(t, "icons", "icon.svg", []byte(hostileSVG))
		if v, _ := verdictOf(m); st != 200 || v != "SANITIZED" {
			t.Fatalf("upload: %d %v", st, m)
		}
		id := m["file_id"].(string)
		st, cu := e.get(t, "/v1/files/"+id+"/content-url")
		if st != 200 {
			t.Fatalf("content-url: %d %v", st, cu)
		}
		before, _ := auditCount(e)
		resp, body := e.fetch(t, cu["url"].(string))
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/svg+xml" ||
			resp.Header.Get("Content-Disposition") != `attachment; filename="`+id+`.svg"` ||
			resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Cache-Control") != "private, no-store" ||
			resp.Header.Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Fatalf("headers: %d %v", resp.StatusCode, resp.Header)
		}
		if err := svg.ValidateOutput(body, 50000, 32); err != nil || bytes.Contains(body, []byte("alert")) {
			t.Fatalf("served SVG fails the independent validator: %v\n%s", err, body)
		}
		if after, _ := auditCount(e); after != before+1 {
			t.Fatalf("private access not audited (%d → %d)", before, after)
		}
		if id, err := audit.Verify(context.Background(), e.db); err != nil {
			t.Fatalf("audit chain broken at %d: %v", id, err)
		}
		u, _ := url.Parse(cu["url"].(string))
		expired := u.Path + "?" + e.signer.SignedQuery(e.tenant, id, "original", time.Now().Add(-time.Second))
		if r, err := http.Get(e.content.URL + expired); err != nil || r.StatusCode != 403 {
			t.Fatalf("expired URL replay: %v %v", r.StatusCode, err)
		}
		q := u.Query()
		q.Set("sig", strings.Repeat("0", 64))
		if r, _ := http.Get(e.content.URL + u.Path + "?" + q.Encode()); r.StatusCode != 403 {
			t.Fatalf("tampered signature: %d", r.StatusCode)
		}
		if r, _ := http.Get(e.content.URL + u.Path); r.StatusCode != 403 {
			t.Fatalf("unsigned private URL: %d", r.StatusCode)
		}
	})

	t.Run("zip → canonical repack, not served (ai_ingest)", func(t *testing.T) {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for _, f := range []struct {
			n string
			d []byte
		}{{"photos/a.png", tf.PNG()}, {"b.jpeg", tf.JPEG()}} {
			w, _ := zw.Create(f.n)
			w.Write(f.d)
		}
		zw.Close()
		st, m := e.upload(t, "ai_ingest", "x.zip", b.Bytes())
		if v, _ := verdictOf(m); st != 200 || v != "CLEAN" {
			t.Fatalf("upload: %d %v", st, m)
		}
		if st, _ := e.get(t, "/v1/files/"+m["file_id"].(string)+"/content-url"); st != 409 {
			t.Fatalf("ai_ingest must not be served: %d", st)
		}
	})

	t.Run("pdf without pages in document → malformed", func(t *testing.T) {
		// tf.PDF() is a page-less skeleton: structurally a PDF, but not a valid document.
		st, m := e.upload(t, "document", "x.pdf", tf.PDF())
		if v, r := verdictOf(m); st != 422 || v != "REJECTED" || len(r) == 0 || r[0] != "UG-PDF-010" {
			t.Fatalf("got %d %v", st, m)
		}
	})

	t.Run("presigned upload → event bridge → verdict", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/v1/files/presign", strings.NewReader(`{"profile":"media","expected_size":100}`))
		req.Header.Set("Authorization", "Bearer "+e.key)
		resp, err := e.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		up := out["upload"].(map[string]any)
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for k, v := range up["fields"].(map[string]any) {
			w.WriteField(k, v.(string))
		}
		f, _ := w.CreateFormFile("file", "x")
		f.Write(tf.PNG())
		w.Close()
		r2, err := http.Post(up["url"].(string), w.FormDataContentType(), &buf)
		if err != nil || r2.StatusCode >= 300 {
			t.Fatalf("presigned POST: %v %v", r2, err)
		}
		id := out["file_id"].(string)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			_, m := e.get(t, "/v1/files/"+id)
			if s := m["status"]; s == "CLEAN" || s == "SANITIZED" {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
		t.Fatal("presigned upload never reached a verdict")
	})
}

func auditCount(e *e2e) (int, error) {
	var n int
	err := e.db.QueryRow(context.Background(), `SELECT count(*) FROM audit_log`).Scan(&n)
	return n, err
}
