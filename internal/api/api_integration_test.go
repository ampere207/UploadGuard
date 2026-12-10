//go:build integration || sandbox

// Burp-style tampering cases (spec §14.6) reproduced as Go integration tests against
// the real handler with real Postgres, Redis and MinIO (`make compose-up migrate`).
// They skip with a reason if those are unreachable; they never silently pass.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/ampere207/uploadguard/internal/auth"
	"github.com/ampere207/uploadguard/internal/serve"
	"github.com/ampere207/uploadguard/internal/storage"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
)

type itEnv struct {
	db      *pgxpool.Pool
	rdb     *redis.Client
	store   *storage.Client
	signer  *serve.Signer
	tenant  string
	key     string // files:write + files:read
	roKey   string // files:read only
	srv     *Server
	ts      *httptest.Server
	policyD string
}

func itSetup(t *testing.T, mutate func(*Config)) *itEnv {
	t.Helper()
	for _, k := range []string{"UG_DATABASE_URL", "UG_S3_ENDPOINT", "UG_API_S3_ACCESS_KEY", "UG_URL_SIGNING_KEYS"} {
		if os.Getenv(k) == "" {
			t.Skipf("SKIP: %s not set; run `make test-integration` (needs compose-up + migrate)", k)
		}
	}
	ctx := context.Background()
	e := &itEnv{policyD: "../../policies"}
	var err error
	if e.db, err = pgxpool.New(ctx, os.Getenv("UG_DATABASE_URL")); err == nil {
		err = e.db.Ping(ctx)
	}
	if err != nil {
		t.Skipf("SKIP: database unreachable: %v", err)
	}
	t.Cleanup(e.db.Close)
	e.rdb = redis.NewClient(&redis.Options{Addr: envOr("UG_REDIS_ADDR", "127.0.0.1:56379")})
	if err := e.rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("SKIP: redis unreachable: %v", err)
	}
	t.Cleanup(func() { e.rdb.Close() })
	e.store, _ = storage.New(storage.Config{Endpoint: os.Getenv("UG_S3_ENDPOINT"),
		AccessKey: os.Getenv("UG_API_S3_ACCESS_KEY"), SecretKey: os.Getenv("UG_API_S3_SECRET_KEY")})
	if e.signer, err = serve.ParseKeys(os.Getenv("UG_URL_SIGNING_KEYS")); err != nil {
		t.Fatal(err)
	}
	e.tenant = "t_it_" + uuid.NewString()[:8]
	e.db.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1,$1)`, e.tenant)
	if e.key, err = auth.Create(ctx, e.db, e.tenant, []string{auth.ScopeFilesWrite, auth.ScopeFilesRead}); err != nil {
		t.Fatal(err)
	}
	e.roKey, _ = auth.Create(ctx, e.db, e.tenant, []string{auth.ScopeFilesRead})
	cfg := Config{PolicyDir: e.policyD, TempDir: t.TempDir(), ContentBaseURL: "http://ugcontent.test:8081",
		SyncWait: 300 * time.Millisecond, KeyRPM: 1000, TenantRPM: 1000, TenantBPM: 1 << 34}
	if mutate != nil {
		mutate(&cfg)
	}
	if e.srv, err = New(cfg, e.db, e.rdb, e.store, e.signer, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	e.ts = httptest.NewUnstartedServer(e.srv.Handler())
	e.ts.Config = HTTPServer("", e.srv.Handler())
	e.ts.Config.ReadTimeout = 2 * time.Second // short, for the slow-send case
	e.ts.Start()
	t.Cleanup(e.ts.Close)
	return e
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// part is one raw multipart part.
type part struct {
	headers string // raw header lines, CRLF-separated, without the trailing blank line
	body    []byte
}

func rawMultipart(boundary string, parts ...part) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		fmt.Fprintf(&b, "--%s\r\n%s\r\n\r\n", boundary, p.headers)
		b.Write(p.body)
		b.WriteString("\r\n")
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes()
}

func profilePart(p string) part {
	return part{`Content-Disposition: form-data; name="profile"`, []byte(p)}
}

func filePart(name, ctype string, body []byte) part {
	return part{fmt.Sprintf("Content-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: %s", name, ctype), body}
}

const bnd = "ugBoundary7MA4YWxkTrZu0gW"

func (e *itEnv) post(t *testing.T, key, ctype string, body io.Reader, hdr map[string]string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/v1/files", body)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	var m map[string]any
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = json.Unmarshal(b, &m)
	return resp, m
}

func errCode(m map[string]any) string {
	if e, ok := m["error"].(map[string]any); ok {
		c, _ := e["code"].(string)
		return c
	}
	return ""
}

func TestMultipartTampering(t *testing.T) {
	e := itSetup(t, nil)
	png := tf.PNG()
	mp := "multipart/form-data; boundary=" + bnd
	big := bytes.Repeat([]byte{'a'}, 10<<20+1)
	cases := []struct {
		name   string
		key    string
		ctype  string
		body   []byte
		status int
		code   string
	}{
		{"no api key", "", mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png)), 401, "unauthorized"},
		{"malformed api key", "ug_live_xx", mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png)), 401, "unauthorized"},
		{"unknown api key", "ug_live_AAAAAAAA_" + strings.Repeat("A", 43), mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png)), 401, "unauthorized"},
		{"read-only key cannot upload", e.roKey, mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png)), 403, "forbidden"},
		{"not multipart", e.key, "application/json", []byte(`{}`), 400, "bad_multipart"},
		{"missing boundary", e.key, "multipart/form-data", rawMultipart(bnd, profilePart("media")), 400, "bad_multipart"},
		{"boundary mismatch", e.key, "multipart/form-data; boundary=other", rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png)), 400, "bad_multipart"},
		{"truncated body", e.key, mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png))[:200], 400, ""},
		{"unknown profile", e.key, mp, rawMultipart(bnd, profilePart("../../etc"), filePart("a.png", "image/png", png)), 400, "unknown_profile"},
		{"profile after file", e.key, mp, rawMultipart(bnd, filePart("a.png", "image/png", png), profilePart("media")), 400, "profile_first"},
		{"duplicate file parts", e.key, mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png), filePart("b.png", "image/png", png)), 400, "duplicate_file"},
		{"too many parts", e.key, mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", png), part{`Content-Disposition: form-data; name="x"`, nil}, part{`Content-Disposition: form-data; name="y"`, nil}, part{`Content-Disposition: form-data; name="z"`, nil}), 400, ""},
		{"unexpected field", e.key, mp, rawMultipart(bnd, profilePart("media"), part{`Content-Disposition: form-data; name="tenant_id"`, []byte("t_other")}, filePart("a.png", "image/png", png)), 400, "unexpected_part"},
		{"oversized part header", e.key, mp, rawMultipart(bnd, profilePart("media"), part{"Content-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nX-Pad: " + strings.Repeat("p", 9000), png}), 400, "part_header_too_large"},
		{"oversized file part", e.key, mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", big)), 413, "UG-SIZE-001"},
		{"empty file", e.key, mp, rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", nil)), 400, "empty_file"},
		{"missing file", e.key, mp, rawMultipart(bnd, profilePart("media")), 400, "missing_file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, m := e.post(t, c.key, c.ctype, bytes.NewReader(c.body), nil)
			if resp == nil {
				t.Fatal("no response")
			}
			if resp.StatusCode != c.status || (c.code != "" && errCode(m) != c.code) {
				t.Fatalf("got %d %q, want %d %q", resp.StatusCode, errCode(m), c.status, c.code)
			}
		})
	}
}

// Accepted-at-API cases: metadata is hostile but only recorded (sanitized); the
// storage key never contains it and type detection happens later in the pipeline.
func TestHostileMetadataIsRecordedNotTrusted(t *testing.T) {
	e := itSetup(t, nil)
	mp := "multipart/form-data; boundary=" + bnd
	cases := []struct{ name, filename, ctype string }{
		{"path traversal filename", `../../../../etc/passwd`, "image/png"},
		{"windows path", `C:\\Windows\\system32\\a.png`, "image/png"},
		{"double extension", "avatar.php.jpg", "image/jpeg"},
		{"rtl override unicode", "invoice\u202Egnp.exe", "image/png"},
		{"spoofed content type on html", "x.png", "image/png"},
		{"very long filename", strings.Repeat("a", 1000) + ".png", "image/png"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := tf.PNG()
			if strings.Contains(c.name, "html") {
				body = []byte("<html><script>alert('ug-test')</script></html>")
			}
			resp, m := e.post(t, e.key, mp, bytes.NewReader(rawMultipart(bnd, profilePart("media"), filePart(c.filename, c.ctype, body))), nil)
			if resp == nil || resp.StatusCode != http.StatusAccepted {
				t.Fatalf("status %v body %v", resp, m)
			}
			id, _ := m["file_id"].(string)
			var name, decl, key, status string
			e.db.QueryRow(context.Background(), `SELECT coalesce(declared_name,''), coalesce(declared_type,''), quarantine_key, status::text
				FROM files WHERE id=$1 AND tenant_id=$2`, id, e.tenant).Scan(&name, &decl, &key, &status)
			if key != "t/"+e.tenant+"/"+id+"/original" {
				t.Fatalf("storage key derived from user input: %q", key)
			}
			if len(name) > 255 || strings.ContainsRune(name, '\u202E') || strings.ContainsAny(name, "\x00\r\n") {
				t.Fatalf("declared_name not sanitized: %q", name)
			}
			if decl != c.ctype || status != "QUEUED" {
				t.Fatalf("declared_type %q status %q", decl, status)
			}
		})
	}
}

func TestChunkedAndSlowBodies(t *testing.T) {
	e := itSetup(t, nil)
	mp := "multipart/form-data; boundary=" + bnd
	body := rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", tf.PNG()))

	t.Run("chunked transfer encoding", func(t *testing.T) {
		pr, pw := io.Pipe()
		go func() { pw.Write(body); pw.Close() }() // unknown length → chunked
		resp, m := e.post(t, e.key, mp, pr, nil)
		if resp == nil || resp.StatusCode != http.StatusAccepted {
			t.Fatalf("chunked upload: %v %v", resp, m)
		}
	})
	t.Run("slow send is cut off by the read timeout", func(t *testing.T) {
		pr, pw := io.Pipe()
		go func() {
			pw.Write(body[:100])
			time.Sleep(4 * time.Second) // beyond the 2s ReadTimeout
			pw.Write(body[100:])
			pw.Close()
		}()
		start := time.Now()
		resp, _ := e.post(t, e.key, mp, pr, nil)
		if resp != nil && resp.StatusCode < 400 {
			t.Fatalf("slow body accepted with %d", resp.StatusCode)
		}
		if time.Since(start) > 4*time.Second+2*time.Second {
			t.Fatal("server held the slow connection too long")
		}
	})
}

func TestIdempotency(t *testing.T) {
	e := itSetup(t, nil)
	mp := "multipart/form-data; boundary=" + bnd
	body := rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", tf.PNG()))
	k := "idem-" + uuid.NewString()[:12]
	r1, m1 := e.post(t, e.key, mp, bytes.NewReader(body), map[string]string{"Idempotency-Key": k})
	r2, m2 := e.post(t, e.key, mp, bytes.NewReader(body), map[string]string{"Idempotency-Key": k})
	if r1.StatusCode != r2.StatusCode || m1["file_id"] != m2["file_id"] || r2.Header.Get("Idempotent-Replay") != "true" {
		t.Fatalf("replay differs: %d %v / %d %v", r1.StatusCode, m1, r2.StatusCode, m2)
	}
	other := rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", tf.JPEG()))
	if r, m := e.post(t, e.key, mp, bytes.NewReader(other), map[string]string{"Idempotency-Key": k}); r.StatusCode != 422 || errCode(m) != "idempotency_mismatch" {
		t.Fatalf("reuse with different body: %d %v", r.StatusCode, m)
	}
	if r, _ := e.post(t, e.key, mp, bytes.NewReader(body), map[string]string{"Idempotency-Key": "bad key!"}); r.StatusCode != 400 {
		t.Fatalf("invalid key: %d", r.StatusCode)
	}
	// A client error must not burn the key.
	k2 := "idem-" + uuid.NewString()[:12]
	e.post(t, e.key, mp, bytes.NewReader(rawMultipart(bnd, profilePart("media"))), map[string]string{"Idempotency-Key": k2})
	if r, _ := e.post(t, e.key, mp, bytes.NewReader(body), map[string]string{"Idempotency-Key": k2}); r.StatusCode != http.StatusAccepted {
		t.Fatalf("key burned by a 400: %d", r.StatusCode)
	}
}

func TestRateLimit(t *testing.T) {
	e := itSetup(t, func(c *Config) { c.KeyRPM = 2 })
	var last *http.Response
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/v1/files/"+uuid.NewString(), nil)
		req.Header.Set("Authorization", "Bearer "+e.key)
		last, _ = e.ts.Client().Do(req)
		last.Body.Close()
	}
	if last.StatusCode != http.StatusTooManyRequests || last.Header.Get("Retry-After") == "" {
		t.Fatalf("third request: %d", last.StatusCode)
	}
	e2 := itSetup(t, func(c *Config) { c.TenantBPM = 100 }) // smaller than one request body
	mp := "multipart/form-data; boundary=" + bnd
	if r, m := e2.post(t, e2.key, mp, bytes.NewReader(rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", tf.LargeGrayPNG(64, 64)))), nil); r.StatusCode != 429 {
		t.Fatalf("bytes/min limit: %d %v", r.StatusCode, m)
	}
}

func TestTenantIsolationAndPresign(t *testing.T) {
	a := itSetup(t, nil)
	b := itSetup(t, nil)
	mp := "multipart/form-data; boundary=" + bnd
	_, m := a.post(t, a.key, mp, bytes.NewReader(rawMultipart(bnd, profilePart("media"), filePart("a.png", "image/png", tf.PNG()))), nil)
	id := m["file_id"].(string)
	for _, path := range []string{"/v1/files/" + id, "/v1/files/" + id + "/content-url"} {
		req, _ := http.NewRequest(http.MethodGet, b.ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+b.key)
		resp, _ := b.ts.Client().Do(req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("tenant B reading tenant A's %s: %d", path, resp.StatusCode)
		}
	}

	presign := func(body string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, a.ts.URL+"/v1/files/presign", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+a.key)
		resp, err := a.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}
	if r, _ := presign(`{"profile":"media","expected_size":104857600}`); r.StatusCode != 413 {
		t.Fatalf("oversized expected_size: %d", r.StatusCode)
	}
	if r, _ := presign(`{"profile":"media","expected_size":10,"tenant_id":"x"}`); r.StatusCode != 400 {
		t.Fatalf("unknown field: %d", r.StatusCode)
	}
	r, out := presign(`{"profile":"media","expected_size":100}`)
	if r.StatusCode != 200 {
		t.Fatalf("presign: %d %v", r.StatusCode, out)
	}
	up := out["upload"].(map[string]any)
	fields := up["fields"].(map[string]any)
	postForm := func(content []byte) int {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for k, v := range fields {
			w.WriteField(k, v.(string))
		}
		f, _ := w.CreateFormFile("file", "x")
		f.Write(content)
		w.Close()
		resp, err := http.Post(up["url"].(string), w.FormDataContentType(), &buf)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// content-length-range is enforced by storage itself.
	if st := postForm(bytes.Repeat([]byte{'x'}, 10<<20+1)); st < 400 {
		t.Fatalf("storage accepted an oversized presigned upload: %d", st)
	}
	if st := postForm(tf.PNG()); st >= 300 {
		t.Fatalf("presigned upload failed: %d", st)
	}
}
