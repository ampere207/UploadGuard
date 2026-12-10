//go:build sandbox

// Resource tests (spec §14.4): bombs and hangs through the real pipeline. For each
// case: the expected reason code, the killing step finished within its wall budget
// + 1 s, worker peak memory within memory_max, no orphan job cgroups; and the
// orchestrator (this process) stays below 200 MB RSS. Results go to
// eval/report/resource.json and REPORT.md. Run via `make test-sandbox`.
package resource

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ampere207/uploadguard/eval/report"
	"github.com/ampere207/uploadguard/internal/jobs"
	"github.com/ampere207/uploadguard/internal/policy"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/storage"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
	"github.com/ampere207/uploadguard/internal/verdict"
)

const tenant = "t_resource"

type rig struct {
	p   *jobs.Pipeline
	m   *sandbox.Manager
	db  *pgxpool.Pool
	api *storage.Client
	dir string
}

// policyDir copies the shipped profiles and adds "slowscan": document in rasterize
// mode with a 2 s CPU / 4 s wall budget, so a render hang is killed quickly.
func policyDir(t *testing.T) string {
	dir := t.TempDir()
	for _, n := range []string{"media", "document", "ai_ingest"} {
		b, err := os.ReadFile("../../policies/" + n + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, n+".yaml"), b, 0o600)
	}
	b, _ := os.ReadFile("../../policies/document.yaml")
	s := strings.Replace(string(b), "profile: document", "profile: slowscan", 1)
	s = regexp.MustCompile(`mode: strict_validate[^\n]*`).ReplaceAllString(s, "mode: rasterize")
	s = regexp.MustCompile(`sandbox: \{[^}]*\}`).ReplaceAllString(s,
		"sandbox: { memory_max: 512Mi, cpu_seconds: 2, wall_seconds: 4, pids_max: 32, output_max_bytes: 52428800 }")
	os.WriteFile(filepath.Join(dir, "slowscan.yaml"), []byte(s), 0o600)
	return dir
}

func setup(t *testing.T) *rig {
	for _, k := range []string{"UG_DATABASE_URL", "UG_S3_ENDPOINT", "UG_WORKER_BIN", "UG_CANARY_BIN", "UG_RESVG_BIN"} {
		if os.Getenv(k) == "" {
			t.Skipf("SKIP: %s not set; run `make test-sandbox`", k)
		}
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, os.Getenv("UG_DATABASE_URL"))
	if err == nil {
		err = db.Ping(ctx)
	}
	if err != nil {
		t.Skipf("SKIP: database unreachable (%v)", err)
	}
	t.Cleanup(db.Close)
	m, err := sandbox.NewManager("")
	if err != nil {
		t.Skipf("SKIP: no delegated cgroup (%v)", err)
	}
	mk := func(ak, sk string) *storage.Client {
		c, err := storage.New(storage.Config{Endpoint: os.Getenv("UG_S3_ENDPOINT"), AccessKey: os.Getenv(ak), SecretKey: os.Getenv(sk)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	dir := policyDir(t)
	p, err := jobs.New(jobs.Config{PolicyDir: dir, WorkDir: t.TempDir(), WorkerBin: os.Getenv("UG_WORKER_BIN"),
		ResvgBin: os.Getenv("UG_RESVG_BIN")}, db, mk("UG_ORCH_S3_ACCESS_KEY", "UG_ORCH_S3_SECRET_KEY"), m,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	p.SetSelfTest(sandbox.Report{OK: true}) // the real self-test runs in internal/sandbox
	db.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1,$1) ON CONFLICT DO NOTHING`, tenant)
	return &rig{p: p, m: m, db: db, api: mk("UG_API_S3_ACCESS_KEY", "UG_API_S3_SECRET_KEY"), dir: dir}
}

func (r *rig) process(t *testing.T, profile, declared string, data []byte) (jobs.Outcome, error) {
	ctx := context.Background()
	fid, _ := uuid.NewV7()
	key, _ := storage.Key(tenant, fid.String(), "original")
	if err := r.api.Put(ctx, storage.BucketQuarantine, key, bytes.NewReader(data), int64(len(data)), "application/octet-stream", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Exec(ctx, `INSERT INTO files (id, tenant_id, profile, status, declared_type, quarantine_key) VALUES ($1,$2,$3,'QUEUED',$4,$5)`,
		fid, tenant, profile, declared, key); err != nil {
		t.Fatal(err)
	}
	return r.p.Process(ctx, jobs.Job{JobID: uuid.NewString(), FileID: fid.String(), TenantID: tenant, Profile: profile, QuarantineKey: key, Attempt: 1})
}

// maxRSSKB returns this process's peak resident set (VmHWM) in KiB.
func maxRSSKB() int64 {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "VmHWM:" {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			return n
		}
	}
	return 0
}

func xlsxCells(n int) []byte {
	var b strings.Builder
	b.WriteString(`<sheetData><row r="1">`)
	for i := 0; i < n; i++ {
		b.WriteString(`<c><v>1</v></c>`)
	}
	b.WriteString(`</row></sheetData>`)
	return tf.XLSXSheets(nil, [][3]string{{"S", "", b.String()}}, nil)
}

func renderHang(ops int) []byte {
	var b strings.Builder
	b.WriteString("1 w ")
	for i := 0; i < ops; i++ {
		fmt.Fprintf(&b, "%d %d m %d %d l S ", i%600, i%780, 600-i%600, 780-i%780)
	}
	return tf.PDFDoc(tf.PDFSpec{Content: b.String(), FlateContent: true})
}

func TestResourceLimits(t *testing.T) {
	r := setup(t)
	cases := []struct {
		name, profile, declared string
		in                      []byte
		want                    []string // any of these reasons; "accepted" allows CLEAN/SANITIZED
	}{
		{"zip ratio bomb (64 MiB of zeros)", "ai_ingest", "application/zip",
			tf.ZIPRaw(tf.ZIPEntry{Name: "z.txt", Data: bytes.Repeat([]byte("0"), 64<<20)}), []string{"UG-ZIP-004"}},
		{"pdf flate bomb (300 MiB)", "document", "application/pdf",
			tf.PDFDoc(tf.PDFSpec{Content: tf.FlateBombContent(300 << 20), FlateContent: true}), []string{"UG-PDF-004", "UG-SBX-002"}},
		{"png header bomb (100k x 100k)", "media", "image/png", tf.PixelBombPNG(100000, 100000), []string{"UG-IMG-001"}},
		{"png decompression within limits (40 MP)", "media", "image/png", tf.LargeGrayPNG(8192, 4880), []string{"UG-SBX-002", "accepted"}},
		{"gif frame bomb (400 frames)", "media", "image/gif", tf.GIF(400), []string{"UG-IMG-002"}},
		{"xlsx cell bomb (2.1M cells)", "ai_ingest", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsxCells(2_100_000), []string{"UG-OOXML-006", "UG-ZIP-004"}},
		{"svg depth bomb", "media", "image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg">` + strings.Repeat("<g>", 100) + strings.Repeat("</g>", 100) + `</svg>`), []string{"UG-SVG-002"}},
		{"svg token bomb", "media", "image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg">` + strings.Repeat("<rect/>\n", 60000) + `</svg>`), []string{"UG-SVG-002"}},
		{"pdf render hang (rasterize, 2 s CPU)", "slowscan", "application/pdf", renderHang(1_500_000), []string{"UG-SBX-001"}},
	}
	// Fixtures are built above (some transiently need hundreds of MB). Release that and
	// reset the peak-RSS counter so VmHWM measures only the orchestrator's work.
	runtime.GC()
	debug.FreeOSMemory()
	if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0); err != nil {
		t.Fatalf("reset peak RSS: %v", err)
	}
	var results []report.ResourceResult
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pol, err := policy.LoadProfile(filepath.Join(r.dir, c.profile+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			out, err := r.process(t, c.profile, c.declared, c.in)
			total := time.Since(start)
			if err != nil {
				t.Fatalf("process: %v", err)
			}
			got := "accepted"
			if out.Status == "REJECTED" || out.Status == "REVIEW" {
				got = strings.Trim(fmt.Sprint(out.Reasons), "[]")
			}
			rr := report.ResourceResult{Name: c.name, Want: strings.Join(c.want, "|"), Got: got,
				WallMS: total.Milliseconds(), WallBudget: int64(pol.Sandbox.WallSeconds)*1000 + 1000,
				OrchRSSKB: maxRSSKB(), Orphans: len(r.m.JobCgroups())}
			var stepWall int64
			for _, s := range out.Sandbox {
				rr.PeakMemory = max(rr.PeakMemory, s.PeakMemory)
				stepWall = max(stepWall, s.WallMS) // the killing (or longest) step
			}
			if len(out.Sandbox) > 0 {
				rr.WallMS = stepWall
			}
			match := slices.ContainsFunc(c.want, func(w string) bool {
				return w == got || slices.ContainsFunc(out.Reasons, func(r verdict.ReasonCode) bool { return string(r) == w })
			})
			// memory.peak may exceed memory.max by the allocation in flight when the OOM
			// killer fires (observed: one 4 KiB page); the limit itself is enforced.
			rr.Pass = match && rr.WallMS <= rr.WallBudget && rr.PeakMemory <= int64(pol.Sandbox.MemoryMax)+64<<10 && rr.Orphans == 0
			results = append(results, rr)
			t.Logf("%s: got %s, step wall %d ms (budget %d), peak %.1f MiB, orchestrator RSS %.1f MiB",
				c.name, got, rr.WallMS, rr.WallBudget, float64(rr.PeakMemory)/(1<<20), float64(rr.OrchRSSKB)/1024)
			if !rr.Pass {
				t.Fatalf("resource test failed: %+v", rr)
			}
		})
	}
	if rss := maxRSSKB(); rss >= 200*1024 {
		t.Fatalf("orchestrator RSS %d KiB ≥ 200 MB", rss)
	}
	if err := report.Save("../report/resource.json", results); err == nil {
		_ = report.WriteMarkdown("../report")
	}
}
