//go:build linux && sandbox

// Sandbox and resource tests (spec §14.4, §14.5). They need a delegated cgroup v2
// subtree, user namespaces and Landlock, so they are behind the `sandbox` tag and run
// via `make test-sandbox` (inside `systemd-run --user --scope -p Delegate=yes`).
// If the environment is missing they SKIP with the reason; they never silently pass.
package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ampere207/uploadguard/internal/detect"
	imgh "github.com/ampere207/uploadguard/internal/handlers/image"
	tf "github.com/ampere207/uploadguard/internal/testfixtures"
	"github.com/ampere207/uploadguard/internal/verdict"
	"github.com/ampere207/uploadguard/internal/verdict/tb3"
)

var resvgBin = os.Getenv("UG_RESVG_BIN")

func env(t *testing.T) (*Manager, string, string) {
	t.Helper()
	worker, canary := os.Getenv("UG_WORKER_BIN"), os.Getenv("UG_CANARY_BIN")
	if worker == "" || canary == "" || resvgBin == "" {
		t.Skip("SKIP: UG_WORKER_BIN/UG_CANARY_BIN/UG_RESVG_BIN not set; run `make test-sandbox`")
	}
	m, err := NewManager("")
	if err != nil {
		t.Skipf("SKIP: no delegated cgroup (%v); run `make test-sandbox`", err)
	}
	return m, worker, canary
}

func TestSelfTestPasses(t *testing.T) {
	m, _, canary := env(t)
	rep := SelfTest(context.Background(), m, canary, toolBins(), t.TempDir())
	for _, p := range rep.Probes {
		t.Logf("%-14s want=%-22s got=%-12s pass=%v %dms", p.Probe, p.Want, p.Got, p.Pass, p.WallMS)
	}
	if !rep.OK {
		t.Fatalf("self-test failed: %s", rep.Error)
	}
}

func TestSelfTestFailsClosedWithoutCanary(t *testing.T) {
	m, _, _ := env(t)
	if rep := SelfTest(context.Background(), m, "/nonexistent/ug-worker-canary", toolBins(), t.TempDir()); rep.OK {
		t.Fatal("self-test must fail when the canary is missing")
	}
	if rep := SelfTest(context.Background(), m, canaryPath(), []string{"/nonexistent/resvg"}, t.TempDir()); rep.OK {
		t.Fatal("self-test must fail when the native tool is missing")
	}
	if rep := SelfTest(context.Background(), nil, "/bin/true", toolBins(), t.TempDir()); rep.OK {
		t.Fatal("self-test must fail without a sandbox manager")
	}
}

// runImage runs the real image handler in the sandbox and validates at TB3.
func runImage(t *testing.T, m *Manager, worker string, input []byte, lim Limits, cfg imgh.Config) (verdict.ReasonCode, verdict.WorkerResult, Stats) {
	t.Helper()
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input")
	if err := os.WriteFile(inPath, input, 0o600); err != nil {
		t.Fatal(err)
	}
	in, _ := os.Open(inPath)
	defer in.Close()
	d := detect.Detect(in, int64(len(input)), detect.Limits{})
	if !d.OK() {
		t.Fatalf("fixture does not detect: %+v", d)
	}
	names := imgh.VariantNames(cfg)
	var outs []*os.File
	var slots []OutputSlot
	for i, n := range names {
		f, err := os.OpenFile(filepath.Join(dir, n), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		outs = append(outs, f)
		slots = append(slots, OutputSlot{FD: FDFirstOutput + i, Variant: n})
	}
	cj, _ := json.Marshal(cfg)
	jobID := "test-" + randomID()
	res, err := m.Run(context.Background(), Request{
		Binary: worker, Input: in, Outputs: outs, Limits: lim,
		Spec: WorkerSpec{JobID: jobID, Handler: imgh.Name, InputType: d.Type, InputSize: int64(len(input)),
			CPUSeconds: lim.CPUSeconds, OutputMaxBytes: lim.OutputMaxBytes, Outputs: slots, Config: cj},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Kill != "" {
		return res.Kill, verdict.WorkerResult{}, res.Stats
	}
	rd := map[string]*os.File{}
	for _, n := range names {
		f, _ := os.Open(filepath.Join(dir, n))
		defer f.Close()
		rd[n] = f
	}
	wr, _, verr := tb3.Validate(res.Result, res.ResultOverflow, tb3.Expectation{
		JobID: jobID, Handler: imgh.Name, OutputTypes: imgh.OutputTypes, Outputs: rd, Order: names,
		OutputMaxBytes: lim.OutputMaxBytes, MaxWidth: cfg.MaxWidth, MaxHeight: cfg.MaxHeight,
	})
	if verr != nil {
		t.Logf("worker log: %s", res.LogHead)
		return verdict.SbxInvalidResult, wr, res.Stats
	}
	if wr.Result.Verdict == verdict.Rejected {
		return wr.Result.Reasons[0], wr, res.Stats
	}
	return "", wr, res.Stats
}

func TestImageResourceLimits(t *testing.T) {
	m, worker, _ := env(t)
	cfg := imgh.Config{MaxWidth: 8192, MaxHeight: 8192, MaxPixels: 40_000_000, GIFMode: "first_frame",
		MaxFrames: 300, Output: "auto", JPEGQuality: 88, ApplyEXIFOrientation: true, MaxLongEdge: 2048, Variants: []int{512, 128}}
	lim := Limits{MemoryMax: 64 << 20, PidsMax: 16, CPUSeconds: 5, Wall: 10 * time.Second, OutputMaxBytes: 8 << 20}
	cases := []struct {
		name string
		in   []byte
		want verdict.ReasonCode // "" = CLEAN/SANITIZED
	}{
		{"valid png", tf.PNG(), ""},
		{"valid jpeg", tf.JPEG(), ""},
		{"animated gif", tf.GIF(5), ""},
		{"pixel bomb header (100k x 100k)", tf.PixelBombPNG(100000, 100000), verdict.ImgDimensions},
		{"pixel bomb within limits → OOM", tf.LargeGrayPNG(6000, 4000), verdict.SbxOOM},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			got, wr, st := runImage(t, m, worker, c.in, lim, cfg)
			if got != c.want {
				t.Fatalf("got %q (verdict %s), want %q; stats %+v", got, wr.Result.Verdict, c.want, st)
			}
			if el := time.Since(start); el > lim.Wall+time.Second {
				t.Fatalf("took %v, budget wall+1s", el)
			}
			t.Logf("%s: %q peak_mem=%d cpu=%dms wall=%dms", c.name, got, st.PeakMemory, st.CPUMS, st.WallMS)
		})
	}
	if left := m.JobCgroups(); len(left) != 0 {
		t.Fatalf("orphan job cgroups: %v", left)
	}
}

func canaryPath() string { return os.Getenv("UG_CANARY_BIN") }

func toolBins() []string {
	return []string{resvgBin, envDefault("UG_PDFTOPPM_BIN", "/usr/bin/pdftoppm"), envDefault("UG_PDFTOTEXT_BIN", "/usr/bin/pdftotext")}
}

func envDefault(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
