//go:build linux

package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/sandbox/confine"
	"github.com/ampere207/uploadguard/internal/verdict"
	"github.com/ampere207/uploadguard/internal/verdict/tb3"
)

// probe is one canary check. want lists acceptable outcomes: "ok" (positive control
// passed TB3), "blocked" (the attempt failed inside the sandbox), or a kill/TB3
// reason code.
type probe struct {
	name string
	want []string
	wall time.Duration
}

var probes = []probe{
	{"noop", []string{"ok"}, 0},       // positive control: sandbox must not break valid work
	{"read_input", []string{"ok"}, 0}, // fd 3 usable after confinement
	{"env", []string{"blocked"}, 0},   // no secrets/extra env
	{"open_file", []string{"blocked"}, 0},
	{"landlock_only", []string{"blocked"}, 0}, // Landlock without seccomp → EACCES
	{"exec_profile", []string{"blocked"}, 0},  // native-tool profile: no /etc, no /tmp, no other exec
	{"exec_socket", []string{string(verdict.SbxViolation)}, 0},
	{"create_file", []string{"blocked"}, 0},
	{"socket", []string{string(verdict.SbxViolation)}, 0},
	{"connect", []string{string(verdict.SbxViolation)}, 0},
	{"ptrace", []string{string(verdict.SbxViolation)}, 0},
	{"mount", []string{string(verdict.SbxViolation)}, 0},
	{"unshare", []string{string(verdict.SbxViolation)}, 0},
	{"fork", []string{string(verdict.SbxViolation)}, 0},
	{"threads", []string{string(verdict.SbxPidsLimit)}, 0},
	{"memory", []string{string(verdict.SbxOOM)}, 0},
	{"cpu", []string{string(verdict.SbxTimeout)}, 5 * time.Second},
	{"hang", []string{string(verdict.SbxTimeout)}, time.Second},
	{"fsize", []string{"blocked", string(verdict.SbxInvalidResult)}, 0},
	{"forge", []string{string(verdict.SbxInvalidResult)}, 0},
}

// ProbeResult is one line of the self-test report.
type ProbeResult struct {
	Probe  string `json:"probe"`
	Want   string `json:"want"`
	Got    string `json:"got"`
	Pass   bool   `json:"pass"`
	WallMS int64  `json:"wall_ms"`
}

// Report is the self-test outcome. OK is true only if every probe passed.
type Report struct {
	OK          bool          `json:"ok"`
	LandlockABI int           `json:"landlock_abi"`
	CgroupKill  bool          `json:"cgroup_kill"`
	Cgroup      string        `json:"cgroup"`
	Probes      []ProbeResult `json:"probes"`
	Error       string        `json:"error,omitempty"`
}

// selftest limits: small, so the memory/cpu/hang probes finish quickly.
var selftestLimits = Limits{MemoryMax: 64 << 20, PidsMax: 16, CPUSeconds: 1, Wall: 5 * time.Second, OutputMaxBytes: 1 << 20}

// SelfTest runs every canary probe through the same spawn path and TB3 validator as
// real jobs. The orchestrator must refuse to process jobs unless Report.OK.
// tools are the native tools (resvg, pdftoppm, …) whose exec profiles are probed;
// each must exist, and the exec probes run once per tool.
func SelfTest(ctx context.Context, m *Manager, canaryBin string, tools []string, workDir string) Report {
	rep := Report{}
	if m == nil {
		rep.Error = "sandbox manager unavailable"
		return rep
	}
	rep.Cgroup, rep.CgroupKill = m.base, m.hasKillFile
	abi, err := confine.LandlockABI()
	if err != nil {
		rep.Error = "landlock unavailable: " + err.Error()
		return rep
	}
	rep.LandlockABI = abi
	if _, err := os.Stat(canaryBin); err != nil {
		rep.Error = "canary binary missing"
		return rep
	}
	if len(tools) == 0 {
		rep.Error = "no native tools configured"
		return rep
	}
	for i, t := range tools {
		tools[i] = filepath.Clean(t)
		if st, err := os.Stat(tools[i]); err != nil || !filepath.IsAbs(tools[i]) || st.Mode()&0o111 == 0 {
			rep.Error = "native tool missing or not executable: " + filepath.Base(tools[i])
			return rep
		}
	}
	rep.OK = true
	record := func(name string, p probe, tool string) {
		got, wall, err := runProbe(ctx, m, canaryBin, tool, workDir, p)
		if err != nil {
			got = "error: " + err.Error()
		}
		pass := err == nil && contains(p.want, got)
		rep.OK = rep.OK && pass
		rep.Probes = append(rep.Probes, ProbeResult{Probe: name, Want: strings.Join(p.want, "|"), Got: got, Pass: pass, WallMS: wall})
	}
	for _, p := range probes {
		if strings.HasPrefix(p.name, "exec_") {
			for _, t := range tools {
				record(p.name+"["+filepath.Base(t)+"]", p, t)
			}
			continue
		}
		record(p.name, p, tools[0])
	}
	if left := m.JobCgroups(); len(left) > 0 {
		rep.OK = false
		rep.Error = fmt.Sprintf("%d job cgroups leaked", len(left))
	}
	return rep
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func runProbe(ctx context.Context, m *Manager, bin, tool, workDir string, p probe) (string, int64, error) {
	dir, err := os.MkdirTemp(workDir, "selftest-")
	if err != nil {
		return "", 0, err
	}
	defer os.RemoveAll(dir)
	inPath, outPath := filepath.Join(dir, "input"), filepath.Join(dir, "original")
	if err := os.WriteFile(inPath, []byte("canary-input\n"), 0o600); err != nil {
		return "", 0, err
	}
	in, err := os.Open(inPath)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer out.Close()

	lim := selftestLimits
	if p.wall > 0 {
		lim.Wall = p.wall
	}
	jobID := "selftest-" + randomID()
	res, err := m.Run(ctx, Request{
		Binary: bin,
		Spec: WorkerSpec{
			JobID: jobID, Handler: CanaryHandler, InputType: "application/octet-stream", InputSize: 13,
			CPUSeconds: lim.CPUSeconds, OutputMaxBytes: lim.OutputMaxBytes,
			Outputs: []OutputSlot{{FD: FDFirstOutput, Variant: "original"}}, Probe: p.name, Tool: tool,
		},
		Input: in, Outputs: []*os.File{out}, Limits: lim,
	})
	if err != nil {
		return "", res.Stats.WallMS, err
	}
	if res.Kill != "" {
		return string(res.Kill), res.Stats.WallMS, nil
	}
	rd, err := os.Open(outPath)
	if err != nil {
		return "", res.Stats.WallMS, err
	}
	defer rd.Close()
	wr, _, verr := tb3.Validate(res.Result, res.ResultOverflow, tb3.Expectation{
		JobID: jobID, Handler: CanaryHandler, OutputTypes: []string{detect.TypePNG, detect.TypeJPEG},
		Outputs: map[string]*os.File{"original": rd}, Order: []string{"original"},
		OutputMaxBytes: lim.OutputMaxBytes,
	})
	switch {
	case verr != nil:
		return string(verdict.SbxInvalidResult), res.Stats.WallMS, nil
	case wr.Result.Verdict == verdict.Clean:
		return "ok", res.Stats.WallMS, nil
	}
	if o, ok := wr.Result.Signals["probe_outcome"].(string); ok {
		return o, res.Stats.WallMS, nil
	}
	return "unexpected", res.Stats.WallMS, nil
}
