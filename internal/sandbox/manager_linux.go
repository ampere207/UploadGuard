//go:build linux

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ampere207/uploadguard/internal/verdict"
)

const (
	cgroupRoot     = "/sys/fs/cgroup"
	leafName       = "orchestrator"
	maxStderrBytes = 256 << 10
)

// requiredControllers must be delegated to the orchestrator's cgroup.
var requiredControllers = []string{"memory", "pids", "cpu"}

// Manager owns a delegated cgroup v2 subtree and spawns workers into per-job child
// cgroups. It is safe for concurrent use.
type Manager struct {
	base        string // delegated cgroup the orchestrator owns
	hasKillFile bool   // cgroup.kill available (Linux 5.14+)
}

// NewManager prepares the delegated cgroup: the calling process moves into a leaf
// "<base>/orchestrator" (cgroup v2 forbids processes in non-leaf cgroups with
// controllers enabled), then memory/pids/cpu are enabled for job children.
//
// base is the cgroup to use; "" means the caller's own cgroup. Run the orchestrator
// under `systemd-run --user --scope -p Delegate=yes` (or as root / in a container with
// a writable cgroupns) so that cgroup is writable. Any failure is fatal: callers must
// not process jobs without a Manager (fail closed).
func NewManager(base string) (*Manager, error) {
	if base == "" {
		own, err := ownCgroup()
		if err != nil {
			return nil, err
		}
		base = own
		if filepath.Base(base) == leafName { // already moved in an earlier NewManager
			base = filepath.Dir(base)
		}
	}
	if err := checkCgroupPath(base); err != nil {
		return nil, err
	}
	leaf := filepath.Join(base, leafName)
	if err := os.Mkdir(leaf, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("cgroup not delegated to this process (run under systemd-run --user --scope -p Delegate=yes): %w", err)
	}
	if err := os.WriteFile(filepath.Join(leaf, "cgroup.procs"), []byte("0"), 0); err != nil {
		return nil, fmt.Errorf("move orchestrator into leaf cgroup: %w", err)
	}
	avail, err := os.ReadFile(filepath.Join(base, "cgroup.controllers"))
	if err != nil {
		return nil, fmt.Errorf("read controllers: %w", err)
	}
	var enable []string
	for _, c := range requiredControllers {
		if !strings.Contains(" "+strings.TrimSpace(string(avail))+" ", " "+c+" ") {
			return nil, fmt.Errorf("cgroup controller %q not delegated", c)
		}
		enable = append(enable, "+"+c)
	}
	if err := os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte(strings.Join(enable, " ")), 0); err != nil {
		return nil, fmt.Errorf("enable controllers: %w", err)
	}
	_, kerr := os.Stat(filepath.Join(leaf, "cgroup.kill"))
	return &Manager{base: base, hasKillFile: kerr == nil}, nil
}

func ownCgroup() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Errorf("read /proc/self/cgroup: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			return filepath.Join(cgroupRoot, filepath.Clean("/"+p)), nil
		}
	}
	return "", errors.New("not on a cgroup v2 unified hierarchy")
}

func checkCgroupPath(p string) error {
	if !strings.HasPrefix(filepath.Clean(p)+"/", cgroupRoot+"/") {
		return fmt.Errorf("cgroup path %q outside %s", p, cgroupRoot)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(cgroupRoot, &st); err != nil || st.Type != 0x63677270 { // CGROUP2_SUPER_MAGIC
		return errors.New("cgroup v2 not mounted at /sys/fs/cgroup")
	}
	return nil
}

// Limits are the per-job sandbox limits (from policy.Sandbox).
type Limits struct {
	MemoryMax      int64
	PidsMax        int
	CPUSeconds     int
	Wall           time.Duration
	OutputMaxBytes int64
}

// Request is one worker invocation.
type Request struct {
	Binary  string     // absolute path to ug-worker (or ug-worker-canary)
	Spec    WorkerSpec // must Validate
	Input   *os.File   // opened O_RDONLY by the orchestrator
	Outputs []*os.File // opened O_WRONLY|O_CREAT|O_EXCL, one per Spec.Outputs
	Limits  Limits
}

// Stats are sandbox measurements for the verdict's sandbox_stats column.
type Stats struct {
	WallMS     int64  `json:"wall_ms"`
	CPUMS      int64  `json:"cpu_ms"`
	PeakMemory int64  `json:"peak_memory_bytes"`
	OOMKills   int    `json:"oom_kills"`
	PidsMaxHit int    `json:"pids_max_hits"`
	ExitCode   int    `json:"exit_code"`
	Signal     string `json:"signal,omitempty"`
	KillReason string `json:"kill_reason,omitempty"` // timeout|cpu|oom|seccomp|pids
}

// Outcome is what came back from a worker. If Kill is set the worker was killed by
// the sandbox and Result must be ignored. Result is untrusted (TB3).
type Outcome struct {
	Result         []byte
	ResultOverflow bool
	Kill           verdict.ReasonCode
	Stats          Stats
	// LogHead is the first 4 KiB of worker stderr, for diagnostics only. Workers never
	// write file content to stderr; still, do not forward it to tenants.
	LogHead string
}

// Run spawns one worker into a fresh job cgroup and namespaces, enforces the wall
// clock, and classifies how it ended. An error means the sandbox could not be set up
// (the caller must reject, never fall back to running unsandboxed).
func (m *Manager) Run(ctx context.Context, req Request) (Outcome, error) {
	var out Outcome
	if err := req.Spec.Validate(); err != nil {
		return out, err
	}
	if len(req.Outputs) != len(req.Spec.Outputs) || req.Input == nil {
		return out, errors.New("sandbox: fd layout does not match spec")
	}
	l := req.Limits
	if l.MemoryMax <= 0 || l.PidsMax <= 0 || l.CPUSeconds <= 0 || l.Wall <= 0 || l.OutputMaxBytes <= 0 {
		return out, errors.New("sandbox: limits must be positive")
	}
	specJSON, err := json.Marshal(req.Spec)
	if err != nil {
		return out, err
	}

	cg, err := m.newJobCgroup(l)
	if err != nil {
		return out, err
	}
	defer m.removeCgroup(cg)
	cgfd, err := syscall.Open(cg, syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return out, fmt.Errorf("open job cgroup: %w", err)
	}
	defer syscall.Close(cgfd)

	cmd := exec.Command(req.Binary, "--handler="+req.Spec.Handler, "--job="+req.Spec.JobID, "--spec="+string(specJSON))
	cmd.Dir = "/"
	cmd.Env = []string{
		"GOMEMLIMIT=" + strconv.FormatInt(l.MemoryMax*9/10, 10),
		"GOMAXPROCS=1",
		"LANG=C",
	}
	cmd.ExtraFiles = append([]*os.File{req.Input}, req.Outputs...) // fd 3, 4, 5, …
	uid, gid := os.Getuid(), os.Getgid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID |
			syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS | syscall.CLONE_NEWCGROUP,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 65534, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 65534, HostID: gid, Size: 1}},
		UseCgroupFD: true,
		CgroupFD:    cgfd,
		Setpgid:     true,
		Pdeathsig:   syscall.SIGKILL,
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return out, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return out, err
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return out, fmt.Errorf("spawn worker: %w", err)
	}

	var wg sync.WaitGroup
	var resBuf, logBuf bytes.Buffer
	wg.Add(2)
	go func() { // result: capped at 64 KiB; anything beyond is an overflow (TB3 reject)
		defer wg.Done()
		n, _ := io.Copy(&resBuf, io.LimitReader(stdout, verdict.MaxWorkerResultBytes+1))
		if n > verdict.MaxWorkerResultBytes {
			out.ResultOverflow = true
		}
		_, _ = io.Copy(io.Discard, stdout)
	}()
	go func() { // log: capped, never parsed, never logged verbatim with content
		defer wg.Done()
		_, _ = io.Copy(&logBuf, io.LimitReader(stderr, 4<<10))
		_, _ = io.Copy(io.Discard, io.LimitReader(stderr, maxStderrBytes))
		_, _ = io.Copy(io.Discard, stderr)
	}()

	var timedOut atomic.Bool
	timer := time.AfterFunc(l.Wall, func() {
		timedOut.Store(true)
		m.kill(cg, cmd.Process)
	})
	stop := context.AfterFunc(ctx, func() { m.kill(cg, cmd.Process) })
	wg.Wait()
	waitErr := cmd.Wait()
	timer.Stop()
	stop()
	out.Stats.WallMS = time.Since(start).Milliseconds()
	out.Result = resBuf.Bytes()
	out.LogHead = logBuf.String()

	m.collectStats(cg, &out.Stats)
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
		out.Stats.ExitCode = ws.ExitStatus()
		if ws.Signaled() {
			out.Stats.Signal = ws.Signal().String()
		}
		out.Kill, out.Stats.KillReason = classify(ws, timedOut.Load(), out.Stats, l)
	} else if waitErr != nil {
		out.Kill = verdict.SbxInvalidResult
	}
	if ctx.Err() != nil && out.Kill == "" {
		return out, ctx.Err()
	}
	return out, nil
}

// classify maps how the worker ended to a kill reason code ("" = exited normally).
func classify(ws syscall.WaitStatus, timedOut bool, st Stats, l Limits) (verdict.ReasonCode, string) {
	switch {
	case timedOut:
		return verdict.SbxTimeout, "timeout"
	case st.OOMKills > 0:
		return verdict.SbxOOM, "oom"
	case ws.Signaled() && ws.Signal() == syscall.SIGSYS:
		return verdict.SbxViolation, "seccomp"
	case st.PidsMaxHit > 0 && (ws.Signaled() || ws.ExitStatus() != 0):
		return verdict.SbxPidsLimit, "pids"
	case ws.Signaled() && ws.Signal() == syscall.SIGXCPU,
		ws.Signaled() && ws.Signal() == syscall.SIGKILL && st.CPUMS >= int64(l.CPUSeconds)*1000:
		return verdict.SbxTimeout, "cpu"
	case ws.Signaled() && ws.Signal() == syscall.SIGXFSZ:
		return verdict.SbxInvalidResult, "fsize"
	case ws.Signaled():
		return verdict.SbxViolation, "signal"
	}
	return "", ""
}

func (m *Manager) kill(cg string, p *os.Process) {
	if m.hasKillFile {
		if err := os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0); err == nil {
			return
		}
	}
	// Fallback: the worker is pid 1 of its pid namespace, so killing it (and its
	// process group) takes down everything inside.
	_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
	_ = p.Kill()
}

func randomID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (m *Manager) newJobCgroup(l Limits) (string, error) {
	cg := filepath.Join(m.base, "job-"+randomID()) // never derived from job input
	if err := os.Mkdir(cg, 0o755); err != nil {
		return "", fmt.Errorf("create job cgroup: %w", err)
	}
	set := []struct{ file, val string }{
		{"memory.max", strconv.FormatInt(l.MemoryMax, 10)},
		{"memory.swap.max", "0"},
		{"memory.oom.group", "1"},
		{"pids.max", strconv.Itoa(l.PidsMax)},
		{"cpu.max", "100000 100000"}, // 1 CPU
	}
	for _, s := range set {
		if err := os.WriteFile(filepath.Join(cg, s.file), []byte(s.val), 0); err != nil {
			_ = os.Remove(cg)
			return "", fmt.Errorf("set %s: %w", s.file, err)
		}
	}
	return cg, nil
}

// removeCgroup kills anything left and removes the job cgroup (no orphans).
func (m *Manager) removeCgroup(cg string) {
	if m.hasKillFile {
		_ = os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0)
	}
	for i := 0; i < 100; i++ {
		if err := os.Remove(cg); err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readKV(path string) map[string]int64 {
	out := map[string]int64{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	s := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), " ")
		if !ok {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			out[k] = n
		}
	}
	return out
}

func (m *Manager) collectStats(cg string, st *Stats) {
	st.OOMKills = int(readKV(filepath.Join(cg, "memory.events"))["oom_kill"])
	st.PidsMaxHit = int(readKV(filepath.Join(cg, "pids.events"))["max"])
	st.CPUMS = readKV(filepath.Join(cg, "cpu.stat"))["usage_usec"] / 1000
	if b, err := os.ReadFile(filepath.Join(cg, "memory.peak")); err == nil {
		st.PeakMemory, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
}

// Base returns the delegated cgroup path (for diagnostics and leak checks).
func (m *Manager) Base() string { return m.base }

// JobCgroups lists remaining job cgroups (should be empty when idle).
func (m *Manager) JobCgroups() []string {
	ents, _ := os.ReadDir(m.base)
	var out []string
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), "job-") {
			out = append(out, e.Name())
		}
	}
	return out
}
