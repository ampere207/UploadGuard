//go:build linux

package confine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"golang.org/x/sys/unix"
)

// Landlock rights used for exec confinement.
const (
	llExecute       = 1 << 0
	llReadFile      = 1 << 2
	llReadDir       = 1 << 3
	llRulePathBelow = 1 // LANDLOCK_RULE_PATH_BENEATH
)

// ExecRules lists the only filesystem objects a native tool may touch after exec.
type ExecRules struct {
	Executables []string // execute + read (the tool and the dynamic loader)
	ReadFiles   []string // read only (e.g. /etc/ld.so.cache)
	ReadDirs    []string // read files beneath (shared library directory, fonts)
	Syscalls    []string // tool-specific additions to the exec seccomp profile
}

// popplerFontDirs are read-only font/fontconfig paths poppler needs for text
// rendering (FreeType and fontconfig run inside the sandbox). Missing ones are skipped.
var popplerFontDirs = []string{"/etc/fonts", "/usr/share/fonts", "/usr/share/fontconfig", "/usr/share/poppler", "/var/cache/fontconfig"}

// RulesForTool returns the frozen rules for a supported native tool, chosen by its
// file name. Unknown tools are refused (fail closed). Syscall additions were learned
// with SECCOMP_RET_LOG against the pinned versions (ADR 0003, ADR 0004).
func RulesForTool(tool string) (ExecRules, error) {
	r, err := NativeToolRules(tool)
	if err != nil {
		return r, err
	}
	switch filepath.Base(tool) {
	case "resvg":
		return r, nil
	case "pdftoppm", "pdftotext":
		for _, d := range popplerFontDirs {
			if real, err := filepath.EvalSymlinks(d); err == nil {
				r.ReadDirs = append(r.ReadDirs, real)
			}
		}
		r.Syscalls = []string{"getcwd", "getdents64", "fstatfs", "fadvise64"} // fontconfig scans; stdout/stdin file hints
		return r, nil
	}
	return ExecRules{}, fmt.Errorf("no sandbox profile for tool %q", filepath.Base(tool))
}

// NativeToolRules returns the rules for a dynamically linked tool: the tool, the
// system dynamic loader, its library directory and ld.so.cache. Paths are resolved
// before confinement.
func NativeToolRules(tool string) (ExecRules, error) {
	if !filepath.IsAbs(tool) {
		return ExecRules{}, errors.New("tool path must be absolute")
	}
	t, err := filepath.EvalSymlinks(tool)
	if err != nil {
		return ExecRules{}, fmt.Errorf("resolve tool: %w", err)
	}
	ld, err := filepath.EvalSymlinks(dynamicLoader)
	if err != nil {
		return ExecRules{}, fmt.Errorf("resolve loader: %w", err)
	}
	return ExecRules{
		Executables: []string{t, ld},
		ReadFiles:   []string{"/etc/ld.so.cache"},
		ReadDirs:    []string{filepath.Dir(ld)},
	}, nil
}

// ApplyExec confines the process for a single execve of a native tool: rlimits →
// no_new_privs → Landlock (only the paths in r) → seccomp exec profile. The caller
// then dups fds and calls syscall.Exec; everything persists across exec.
func ApplyExec(c Config, r ExecRules) error {
	if c.CPUSeconds == 0 || c.FileSizeMax == 0 || c.NoFile == 0 {
		return errors.New("confine: incomplete config")
	}
	if err := setRlimits(c); err != nil {
		return fmt.Errorf("confine: rlimits: %w", err)
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("confine: no_new_privs: %w", e)
	}
	if err := landlockRules(r); err != nil {
		return fmt.Errorf("confine: landlock: %w", err)
	}
	if err := loadSeccompExec(r.Syscalls); err != nil {
		return fmt.Errorf("confine: seccomp: %w", err)
	}
	return nil
}

func handledRights(abi int) uint64 {
	h := uint64(llFSv1)
	if abi >= 2 {
		h |= llReferV2
	}
	if abi >= 3 {
		h |= llTruncV3
	}
	if abi >= 5 {
		h |= llIoctlV5
	}
	return h
}

func landlockRules(r ExecRules) error {
	abi, err := LandlockABI()
	if err != nil {
		return fmt.Errorf("unavailable: %w", err)
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handledRights(abi)}
	rfd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), llAttrSize, 0)
	if e != 0 {
		return fmt.Errorf("create ruleset: %w", e)
	}
	defer unix.Close(int(rfd))
	add := func(path string, access uint64) error {
		f, err := os.OpenFile(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open %s: %w", path, err)
		}
		defer f.Close()
		pb := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(f.Fd())}
		if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, rfd, llRulePathBelow, uintptr(unsafe.Pointer(&pb)), 0, 0, 0); e != 0 {
			return fmt.Errorf("add rule %s: %w", path, e)
		}
		return nil
	}
	for _, p := range r.Executables {
		if err := add(p, llExecute|llReadFile); err != nil {
			return err
		}
	}
	for _, p := range r.ReadFiles {
		if err := add(p, llReadFile); err != nil {
			return err
		}
	}
	for _, p := range r.ReadDirs {
		if err := add(p, llReadFile|llReadDir); err != nil {
			return err
		}
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rfd, 0, 0); e != 0 {
		return fmt.Errorf("restrict self: %w", e)
	}
	return nil
}

// execExtra are syscalls the exec step and a glibc/Rust tool need beyond the Go
// runtime list, learned with SECCOMP_RET_LOG against resvg 0.51 and frozen
// (ADR 0003). Filesystem reach is limited by Landlock, not by refusing openat.
var execExtra = []string{"execve", "dup3", "openat", "faccessat", "readlinkat", "set_tid_address", "set_robust_list", "rseq"}

func loadSeccompExec(extra []string) error {
	if !seccomp.Supported() {
		return errors.New("seccomp not supported")
	}
	allow := append(allowedSyscalls(), execExtra...)
	allow = append(allow, archExecExtra...)
	allow = append(allow, extra...)
	return seccomp.LoadFilter(seccomp.Filter{
		Flag: seccomp.FilterFlagTSync,
		Policy: seccomp.Policy{
			DefaultAction: seccomp.ActionKillProcess,
			Syscalls: []seccomp.SyscallGroup{
				{Action: seccomp.ActionAllow, Names: allow},
				{Action: seccomp.ActionAllow, NamesWithCondtions: []seccomp.NameWithConditions{{
					Name: "clone", Conditions: []seccomp.Condition{{Argument: 0, Operation: seccomp.BitsSet, Value: syscall.CLONE_THREAD}},
				}}},
			},
		},
	})
}
