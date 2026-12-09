//go:build linux

// Package confine applies the worker's in-process hardening in the fixed order
// required by spec §8.6: rlimits → no_new_privs → Landlock → seccomp (TSYNC).
// Only after Apply returns nil may the worker touch its input fd.
//
// Handles untrusted input: no (it runs before any input is read).
//
// The worker must be built with CGO_ENABLED=0: no_new_privs and Landlock are applied
// to every OS thread via syscall.AllThreadsSyscall, which refuses to run (ENOTSUP)
// when cgo is enabled. That refusal fails closed.
package confine

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"golang.org/x/sys/unix"
)

// Config is the confinement to apply. All fields are required.
type Config struct {
	CPUSeconds  uint64 // RLIMIT_CPU soft limit; hard = soft+1 (kernel SIGKILL)
	FileSizeMax uint64 // RLIMIT_FSIZE: caps every write to output fds
	NoFile      uint64 // RLIMIT_NOFILE
}

// Apply confines the calling process. Any error means the worker must exit
// without touching its input.
func Apply(c Config) error {
	if c.CPUSeconds == 0 || c.FileSizeMax == 0 || c.NoFile == 0 {
		return errors.New("confine: incomplete config")
	}
	if err := setRlimits(c); err != nil {
		return fmt.Errorf("confine: rlimits: %w", err)
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("confine: no_new_privs: %w", e)
	}
	if err := landlockDenyAll(); err != nil {
		return fmt.Errorf("confine: landlock: %w", err)
	}
	if err := loadSeccomp(); err != nil {
		return fmt.Errorf("confine: seccomp: %w", err)
	}
	return nil
}

func setRlimits(c Config) error {
	// RLIMIT_NPROC is deliberately not set: it counts every process of the host uid
	// the user namespace maps to, so it cannot express a per-job cap. pids.max does
	// (ADR 0002).
	limits := []struct {
		res      int
		cur, max uint64
	}{
		{unix.RLIMIT_CORE, 0, 0},
		{unix.RLIMIT_CPU, c.CPUSeconds, c.CPUSeconds + 1},
		{unix.RLIMIT_FSIZE, c.FileSizeMax, c.FileSizeMax},
		{unix.RLIMIT_NOFILE, c.NoFile, c.NoFile},
	}
	for _, l := range limits {
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.cur, Max: l.max}); err != nil {
			return fmt.Errorf("resource %d: %w", l.res, err)
		}
	}
	return nil
}

// Landlock filesystem access rights by ABI version.
const (
	llFSv1     = 1<<13 - 1 // EXECUTE … MAKE_SYM
	llReferV2  = 1 << 13
	llTruncV3  = 1 << 14
	llIoctlV5  = 1 << 15
	llVersion  = 1 // LANDLOCK_CREATE_RULESET_VERSION
	llAttrSize = 8 // size of {handled_access_fs}; the kernel accepts the v1 struct
)

// LandlockABI returns the kernel's Landlock ABI version, or an error if Landlock is
// unavailable.
func LandlockABI() (int, error) {
	v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, llVersion)
	if e != 0 {
		return 0, e
	}
	return int(v), nil
}

// landlockDenyAll creates a ruleset that handles every filesystem right the kernel
// knows and adds no rules, so no path can be opened, created, executed or removed.
// Already-open fds (input/outputs) keep working.
func landlockDenyAll() error {
	abi, err := LandlockABI()
	if err != nil {
		return fmt.Errorf("unavailable: %w", err)
	}
	handled := uint64(llFSv1)
	if abi >= 2 {
		handled |= llReferV2
	}
	if abi >= 3 {
		handled |= llTruncV3
	}
	if abi >= 5 {
		handled |= llIoctlV5
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), llAttrSize, 0)
	if e != 0 {
		return fmt.Errorf("create ruleset: %w", e)
	}
	defer unix.Close(int(fd))
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return fmt.Errorf("restrict self: %w", e)
	}
	return nil
}

// loadSeccomp installs the allowlist on all threads (TSYNC). Default action is
// KILL_PROCESS; filesystem opens return EPERM (Landlock denies them too).
func loadSeccomp() error {
	if !seccomp.Supported() {
		return errors.New("seccomp not supported")
	}
	f := seccomp.Filter{
		Flag: seccomp.FilterFlagTSync,
		Policy: seccomp.Policy{
			DefaultAction: seccomp.ActionKillProcess,
			Syscalls: []seccomp.SyscallGroup{
				{Action: seccomp.ActionAllow, Names: allowedSyscalls()},
				{Action: seccomp.ActionErrno, Names: errnoSyscalls()},
				{
					// Threads only: clone without CLONE_THREAD (fork) falls through to
					// KILL_PROCESS.
					Action: seccomp.ActionAllow,
					NamesWithCondtions: []seccomp.NameWithConditions{{
						Name: "clone",
						Conditions: []seccomp.Condition{{
							Argument: 0, Operation: seccomp.BitsSet, Value: syscall.CLONE_THREAD,
						}},
					}},
				},
			},
		},
	}
	return seccomp.LoadFilter(f)
}

// commonSyscalls is what the Go runtime and the pure-Go handlers need after
// confinement, valid on both amd64 and arm64.
var commonSyscalls = []string{
	"read", "write", "readv", "writev", "pread64", "pwrite64", "close", "fstat",
	"lseek", "fcntl", "mmap", "munmap", "mprotect", "madvise", "brk",
	"rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack", "tgkill", "gettid", "getpid",
	"futex", "nanosleep", "clock_nanosleep", "clock_gettime", "sched_yield", "sched_getaffinity",
	"getrandom", "epoll_create1", "epoll_ctl", "epoll_pwait", "eventfd2", "pipe2", "ppoll",
	"exit", "exit_group", "restart_syscall", "prlimit64",
}

// commonErrno are refused with EPERM instead of killing, so library code that probes
// the filesystem fails gracefully (and the canary can report "blocked").
var commonErrno = []string{"openat", "faccessat", "faccessat2", "readlinkat", "statx"}

func allowedSyscalls() []string {
	out := append([]string(nil), commonSyscalls...)
	if archExtraAllow != nil {
		out = append(out, archExtraAllow...)
	}
	return out
}

func errnoSyscalls() []string {
	out := append([]string(nil), commonErrno...)
	if archExtraErrno != nil {
		out = append(out, archExtraErrno...)
	}
	return out
}
