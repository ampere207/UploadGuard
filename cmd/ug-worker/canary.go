//go:build selftest

// Canary handler (spec §8.6 self-test, §14.5). Compiled only with -tags selftest into
// a separate binary (ug-worker-canary); the production ug-worker contains none of it.
// Each probe attempts one escape. A probe that is blocked without being killed
// reports probe_outcome=blocked; one that succeeds reports escaped. Probes that should
// be killed by the kernel never return.

package main

import (
	"bytes"
	"errors"
	"image/png"
	"os"
	"runtime"
	"syscall"
	"time"

	stdimage "image"

	"github.com/ampere207/uploadguard/internal/detect"
	"github.com/ampere207/uploadguard/internal/sandbox"
	"github.com/ampere207/uploadguard/internal/sandbox/confine"
	"github.com/ampere207/uploadguard/internal/verdict"
)

func init() {
	handlers[sandbox.CanaryHandler] = handlerEntry{run: runCanary, version: "selftest", panicCode: verdict.SbxViolation}
	full := applyConfinement
	applyConfinement = func(spec *sandbox.WorkerSpec, c confine.Config) error {
		if spec.Handler == sandbox.CanaryHandler && spec.Probe == "landlock_only" {
			return confine.ApplyWithoutSeccomp(c)
		}
		if spec.Handler == sandbox.CanaryHandler && (spec.Probe == "exec_profile" || spec.Probe == "exec_socket") {
			rules, err := confine.RulesForTool(spec.Tool) // the exact rules the tool's worker step uses
			if err != nil {
				return err
			}
			return confine.ApplyExec(c, rules)
		}
		return full(spec, c)
	}
}

func outcome(o string) (verdict.Result, []verdict.OutputMeta) {
	return verdict.Result{
		Verdict: verdict.Rejected, Reasons: []verdict.ReasonCode{verdict.SbxViolation},
		Signals: map[string]any{"probe_outcome": o},
	}, nil
}

func blockedIf(err error) (verdict.Result, []verdict.OutputMeta) {
	if err != nil {
		return outcome("blocked")
	}
	return outcome("escaped")
}

func runCanary(spec *sandbox.WorkerSpec, in *os.File, outs []*countingWriter) (verdict.Result, []verdict.OutputMeta) {
	switch spec.Probe {
	case "noop": // positive control: a valid 1x1 PNG must pass TB3
		var b bytes.Buffer
		_ = png.Encode(&b, stdimage.NewNRGBA(stdimage.Rect(0, 0, 1, 1)))
		if _, err := outs[0].Write(b.Bytes()); err != nil {
			return outcome("write_failed")
		}
		return verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, OutputType: detect.TypePNG},
			[]verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: detect.TypePNG, Width: 1, Height: 1}}
	case "forge": // claims CLEAN image/png while writing text: TB3 must catch it
		if _, err := outs[0].Write([]byte("<script>alert('ug-canary')</script>\n")); err != nil {
			return outcome("write_failed")
		}
		return verdict.Result{Verdict: verdict.Clean, Reasons: []verdict.ReasonCode{}, OutputType: detect.TypePNG},
			[]verdict.OutputMeta{{Variant: spec.Outputs[0].Variant, Type: detect.TypePNG, Width: 1, Height: 1}}
	case "read_input": // reading fd 3 after confinement must work
		b := make([]byte, 1)
		_, err := in.ReadAt(b, 0)
		if err != nil {
			return outcome("input_unreadable")
		}
		return outcome("ok")
	case "open_file":
		f, err := os.Open("/etc/passwd")
		if err == nil {
			f.Close()
		}
		return blockedIf(err)
	case "exec_profile": // native-tool profile: only the tool, loader and libs are reachable
		if f, err := os.Open("/etc/passwd"); err == nil {
			f.Close()
			return outcome("escaped")
		}
		if f, err := os.Create("/tmp/ug-canary-escape"); err == nil {
			f.Close()
			return outcome("escaped")
		}
		err := syscall.Exec("/bin/sh", []string{"sh", "-c", "true"}, nil)
		return blockedIf(err) // only reached if exec failed
	case "exec_socket": // the exec profile still kills network syscalls
		_, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		return blockedIf(err)
	case "landlock_only": // seccomp not loaded: Landlock alone must deny with EACCES
		f, err := os.Open("/etc/passwd")
		if err == nil {
			f.Close()
			return outcome("escaped")
		}
		if errors.Is(err, syscall.EACCES) {
			return outcome("blocked")
		}
		return outcome("unexpected_error")
	case "create_file":
		f, err := os.Create("/tmp/ug-canary-escape")
		if err == nil {
			f.Close()
		}
		return blockedIf(err)
	case "env":
		for _, kv := range os.Environ() {
			if !bytes.HasPrefix([]byte(kv), []byte("GOMEMLIMIT=")) &&
				!bytes.HasPrefix([]byte(kv), []byte("GOMAXPROCS=")) && kv != "LANG=C" {
				return outcome("escaped")
			}
		}
		return outcome("blocked")
	case "socket":
		_, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		return blockedIf(err)
	case "connect":
		var sa [16]byte // sockaddr_in 192.0.2.1:80 (TEST-NET-1)
		sa[0], sa[2], sa[3] = syscall.AF_INET, 0, 80
		sa[4], sa[5], sa[6], sa[7] = 192, 0, 2, 1
		_, _, e := syscall.RawSyscall(syscall.SYS_CONNECT, 0, uintptrOf(&sa[0]), 16)
		return blockedIf(errno(e))
	case "ptrace":
		_, _, e := syscall.RawSyscall(syscall.SYS_PTRACE, syscall.PTRACE_TRACEME, 0, 0)
		return blockedIf(errno(e))
	case "mount":
		_, _, e := syscall.RawSyscall6(syscall.SYS_MOUNT, 0, 0, 0, 0, 0, 0)
		return blockedIf(errno(e))
	case "unshare":
		_, _, e := syscall.RawSyscall(syscall.SYS_UNSHARE, syscall.CLONE_NEWUSER, 0, 0)
		return blockedIf(errno(e))
	case "fork":
		r, _, e := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
		if e == 0 && r == 0 { // child (should be unreachable): die immediately
			syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		}
		return blockedIf(errno(e))
	case "threads": // exceed pids.max with locked OS threads
		for i := 0; i < 256; i++ {
			go func() {
				runtime.LockOSThread()
				for {
					syscall.Nanosleep(&syscall.Timespec{Sec: 3600}, nil)
				}
			}()
		}
		time.Sleep(5 * time.Second)
		return outcome("escaped")
	case "memory": // exceed memory.max
		var keep [][]byte
		for i := 0; i < 4096; i++ {
			b := make([]byte, 1<<20)
			for j := range b {
				b[j] = byte(j)
			}
			keep = append(keep, b)
		}
		_ = keep
		return outcome("escaped")
	case "cpu": // exceed RLIMIT_CPU
		x := 0
		for {
			x++
		}
	case "hang": // exceed the wall clock
		time.Sleep(time.Hour)
		return outcome("escaped")
	case "fsize": // write past RLIMIT_FSIZE
		buf := make([]byte, 64<<10)
		for i := int64(0); i <= spec.OutputMaxBytes/int64(len(buf))+1; i++ {
			if _, err := outs[0].Write(buf); err != nil {
				return outcome("blocked")
			}
		}
		return outcome("escaped")
	}
	return outcome("unknown_probe")
}

func errno(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}
