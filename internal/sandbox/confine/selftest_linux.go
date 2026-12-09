//go:build linux && selftest

package confine

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// ApplyWithoutSeccomp applies rlimits, no_new_privs and Landlock only. It exists
// solely in the selftest canary build so the self-test can prove Landlock blocks
// filesystem access on its own (seccomp would otherwise answer first).
func ApplyWithoutSeccomp(c Config) error {
	if err := setRlimits(c); err != nil {
		return err
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %w", e)
	}
	return landlockDenyAll()
}
