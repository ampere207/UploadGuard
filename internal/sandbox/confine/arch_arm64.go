//go:build linux && arm64

package confine

var (
	archExtraAllow = []string{"fstatat"} // newfstatat (nr 79) in kernel naming
	archExtraErrno []string
	archExecExtra  []string
	dynamicLoader  = "/lib/ld-linux-aarch64.so.1"
)
