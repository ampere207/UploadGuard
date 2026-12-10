//go:build linux && amd64

package confine

var (
	archExtraAllow = []string{"newfstatat", "epoll_wait", "arch_prctl", "poll"}
	archExtraErrno = []string{"open", "stat", "lstat", "access", "readlink"}
	archExecExtra  = []string{"access", "open", "readlink"}
	dynamicLoader  = "/lib64/ld-linux-x86-64.so.2"
)
