// Package sandbox spawns workers with namespaces, cgroup v2, rlimits, seccomp and Landlock (Phase 1).
//
// Handles untrusted input: no (never parses input).
package sandbox
