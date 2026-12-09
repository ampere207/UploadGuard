//go:build !linux

// Package confine applies worker hardening; it is only supported on Linux.
package confine

import "errors"

// Config is the confinement to apply.
type Config struct {
	CPUSeconds, FileSizeMax, NoFile uint64
}

// Apply always fails off Linux (fail closed).
func Apply(Config) error { return errors.New("confine: unsupported platform") }

// LandlockABI always fails off Linux.
func LandlockABI() (int, error) { return 0, errors.New("unsupported platform") }
