//go:build !windows

package forward

import "syscall"

// Only Windows has separate (Winsock) error numbers.
var (
	errConnRefused error = syscall.ECONNREFUSED
	errNetUnreach  error = syscall.ENETUNREACH
	errHostUnreach error = syscall.EHOSTUNREACH
)
