package forward

import "golang.org/x/sys/windows"

// Winsock reports connection failures with its own error numbers.
var (
	errConnRefused error = windows.WSAECONNREFUSED
	errNetUnreach  error = windows.WSAENETUNREACH
	errHostUnreach error = windows.WSAEHOSTUNREACH
)
