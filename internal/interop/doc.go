// Package interop holds interoperability tests against the servers in
// testenv/ (OpenSSH 9.x and 10.x, Dropbear, a legacy server, Kerberos).
//
// The tests run only when WARREN_INTEROP=1:
//
//	make interop-up && make interop
//
// WARREN_INTEROP_TARGETS points at another target list (default
// testenv/targets.json); CI uses it for Win32-OpenSSH on Windows runners.
package interop
