// Package algo defines algorithm profiles: which key exchanges, ciphers,
// MACs and host key types a connection may negotiate.
//
//   - Modern (default): mlkem768x25519-sha256, curve25519, Ed25519, rsa-sha2,
//     chacha20-poly1305, AES-GCM.
//   - Compat: adds legacy algorithms for old network equipment. Enabled only
//     explicitly and reported in audit events.
//   - FIPS: only FIPS 140-3 approved algorithms; intended for builds with
//     GOFIPS140 set and GODEBUG=fips140=on or only.
//
// Strict KEX (Terrapin, CVE-2023-48795) is always on.
package algo
