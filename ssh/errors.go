package ssh

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ramzes4rules/warren/ssh/hostkey"
)

var (
	// ErrClosed: the client was closed.
	ErrClosed = errors.New("ssh: connection closed")
	// ErrHandshake is matched by handshake failures that are not host key,
	// algorithm or authentication errors (protocol errors, connection reset).
	ErrHandshake = errors.New("ssh: handshake failed")
	// ErrKeepaliveTimeout: the server stopped answering keepalives.
	ErrKeepaliveTimeout = errors.New("ssh: keepalive timeout")
	// ErrFIPSProfile: FIPS 140-3 mode is on but the profile is not algo.FIPS().
	ErrFIPSProfile = errors.New("ssh: FIPS 140-3 mode requires the algo.FIPS() profile")
	// ErrExitMissing: the command ended without reporting an exit status.
	ErrExitMissing = errors.New("ssh: command exited without exit status or signal")
)

// HostKeyError reports a rejected host key; see package hostkey.
type HostKeyError = hostkey.HostKeyError

// AuthError reports that authentication did not succeed.
type AuthError struct {
	User string
	// Tried lists the methods attempted, in order.
	Tried []string
	// Remaining lists the methods the server still accepted at the end.
	Remaining []string
	// Err is the cause: a callback error (prompt cancelled, passphrase
	// wrong) or the server's final refusal.
	Err error
}

func (e *AuthError) Error() string {
	msg := fmt.Sprintf("ssh: authentication failed for %q (tried %s; server accepts %s)",
		e.User, list(e.Tried), list(e.Remaining))
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *AuthError) Unwrap() error { return e.Err }

func list(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// AlgorithmError: client and server have no algorithm of some kind in common.
type AlgorithmError struct {
	// Kind as reported by the protocol layer: "key exchange", "host key",
	// "client to server cipher", ...
	Kind   string
	Client []string
	Server []string
}

func (e *AlgorithmError) Error() string {
	return fmt.Sprintf("ssh: no common %s algorithm; client offers %s, server offers %s",
		e.Kind, list(e.Client), list(e.Server))
}

// ExitError: the remote command exited with a non-zero status or a signal.
type ExitError struct {
	Status int    // -1 when killed by a signal
	Signal string // e.g. "KILL", without "SIG"
	Msg    string // optional message from the server
	// Stderr holds the last 64 KiB of standard error when the caller did not
	// set Session.Stderr.
	Stderr []byte
}

func (e *ExitError) Error() string {
	var b strings.Builder
	if e.Signal != "" {
		fmt.Fprintf(&b, "ssh: remote command killed by signal %s", e.Signal)
	} else {
		fmt.Fprintf(&b, "ssh: remote command exited with status %d", e.Status)
	}
	if e.Msg != "" {
		b.WriteString(": " + e.Msg)
	}
	return b.String()
}
