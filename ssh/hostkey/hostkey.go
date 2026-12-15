package hostkey

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/ramzes4rules/warren/ssh/keys"
)

// Verifier decides whether a server's host key is trusted.
//
// host is the address the caller dialled, "name:port". remote is the
// address actually connected to (it differs when dialling through a jump
// host or a proxy). Implementations return a *HostKeyError to reject.
type Verifier interface {
	Verify(ctx context.Context, host string, remote net.Addr, key keys.PublicKey) error
}

// AlgorithmHinter is an optional Verifier extension. It returns the host
// key algorithms the verifier can check for host, most preferred first.
// The ssh package moves them to the front of the offer, as OpenSSH does, so
// a server with several host keys is checked against the key already known
// instead of failing with a mismatch.
type AlgorithmHinter interface {
	HostKeyAlgorithms(host string) []string
}

// VerifierFunc adapts a function to Verifier.
type VerifierFunc func(ctx context.Context, host string, remote net.Addr, key keys.PublicKey) error

// Verify calls f.
func (f VerifierFunc) Verify(ctx context.Context, host string, remote net.Addr, key keys.PublicKey) error {
	return f(ctx, host, remote, key)
}

// ErrHostKey is matched by every *HostKeyError with errors.Is.
var ErrHostKey = errors.New("host key verification failed")

// HostKeyError reports a host key that was not accepted.
type HostKeyError struct {
	Host string
	// Key is the key the server presented.
	Key keys.PublicKey
	// Want are the keys known for the host. Non-empty with Unknown false
	// means the key changed: possibly a man-in-the-middle attack.
	Want []keys.PublicKey
	// Unknown: the host has no known key (and TOFU did not accept it).
	Unknown bool
	// Revoked: the key is marked @revoked.
	Revoked bool
	// Err is the underlying cause, if any (I/O error, TOFU callback error).
	Err error
}

func (e *HostKeyError) Error() string {
	var why string
	switch {
	case e.Revoked:
		why = "key is revoked"
	case e.Unknown:
		why = "host is unknown"
	case len(e.Want) > 0:
		why = "KEY HAS CHANGED, possible man-in-the-middle attack"
	default:
		why = "key rejected"
	}
	msg := fmt.Sprintf("ssh: host key verification failed for %s (%s %s): %s",
		e.Host, e.Key.Type(), e.Key.Fingerprint(), why)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *HostKeyError) Is(target error) bool { return target == ErrHostKey }
func (e *HostKeyError) Unwrap() error        { return e.Err }

// Pinned accepts only keys with the given SHA-256 fingerprints, in the form
// OpenSSH prints ("SHA256:..."). For a host certificate the fingerprint of
// the certified key is compared, so pinning survives certificate renewal.
func Pinned(fingerprints ...string) Verifier {
	pins := make(map[string]bool, len(fingerprints))
	for _, f := range fingerprints {
		if !strings.HasPrefix(f, "SHA256:") {
			f = "SHA256:" + f
		}
		pins[strings.TrimRight(f, "=")] = true
	}
	return VerifierFunc(func(_ context.Context, host string, _ net.Addr, key keys.PublicKey) error {
		k := key
		if c, ok := key.Certificate(); ok {
			k = c.Key
		}
		if pins[k.Fingerprint()] {
			return nil
		}
		return &HostKeyError{Host: host, Key: key}
	})
}
