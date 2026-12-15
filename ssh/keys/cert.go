package keys

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

// CertType says whether a certificate identifies a user or a host.
type CertType uint32

// Certificate types (OpenSSH PROTOCOL.certkeys).
const (
	UserCert CertType = xssh.UserCert // identifies a user to servers
	HostCert CertType = xssh.HostCert // identifies a host to clients
)

func (t CertType) String() string {
	switch t {
	case UserCert:
		return "user"
	case HostCert:
		return "host"
	}
	return fmt.Sprintf("CertType(%d)", uint32(t))
}

// Certificate is a read-only view of an OpenSSH certificate
// (PROTOCOL.certkeys).
type Certificate struct {
	Type            CertType
	KeyID           string
	Serial          uint64
	Principals      []string
	ValidAfter      time.Time // zero: valid from the beginning of time
	ValidBefore     time.Time // zero: valid forever
	CriticalOptions map[string]string
	Extensions      map[string]string
	// Key is the certified key; SignatureKey is the CA that signed it.
	Key          PublicKey
	SignatureKey PublicKey
}

// Certificate returns the certificate details when k is a certificate.
func (k PublicKey) Certificate() (*Certificate, bool) {
	c, ok := k.k.(*xssh.Certificate)
	if !ok {
		return nil, false
	}
	return &Certificate{
		Type:            CertType(c.CertType),
		KeyID:           c.KeyId,
		Serial:          c.Serial,
		Principals:      slices.Clone(c.ValidPrincipals),
		ValidAfter:      certTime(c.ValidAfter),
		ValidBefore:     certTime(c.ValidBefore),
		CriticalOptions: maps.Clone(c.CriticalOptions),
		Extensions:      maps.Clone(c.Extensions),
		Key:             PublicKey{k: c.Key},
		SignatureKey:    PublicKey{k: c.SignatureKey},
	}, true
}

func certTime(t uint64) time.Time {
	if t == 0 || t > math.MaxInt64 { // includes CertTimeInfinity
		return time.Time{}
	}
	return time.Unix(int64(t), 0) // #nosec G115 -- bounded above
}

// ValidAt reports whether the certificate's validity window contains t.
func (c *Certificate) ValidAt(t time.Time) bool {
	if !c.ValidAfter.IsZero() && t.Before(c.ValidAfter) {
		return false
	}
	if !c.ValidBefore.IsZero() && !t.Before(c.ValidBefore) {
		return false
	}
	return true
}

// NewCertSigner attaches a user certificate to the matching private key, so
// that public key authentication presents the certificate.
func NewCertSigner(cert PublicKey, signer Signer) (Signer, error) {
	c, ok := cert.k.(*xssh.Certificate)
	if !ok {
		return Signer{}, errors.New("keys: not a certificate")
	}
	if signer.s == nil {
		return Signer{}, errors.New("keys: empty signer")
	}
	s, err := xssh.NewCertSigner(c, signer.s)
	if err != nil {
		return Signer{}, fmt.Errorf("keys: %w", err)
	}
	return Signer{s: s}, nil
}
