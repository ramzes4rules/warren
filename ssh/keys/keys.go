// Package keys holds SSH key types shared by the other packages: public
// keys, signers (private keys, hardware tokens, agent keys) and OpenSSH
// certificates.
//
// The types are opaque wrappers: the library never exposes the
// golang.org/x/crypto/ssh types it is built on.
package keys

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

func init() {
	bridge.PublicKeyToX = func(v any) xssh.PublicKey { return v.(PublicKey).k }
	bridge.PublicKeyFromX = func(k xssh.PublicKey) any { return PublicKey{k: k} }
	bridge.SignerToX = func(v any) xssh.Signer { return v.(Signer).s }
	bridge.SignerFromX = func(s xssh.Signer) any { return Signer{s: s} }
}

// Key types, as they appear in authorized_keys and known_hosts.
const (
	TypeRSA        = xssh.KeyAlgoRSA
	TypeECDSA256   = xssh.KeyAlgoECDSA256
	TypeECDSA384   = xssh.KeyAlgoECDSA384
	TypeECDSA521   = xssh.KeyAlgoECDSA521
	TypeEd25519    = xssh.KeyAlgoED25519
	TypeSKECDSA256 = xssh.KeyAlgoSKECDSA256
	TypeSKEd25519  = xssh.KeyAlgoSKED25519
)

var (
	// ErrPassphraseRequired is returned when a private key is encrypted and
	// no passphrase was given. Use errors.As with *PassphraseError to get the
	// public key, when the file format includes it.
	ErrPassphraseRequired = errors.New("keys: private key is encrypted, passphrase required")

	// ErrNotFIPS is returned in FIPS 140-3 mode for key formats that rely on
	// non-approved algorithms (OpenSSH-format keys encrypted with bcrypt_pbkdf).
	ErrNotFIPS = errors.New("keys: key format is not allowed in FIPS 140-3 mode")
)

// PassphraseError reports an encrypted key that was loaded without a
// passphrase. It matches ErrPassphraseRequired with errors.Is.
type PassphraseError struct {
	// PublicKey is set when the key format stores the public key unencrypted.
	PublicKey PublicKey
}

func (e *PassphraseError) Error() string        { return ErrPassphraseRequired.Error() }
func (e *PassphraseError) Is(target error) bool { return target == ErrPassphraseRequired }

// PublicKey is an SSH public key or OpenSSH certificate. The zero value is
// an empty key: IsZero reports true and other methods return zero values.
type PublicKey struct {
	k xssh.PublicKey
}

// ParsePublicKey parses a key in SSH wire format.
func ParsePublicKey(wire []byte) (PublicKey, error) {
	k, err := xssh.ParsePublicKey(wire)
	if err != nil {
		return PublicKey{}, fmt.Errorf("keys: %w", err)
	}
	return PublicKey{k: k}, nil
}

// ParseAuthorizedKey parses one line in authorized_keys / *.pub format,
// such as "ssh-ed25519 AAAA... user@host". Options before the key are ignored.
func ParseAuthorizedKey(line []byte) (key PublicKey, comment string, err error) {
	k, comment, _, _, err := xssh.ParseAuthorizedKey(line)
	if err != nil {
		return PublicKey{}, "", fmt.Errorf("keys: %w", err)
	}
	return PublicKey{k: k}, comment, nil
}

// NewPublicKey converts a crypto public key (*rsa.PublicKey,
// *ecdsa.PublicKey, ed25519.PublicKey).
func NewPublicKey(pub crypto.PublicKey) (PublicKey, error) {
	k, err := xssh.NewPublicKey(pub)
	if err != nil {
		return PublicKey{}, fmt.Errorf("keys: %w", err)
	}
	return PublicKey{k: k}, nil
}

// IsZero reports whether k is the zero PublicKey.
func (k PublicKey) IsZero() bool { return k.k == nil }

// Type returns the key type, e.g. "ssh-ed25519" or
// "ssh-ed25519-cert-v01@openssh.com" for a certificate.
func (k PublicKey) Type() string {
	if k.k == nil {
		return ""
	}
	return k.k.Type()
}

// Marshal returns the key in SSH wire format.
func (k PublicKey) Marshal() []byte {
	if k.k == nil {
		return nil
	}
	return k.k.Marshal()
}

// Fingerprint returns the SHA-256 fingerprint as OpenSSH prints it:
// "SHA256:" followed by unpadded base64.
func (k PublicKey) Fingerprint() string {
	if k.k == nil {
		return ""
	}
	return xssh.FingerprintSHA256(k.k)
}

// String returns the key in authorized_keys format without a comment.
func (k PublicKey) String() string {
	if k.k == nil {
		return ""
	}
	return strings.TrimSpace(string(xssh.MarshalAuthorizedKey(k.k)))
}

// Equal reports whether both keys have the same type and key material.
func (k PublicKey) Equal(o PublicKey) bool {
	if k.k == nil || o.k == nil {
		return k.k == nil && o.k == nil
	}
	return k.k.Type() == o.k.Type() && bytes.Equal(k.k.Marshal(), o.k.Marshal())
}

// Signer is a private key usable for SSH authentication: a parsed key file,
// a crypto.Signer (HSM, TPM, cloud KMS), an agent key, or a key with its
// certificate attached.
type Signer struct {
	s xssh.Signer
}

// IsZero reports whether s is the zero Signer.
func (s Signer) IsZero() bool { return s.s == nil }

// PublicKey returns the public half; for a certificate signer, the certificate.
func (s Signer) PublicKey() PublicKey {
	if s.s == nil {
		return PublicKey{}
	}
	return PublicKey{k: s.s.PublicKey()}
}

// NewSigner wraps a crypto.Signer (*rsa.PrivateKey, *ecdsa.PrivateKey,
// ed25519.PrivateKey, or any hardware-backed implementation).
func NewSigner(signer crypto.Signer) (Signer, error) {
	s, err := xssh.NewSignerFromSigner(signer)
	if err != nil {
		return Signer{}, fmt.Errorf("keys: %w", err)
	}
	return Signer{s: s}, nil
}

// ParsePrivateKey parses a PEM private key: OpenSSH format, PKCS#1, PKCS#8
// or SEC 1. passphrase may be nil for unencrypted keys; for an encrypted key
// without a passphrase the error is a *PassphraseError.
func ParsePrivateKey(pemBytes, passphrase []byte) (Signer, error) {
	if fips140.Enabled() && passphrase != nil && bytes.Contains(pemBytes, []byte("BEGIN OPENSSH PRIVATE KEY")) {
		return Signer{}, fmt.Errorf("%w: OpenSSH keys are encrypted with bcrypt_pbkdf; convert the key to PKCS#8", ErrNotFIPS)
	}
	var (
		s   xssh.Signer
		err error
	)
	if passphrase == nil {
		s, err = xssh.ParsePrivateKey(pemBytes)
	} else {
		s, err = xssh.ParsePrivateKeyWithPassphrase(pemBytes, passphrase)
	}
	if err != nil {
		var missing *xssh.PassphraseMissingError
		if errors.As(err, &missing) {
			pe := &PassphraseError{}
			if missing.PublicKey != nil {
				pe.PublicKey = PublicKey{k: missing.PublicKey}
			}
			return Signer{}, pe
		}
		return Signer{}, fmt.Errorf("keys: %w", err)
	}
	return Signer{s: s}, nil
}

// LoadIdentityFile reads a private key file the way OpenSSH does for
// IdentityFile: if "<path>-cert.pub" exists, the certificate is attached.
// passphrase is called only for encrypted keys; it may be nil, in which case
// an encrypted key yields a *PassphraseError.
func LoadIdentityFile(path string, passphrase func() ([]byte, error)) (Signer, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- loading the caller's key file is the purpose
	if err != nil {
		return Signer{}, fmt.Errorf("keys: %w", err)
	}
	signer, err := ParsePrivateKey(data, nil)
	if errors.Is(err, ErrPassphraseRequired) && passphrase != nil {
		pw, perr := passphrase()
		if perr != nil {
			return Signer{}, perr
		}
		signer, err = ParsePrivateKey(data, pw)
		clear(pw)
	}
	if err != nil {
		return Signer{}, fmt.Errorf("%s: %w", path, err)
	}

	certData, err := os.ReadFile(path + "-cert.pub") // #nosec G304 -- next to the caller's key file
	if errors.Is(err, os.ErrNotExist) {
		return signer, nil
	}
	if err != nil {
		return Signer{}, fmt.Errorf("keys: %w", err)
	}
	cert, _, err := ParseAuthorizedKey(certData)
	if err != nil {
		return Signer{}, fmt.Errorf("%s-cert.pub: %w", path, err)
	}
	return NewCertSigner(cert, signer)
}
