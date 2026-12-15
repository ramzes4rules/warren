package keys

import (
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

func newEd25519(t *testing.T) (ed25519.PrivateKey, PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pk
}

func TestPublicKeyRoundTrip(t *testing.T) {
	_, pk := newEd25519(t)

	parsed, err := ParsePublicKey(pk.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Equal(pk) {
		t.Fatal("wire round trip changed the key")
	}

	line := pk.String() + " user@host"
	fromLine, comment, err := ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if !fromLine.Equal(pk) || comment != "user@host" {
		t.Fatalf("authorized_keys round trip: equal=%v comment=%q", fromLine.Equal(pk), comment)
	}
	if pk.Type() != TypeEd25519 {
		t.Fatalf("Type = %q", pk.Type())
	}
	if !strings.HasPrefix(pk.Fingerprint(), "SHA256:") {
		t.Fatalf("Fingerprint = %q", pk.Fingerprint())
	}
}

func TestZeroValues(t *testing.T) {
	var k PublicKey
	if !k.IsZero() || k.Type() != "" || k.Marshal() != nil || k.Fingerprint() != "" || k.String() != "" {
		t.Fatal("zero PublicKey must be empty")
	}
	if !k.Equal(PublicKey{}) {
		t.Fatal("zero keys must be equal")
	}
	var s Signer
	if !s.IsZero() || !s.PublicKey().IsZero() {
		t.Fatal("zero Signer must be empty")
	}
	if _, ok := k.Certificate(); ok {
		t.Fatal("zero key is not a certificate")
	}
}

func TestEncryptedKey(t *testing.T) {
	priv, pk := newEd25519(t)
	block, err := xssh.MarshalPrivateKeyWithPassphrase(priv, "c", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(block)

	_, err = ParsePrivateKey(data, nil)
	var pe *PassphraseError
	if !errors.Is(err, ErrPassphraseRequired) || !errors.As(err, &pe) {
		t.Fatalf("err = %v, want PassphraseError", err)
	}
	if !pe.PublicKey.Equal(pk) {
		t.Fatal("PassphraseError must carry the public key")
	}

	if fips140.Enabled() {
		// bcrypt_pbkdf is not FIPS approved: refused with a clear error.
		if _, err := ParsePrivateKey(data, []byte("secret")); !errors.Is(err, ErrNotFIPS) {
			t.Fatalf("FIPS mode: err = %v, want ErrNotFIPS", err)
		}
		return
	}
	if _, err := ParsePrivateKey(data, []byte("wrong")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	s, err := ParsePrivateKey(data, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !s.PublicKey().Equal(pk) {
		t.Fatal("decrypted key differs")
	}
}

func TestLoadIdentityFileWithCertificate(t *testing.T) {
	dir := t.TempDir()
	priv, pk := newEd25519(t)
	block, err := xssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without a certificate file: plain key.
	s, err := LoadIdentityFile(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.PublicKey().Equal(pk) {
		t.Fatal("wrong key loaded")
	}

	// With id_ed25519-cert.pub: the certificate is attached.
	caPriv, caPub := newEd25519(t)
	caSigner, err := NewSigner(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &xssh.Certificate{
		Key:             pk.k,
		CertType:        xssh.UserCert,
		KeyId:           "alice@example",
		ValidPrincipals: []string{"alice"},
		ValidAfter:      uint64(now.Add(-time.Hour).Unix()),
		ValidBefore:     uint64(now.Add(time.Hour).Unix()),
		Permissions:     xssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, caSigner.s); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"-cert.pub", xssh.MarshalAuthorizedKey(cert), 0o644); err != nil {
		t.Fatal(err)
	}

	s, err = LoadIdentityFile(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := s.PublicKey().Certificate()
	if !ok {
		t.Fatalf("certificate not attached, key type %s", s.PublicKey().Type())
	}
	if c.Type != UserCert || c.KeyID != "alice@example" || len(c.Principals) != 1 || c.Principals[0] != "alice" {
		t.Fatalf("certificate = %+v", c)
	}
	if !c.Key.Equal(pk) || !c.SignatureKey.Equal(caPub) {
		t.Fatal("certificate keys mismatch")
	}
	if !c.ValidAt(now) || c.ValidAt(now.Add(2*time.Hour)) || c.ValidAt(now.Add(-2*time.Hour)) {
		t.Fatal("ValidAt is wrong")
	}
	if _, ok := c.Extensions["permit-pty"]; !ok {
		t.Fatal("extensions lost")
	}
}

func TestNewCertSignerRejectsPlainKey(t *testing.T) {
	priv, pk := newEd25519(t)
	s, err := NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCertSigner(pk, s); err == nil {
		t.Fatal("plain key accepted as certificate")
	}
}

func TestCertTypeString(t *testing.T) {
	if UserCert.String() != "user" || HostCert.String() != "host" || CertType(9).String() != "CertType(9)" {
		t.Fatal("CertType.String")
	}
}
