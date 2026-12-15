package hostkey

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	"github.com/ramzes4rules/warren/ssh/keys"
)

var remote = &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 22}

func genKey(t *testing.T) (keys.PublicKey, keys.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey(), s
}

func writeFile(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func asHostKeyError(t *testing.T, err error) *HostKeyError {
	t.Helper()
	var he *HostKeyError
	if !errors.As(err, &he) || !errors.Is(err, ErrHostKey) {
		t.Fatalf("err = %v, want *HostKeyError", err)
	}
	return he
}

func TestKnownUnknownChanged(t *testing.T) {
	ctx := context.Background()
	known, _ := genKey(t)
	other, _ := genKey(t)
	kh, err := NewKnownHosts(writeFile(t, "example.com "+known.String(), "[example.com]:2222 "+other.String()))
	if err != nil {
		t.Fatal(err)
	}

	if err := kh.Verify(ctx, "example.com:22", remote, known); err != nil {
		t.Fatalf("known key rejected: %v", err)
	}
	if err := kh.Verify(ctx, "example.com:2222", remote, other); err != nil {
		t.Fatalf("non-standard port: %v", err)
	}

	he := asHostKeyError(t, kh.Verify(ctx, "unknown.example:22", remote, known))
	if !he.Unknown || he.Revoked || len(he.Want) != 0 {
		t.Fatalf("unknown host: %+v", he)
	}

	he = asHostKeyError(t, kh.Verify(ctx, "example.com:22", remote, other))
	if he.Unknown || len(he.Want) != 1 || !he.Want[0].Equal(known) {
		t.Fatalf("changed key: %+v", he)
	}
	if !strings.Contains(he.Error(), "CHANGED") {
		t.Fatalf("message must warn about a changed key: %s", he.Error())
	}
}

func TestRevoked(t *testing.T) {
	known, _ := genKey(t)
	kh, err := NewKnownHosts(writeFile(t, "example.com "+known.String(), "@revoked * "+known.String()))
	if err != nil {
		t.Fatal(err)
	}
	he := asHostKeyError(t, kh.Verify(context.Background(), "example.com:22", remote, known))
	if !he.Revoked {
		t.Fatalf("revoked key accepted or misreported: %+v", he)
	}
}

func TestTOFU(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "sub", "known_hosts") // directory does not exist yet
	key, _ := genKey(t)

	kh, err := NewKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}

	// Rejected by the callback: nothing written.
	kh.WithTOFU(func(context.Context, string, keys.PublicKey) (bool, error) { return false, nil })
	asHostKeyError(t, kh.Verify(ctx, "new.example:22", remote, key))
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected key was written")
	}

	// Callback error is kept.
	boom := errors.New("no terminal")
	kh.WithTOFU(func(context.Context, string, keys.PublicKey) (bool, error) { return false, boom })
	if err := kh.Verify(ctx, "new.example:22", remote, key); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want callback error", err)
	}

	// Accepted: written, then known without asking again.
	calls := 0
	kh.WithTOFU(func(_ context.Context, host string, k keys.PublicKey) (bool, error) {
		calls++
		return host == "new.example:2222" && k.Equal(key), nil
	})
	if err := kh.Verify(ctx, "new.example:2222", remote, key); err != nil {
		t.Fatal(err)
	}
	if err := kh.Verify(ctx, "new.example:2222", remote, key); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("TOFU called %d times, want 1", calls)
	}
	data, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(data), "[new.example]:2222 ssh-ed25519 ") {
		t.Fatalf("known_hosts = %q", data)
	}

	// A changed key is never offered to TOFU.
	changed, _ := genKey(t)
	he := asHostKeyError(t, kh.Verify(ctx, "new.example:2222", remote, changed))
	if len(he.Want) != 1 || calls != 1 {
		t.Fatal("changed key must fail without TOFU")
	}

	// A fresh KnownHosts reads what was written.
	kh2, err := NewKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := kh2.Verify(ctx, "new.example:2222", remote, key); err != nil {
		t.Fatal(err)
	}
}

func TestTOFUHashed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	key, _ := genKey(t)
	kh, err := NewKnownHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	kh.WithHashedHosts(true).WithTOFU(func(context.Context, string, keys.PublicKey) (bool, error) { return true, nil })
	if err := kh.Verify(context.Background(), "secret.example:22", remote, key); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "secret.example") || !strings.HasPrefix(string(data), "|1|") {
		t.Fatalf("host name not hashed: %q", data)
	}
	kh.WithTOFU(nil)
	if err := kh.Verify(context.Background(), "secret.example:22", remote, key); err != nil {
		t.Fatalf("hashed entry not matched: %v", err)
	}
}

func TestCertAuthority(t *testing.T) {
	ctx := context.Background()
	caPub, caSigner := genKey(t)
	hostPub, _ := genKey(t)

	sign := func(principals []string, validBefore time.Time) keys.PublicKey {
		cert := &xssh.Certificate{
			Key:             bridge.PublicKeyToX(hostPub),
			CertType:        xssh.HostCert,
			KeyId:           "host",
			ValidPrincipals: principals,
			ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
			ValidBefore:     uint64(validBefore.Unix()),
		}
		if err := cert.SignCert(rand.Reader, bridge.SignerToX(caSigner)); err != nil {
			t.Fatal(err)
		}
		return bridge.PublicKeyFromX(cert).(keys.PublicKey)
	}

	kh, err := NewKnownHosts(writeFile(t, "@cert-authority *.example.com "+caPub.String()))
	if err != nil {
		t.Fatal(err)
	}
	good := sign([]string{"db.example.com"}, time.Now().Add(time.Hour))
	if err := kh.Verify(ctx, "db.example.com:22", remote, good); err != nil {
		t.Fatalf("valid host certificate rejected: %v", err)
	}
	if err := kh.Verify(ctx, "web.example.com:22", remote, good); err == nil {
		t.Fatal("certificate for another principal accepted")
	}
	expired := sign([]string{"db.example.com"}, time.Now().Add(-time.Minute))
	if err := kh.Verify(ctx, "db.example.com:22", remote, expired); err == nil {
		t.Fatal("expired certificate accepted")
	}

	// Pinning a certified key survives certificate renewal.
	pin := Pinned(hostPub.Fingerprint())
	if err := pin.Verify(ctx, "db.example.com:22", remote, good); err != nil {
		t.Fatalf("pin on certified key: %v", err)
	}
}

func TestPinned(t *testing.T) {
	ctx := context.Background()
	key, _ := genKey(t)
	other, _ := genKey(t)
	fp := key.Fingerprint()

	for _, p := range []string{fp, strings.TrimPrefix(fp, "SHA256:"), fp + "="} {
		if err := Pinned(p).Verify(ctx, "h:22", remote, key); err != nil {
			t.Errorf("pin %q: %v", p, err)
		}
	}
	asHostKeyError(t, Pinned(fp).Verify(ctx, "h:22", remote, other))
}

func TestHostKeyAlgorithmsHint(t *testing.T) {
	ed, _ := genKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := keys.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	kh, err := NewKnownHosts(writeFile(t, "a.example "+ed.String(), "b.example "+rsaPub.String()))
	if err != nil {
		t.Fatal(err)
	}
	var _ AlgorithmHinter = kh

	if got := kh.HostKeyAlgorithms("a.example:22"); !slices.Equal(got, []string{keys.TypeEd25519}) {
		t.Errorf("a: %v", got)
	}
	if got := kh.HostKeyAlgorithms("b.example:22"); !slices.Equal(got, []string{xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256, xssh.KeyAlgoRSA}) {
		t.Errorf("b: %v", got)
	}
	if got := kh.HostKeyAlgorithms("c.example:22"); len(got) != 0 {
		t.Errorf("unknown host: %v", got)
	}
}

func TestNoFiles(t *testing.T) {
	if _, err := NewKnownHosts(); err == nil {
		t.Fatal("NewKnownHosts() without files must fail")
	}
}
