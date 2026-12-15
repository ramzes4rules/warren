package hostkey

import (
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/ramzes4rules/warren/ssh/keys"
)

// FuzzKnownHosts: arbitrary known_hosts content must never panic on load,
// verification or algorithm hints.
func FuzzKnownHosts(f *testing.F) {
	pub, _ := keys.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	f.Add("example.com " + pub.String() + "\n")
	f.Add("@cert-authority *.example.com " + pub.String() + "\n")
	f.Add("@revoked * " + pub.String() + "\n")
	f.Add("|1|c2FsdA==|aGFzaA== " + pub.String() + "\n")
	f.Add("[h]:2222,10.0.0.1 " + pub.String() + " comment\n# c\n\n")
	f.Fuzz(func(t *testing.T, content string) {
		path := filepath.Join(t.TempDir(), "kh")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		kh, err := NewKnownHosts(path)
		if err != nil {
			return
		}
		// Self-contained: OSS-Fuzz builds this file without the other tests.
		addr := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 22}
		_ = kh.Verify(context.Background(), "example.com:22", addr, pub)
		_ = kh.HostKeyAlgorithms("example.com:22")
	})
}
