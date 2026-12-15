//go:build !windows

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/internal/bridge"
	xagent "github.com/ramzes4rules/warren/internal/xssh/agent"
	"github.com/ramzes4rules/warren/ssh/keys"
)

// sockPath returns a short socket path: Unix socket paths are limited to
// about 104 bytes, and t.TempDir() can be longer on macOS.
func sockPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

// serveKeyring runs an in-process agent on a Unix socket.
func serveKeyring(t *testing.T) string {
	t.Helper()
	path := sockPath(t)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	kr := xagent.NewKeyring()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = xagent.ServeAgent(kr, c) }()
		}
	}()
	return path
}

func exercise(t *testing.T, a *Agent) {
	t.Helper()
	ctx := context.Background()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := keys.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Add(ctx, AddedKey{PrivateKey: priv, Comment: "test-key", Lifetime: time.Hour}); err != nil {
		t.Fatal(err)
	}
	list, err := a.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || !list[0].PublicKey.Equal(pub) || list[0].Comment != "test-key" {
		t.Fatalf("Keys = %+v", list)
	}

	signers, err := a.Signers(ctx)
	if err != nil || len(signers) != 1 {
		t.Fatalf("Signers = %v, %v", signers, err)
	}
	// The agent signs; the signature must verify against the public key.
	xs := bridge.SignerToX(signers[0])
	data := []byte("challenge")
	sig, err := xs.Sign(rand.Reader, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.PublicKeyToX(pub).Verify(data, sig); err != nil {
		t.Fatalf("agent signature does not verify: %v", err)
	}

	if err := a.Remove(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.Keys(ctx); len(list) != 0 {
		t.Fatalf("key not removed: %v", list)
	}
	if err := a.Add(ctx, AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveAll(ctx); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.Keys(ctx); len(list) != 0 {
		t.Fatalf("RemoveAll left %v", list)
	}
}

func TestKeyring(t *testing.T) {
	a := NewKeyring()
	exercise(t, a)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSocketAgent(t *testing.T) {
	a, err := DialAddr(context.Background(), serveKeyring(t))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	exercise(t, a)
}

// Interop with OpenSSH's ssh-agent, when installed.
func TestOpenSSHAgent(t *testing.T) {
	bin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skip("ssh-agent not installed")
	}
	path := sockPath(t)
	cmd := exec.Command(bin, "-D", "-a", path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(path); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Setenv("SSH_AUTH_SOCK", path)
	a, err := Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	exercise(t, a)
}

func TestDialWithoutAgent(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, err := Dial(context.Background()); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("err = %v, want ErrNoAgent", err)
	}
	if _, err := DialAddr(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("dial to a missing socket succeeded")
	}
}

// A hung agent must not hang the caller past its context.
func TestContextCancelsStuckAgent(t *testing.T) {
	path := sockPath(t)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(10 * time.Second) // never answers
		}
	}()

	a, err := DialAddr(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = a.Keys(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancellation did not interrupt the agent call")
	}
}
