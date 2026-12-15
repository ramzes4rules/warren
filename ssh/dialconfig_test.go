package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ramzes4rules/warren/internal/testserver"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	xagent "github.com/ramzes4rules/warren/internal/xssh/agent"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/config"
	"github.com/ramzes4rules/warren/ssh/keys"
)

type keyFile struct {
	path string
	pub  keys.PublicKey
	priv ed25519.PrivateKey
}

func writeKey(t *testing.T, dir, name string, passphrase string) keyFile {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = xssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = xssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, _ := keys.NewPublicKey(priv.Public())
	if err := os.WriteFile(path+".pub", []byte(pub.String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return keyFile{path: path, pub: pub, priv: priv}
}

func knownLine(s *testserver.Server) string {
	host, port, _ := net.SplitHostPort(s.Addr)
	return fmt.Sprintf("[%s]:%s %s\n", host, port, s.HostKey.String())
}

func hostPort(s *testserver.Server) (string, string) {
	h, p, _ := net.SplitHostPort(s.Addr)
	return h, p
}

func loadConfig(t *testing.T, dir, text string) *config.Config {
	t.Helper()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.LoadFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDialConfigBasics(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "") // never use the developer's agent
	dir := t.TempDir()
	key := writeKey(t, dir, "id_test", "")
	s := testserver.Start(t, testserver.Config{AuthorizedKeys: []keys.PublicKey{key.pub}})
	host, port := hostPort(s)
	kh := filepath.Join(dir, "known_hosts")
	os.WriteFile(kh, []byte(knownLine(s)), 0o600)

	cfg := loadConfig(t, dir, fmt.Sprintf(`
Host app
  HostName %s
  Port %s
  User alice
  IdentityFile %s
  UserKnownHostsFile %s
  GlobalKnownHostsFile none
  StrictHostKeyChecking yes
`, host, port, key.path, kh))

	c, err := ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := run(t, c, "whoami"); got != "alice" {
		t.Fatalf("whoami = %q", got)
	}

	// Caller options win over the config.
	_, err = ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()), ssh.WithUser("mallory"))
	if !errors.As(err, new(*ssh.AuthError)) {
		t.Fatalf("WithUser override: err = %v", err)
	}
}

func TestDialConfigAcceptNewAndEncryptedKey(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	key := writeKey(t, dir, "id_enc", "secret")
	s := testserver.Start(t, testserver.Config{AuthorizedKeys: []keys.PublicKey{key.pub}})
	host, port := hostPort(s)
	kh := filepath.Join(dir, "known_hosts")

	cfg := loadConfig(t, dir, fmt.Sprintf(`
Host app
  HostName %s
  Port %s
  User alice
  IdentityFile %s
  UserKnownHostsFile %s
  GlobalKnownHostsFile none
  StrictHostKeyChecking accept-new
`, host, port, key.path, kh))

	// Encrypted key and no prompt: skipped, so authentication fails.
	_, err := ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()))
	if !errors.As(err, new(*ssh.AuthError)) {
		t.Fatalf("without prompt: err = %v", err)
	}
	// accept-new recorded the host on the first attempt.
	data, _ := os.ReadFile(kh)
	if !strings.Contains(string(data), s.HostKey.String()) {
		t.Fatalf("accept-new did not record the host: %q", data)
	}

	var asked string
	c, err := ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()),
		ssh.WithPassphrasePrompt(func(_ context.Context, path string) ([]byte, error) {
			asked = path
			return []byte("secret"), nil
		}))
	if fips140.Enabled() {
		if !errors.Is(err, keys.ErrNotFIPS) {
			t.Fatalf("FIPS mode: err = %v, want ErrNotFIPS", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if asked != key.path {
		t.Fatalf("prompt asked for %q", asked)
	}
}

func TestDialConfigAskWithoutPrompt(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	host, port := hostPort(s)
	cfg := loadConfig(t, dir, fmt.Sprintf(`
Host app
  HostName %s
  Port %s
  UserKnownHostsFile %s
  GlobalKnownHostsFile none
  IdentityFile %s
`, host, port, filepath.Join(dir, "kh"), filepath.Join(dir, "none")))

	_, err := ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()), ssh.WithUser("alice"),
		ssh.WithAuth(auth.Password("pw")))
	var he *ssh.HostKeyError
	if !errors.As(err, &he) || !he.Unknown {
		t.Fatalf("ask without prompt: err = %v, want unknown host", err)
	}

	c, err := ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()), ssh.WithUser("alice"),
		ssh.WithAuth(auth.Password("pw")),
		ssh.WithHostKeyPrompt(func(context.Context, string, keys.PublicKey) (bool, error) { return true, nil }))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestDialConfigProxyJumpAndAgent(t *testing.T) {
	dir := t.TempDir()
	jumpKey := writeKey(t, dir, "id_jump", "")
	destKey := writeKey(t, dir, "id_dest", "")
	other := writeKey(t, dir, "id_other", "")

	jump := testserver.Start(t, testserver.Config{User: "ops", AuthorizedKeys: []keys.PublicKey{jumpKey.pub}, AllowTCPForwarding: true})
	dest := testserver.Start(t, testserver.Config{AuthorizedKeys: []keys.PublicKey{destKey.pub}})
	kh := filepath.Join(dir, "known_hosts")
	os.WriteFile(kh, []byte(knownLine(jump)+knownLine(dest)), 0o600)
	jh, jp := hostPort(jump)
	dh, dp := hostPort(dest)

	// The destination key lives only in the agent; IdentitiesOnly must keep
	// the unrelated agent key out.
	sock := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	defer l.Close()
	kr := xagent.NewKeyring()
	kr.Add(xagent.AddedKey{PrivateKey: other.priv})
	kr.Add(xagent.AddedKey{PrivateKey: destKey.priv})
	os.Remove(destKey.path) // keep only id_dest.pub on disk
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); xagent.ServeAgent(kr, c) }()
		}
	}()

	cfg := loadConfig(t, dir, fmt.Sprintf(`
Host bastion
  HostName %s
  Port %s
  User ops
  IdentityFile %s
  IdentityAgent none
Host app
  HostName %s
  Port %s
  User alice
  ProxyJump bastion
  IdentityFile %s
  IdentitiesOnly yes
  IdentityAgent %s
Host direct-cmd
  ProxyCommand nc %%h %%p
Host *
  UserKnownHostsFile %s
  GlobalKnownHostsFile none
  StrictHostKeyChecking yes
`, jh, jp, jumpKey.path, dh, dp, destKey.path, sock, kh))

	c, err := ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()))
	if err != nil {
		t.Fatal(err)
	}
	if got := run(t, c, "whoami"); got != "alice" {
		t.Fatalf("whoami = %q", got)
	}
	c.Close()

	if _, err := ssh.DialConfig(ctxT(t), "direct-cmd", cfg); !errors.Is(err, ssh.ErrProxyCommand) {
		t.Fatalf("ProxyCommand: err = %v", err)
	}
}
