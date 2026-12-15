package ssh_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ramzes4rules/warren/internal/testserver"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/keys"
	"github.com/ramzes4rules/warren/ssh/observe"
)

func TestAgentForwarding(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	a := agent.NewKeyring()
	for i := 0; i < 2; i++ {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		if err := a.Add(ctxT(t), agent.AddedKey{PrivateKey: priv}); err != nil {
			t.Fatal(err)
		}
	}

	// Without forwarding the server sees no agent.
	plain := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))
	if _, err := plain.Run(ctxT(t), "agentkeys"); err == nil {
		t.Fatal("agent visible without forwarding")
	}

	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")), ssh.WithAgentForwarding(a))
	if got := run(t, c, "agentkeys"); got != "2" {
		t.Fatalf("forwarded agent has %q keys, want 2", got)
	}
	if err := c.ForwardAgent(a); err == nil {
		t.Fatal("second ForwardAgent must fail")
	}
}

func TestNewClientOnExistingConn(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	conn, err := net.Dial("tcp", s.Addr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ssh.NewClient(ctxT(t), conn, s.Addr, ssh.WithUser("alice"), pin(s),
		ssh.WithAlgorithms(profile()), ssh.WithAuth(auth.Password("pw")))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	run(t, c, "whoami")

	// Bad options close the connection they were given.
	a, b := net.Pipe()
	defer b.Close()
	if _, err := ssh.NewClient(ctxT(t), a, "x", ssh.WithUser("")); err == nil {
		t.Fatal("bad option accepted")
	}
	if _, err := a.Write([]byte("x")); err == nil {
		t.Fatal("connection left open")
	}
}

func TestNotSSH(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			fmt.Fprint(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			c.Close()
		}
	}()
	_, err = ssh.Dial(ctxT(t), l.Addr().String(), ssh.WithUser("u"), ssh.WithHostKeys(hostkey.Pinned("x")),
		ssh.WithAlgorithms(profile()))
	if !errors.Is(err, ssh.ErrHandshake) || strings.Count(err.Error(), "handshake failed") != 1 {
		t.Fatalf("err = %v, want one ErrHandshake", err)
	}
}

func TestPreferredAuthenticationsAndDefaults(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	key := writeKey(t, dir, "id", "")
	s := testserver.Start(t, testserver.Config{Password: "pw", AuthorizedKeys: []keys.PublicKey{key.pub}})
	host, port := hostPort(s)
	kh := filepath.Join(dir, "kh")
	os.WriteFile(kh, []byte(knownLine(s)), 0o600)
	cfg := loadConfig(t, dir, fmt.Sprintf(`
Host app
  HostName %s
  Port %s
  User alice
  IdentityFile %s
  UserKnownHostsFile %s
  GlobalKnownHostsFile none
  PreferredAuthentications password,publickey
`, host, port, key.path, kh))

	var tried []string
	obs := ssh.WithObserver(observeAuth(&tried))
	c, err := ssh.DialConfig(ctxT(t), "app", cfg, ssh.WithAlgorithms(profile()), obs,
		ssh.WithAuth(auth.Password("pw")))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// Password is preferred over the config's key, so it is tried first and
	// succeeds without any publickey attempt.
	if strings.Contains(strings.Join(tried, ","), "publickey") {
		t.Fatalf("tried %v, want password first", tried)
	}

	// WithLogger and WithDialer are used.
	var buf bytes.Buffer
	var dials atomic.Int32
	d := dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		var nd net.Dialer
		return nd.DialContext(ctx, network, addr)
	})
	c = dialOK(t, s, ssh.WithAuth(auth.Password("pw")), ssh.WithLogger(slog.New(slog.NewTextHandler(&buf, nil))), ssh.WithDialer(d))
	c.Close()
	if dials.Load() != 1 || !strings.Contains(buf.String(), "msg=ssh.connect") {
		t.Fatalf("dialer used %d times; log %q", dials.Load(), buf.String())
	}
	for _, bad := range []ssh.Option{ssh.WithLogger(nil), ssh.WithDialer(nil), ssh.WithAgentForwarding(nil)} {
		if _, err := ssh.Dial(ctxT(t), s.Addr, bad); err == nil {
			t.Error("nil option accepted")
		}
	}
}

func observeAuth(tried *[]string) observe.Observer {
	return observe.ObserverFunc(func(_ context.Context, e observe.Event) {
		if a, ok := e.(observe.AuthEvent); ok {
			*tried = a.Tried
		}
	})
}

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

func TestDefaultUserAndKnownHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := testserver.Start(t, testserver.Config{Password: "pw"})

	// No WithHostKeys: ~/.ssh/known_hosts of the (fake) home is used and the
	// server is unknown there.
	_, err := ssh.Dial(ctxT(t), s.Addr, ssh.WithAlgorithms(profile()), ssh.WithAuth(auth.Password("pw")))
	var he *ssh.HostKeyError
	if !errors.As(err, &he) || !he.Unknown {
		t.Fatalf("err = %v, want unknown host from default known_hosts", err)
	}

	kh, err := hostkey.DefaultKnownHosts()
	if err != nil {
		t.Fatal(err)
	}
	if err := kh.Add(s.Addr, s.HostKey); err != nil {
		t.Fatal(err)
	}
	// Default user is the OS user, which the test server does not know.
	_, err = ssh.Dial(ctxT(t), s.Addr, ssh.WithAlgorithms(profile()), ssh.WithAuth(auth.Password("pw")))
	var ae *ssh.AuthError
	if !errors.As(err, &ae) || ae.User == "" || ae.User == "alice" {
		t.Fatalf("err = %v, want AuthError for the OS user", err)
	}
}

func TestErrorMessages(t *testing.T) {
	cases := map[string]error{
		"no common key exchange algorithm": &ssh.AlgorithmError{Kind: "key exchange", Client: []string{"a"}, Server: []string{"b"}},
		"exited with status 3":             &ssh.ExitError{Status: 3},
		"killed by signal KILL":            &ssh.ExitError{Status: -1, Signal: "KILL", Msg: "oom"},
		"tried none":                       &ssh.AuthError{User: "u"},
	}
	for want, err := range cases {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not contain %q", err.Error(), want)
		}
	}
}
