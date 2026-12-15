package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ramzes4rules/warren/internal/bridge"
	"github.com/ramzes4rules/warren/internal/testserver"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/keys"
	"github.com/ramzes4rules/warren/ssh/observe"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// profile returns the profile the current build must use.
func profile() algo.Profile {
	if fips140.Enabled() {
		return algo.FIPS()
	}
	return algo.Modern()
}

func pin(s *testserver.Server) ssh.Option {
	return ssh.WithHostKeys(hostkey.Pinned(s.HostKey.Fingerprint()))
}

func newSigner(t *testing.T) keys.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func dialOK(t *testing.T, s *testserver.Server, opts ...ssh.Option) *ssh.Client {
	t.Helper()
	base := []ssh.Option{ssh.WithUser("alice"), pin(s), ssh.WithAlgorithms(profile())}
	c, err := ssh.Dial(ctxT(t), s.Addr, append(base, opts...)...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func run(t *testing.T, c *ssh.Client, cmd string) string {
	t.Helper()
	out, err := c.Run(ctxT(t), cmd)
	if err != nil {
		t.Fatalf("Run(%q): %v", cmd, err)
	}
	return strings.TrimSpace(string(out))
}

func TestPasswordAndInfo(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))

	if got := run(t, c, "whoami"); got != "alice" {
		t.Fatalf("whoami = %q", got)
	}
	info := c.Info()
	if !info.HostKey.Equal(s.HostKey) || info.User != "alice" || info.Addr != s.Addr {
		t.Fatalf("info = %+v", info)
	}
	if !fips140.Enabled() && info.KeyExchange != algo.KexMLKEM768X25519 {
		t.Errorf("kex = %s, want post-quantum", info.KeyExchange)
	}
	if info.Profile != profile().Name() || len(info.Legacy) != 0 || len(info.SessionID) == 0 {
		t.Errorf("info = %+v", info)
	}
	if !strings.HasPrefix(info.ServerVersion, "SSH-2.0-") {
		t.Errorf("server version %q", info.ServerVersion)
	}
}

func TestAuthErrors(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})

	_, err := ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), pin(s), ssh.WithAlgorithms(profile()),
		ssh.WithAuth(auth.Password("wrong")))
	var ae *ssh.AuthError
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v, want *AuthError", err)
	}
	if !slices.Contains(ae.Tried, "password") || !slices.Contains(ae.Remaining, "password") || ae.User != "alice" {
		t.Fatalf("AuthError = %+v", ae)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatal("the password must not appear in the error")
	}

	// A failing callback is reported as the cause.
	cancelled := errors.New("prompt cancelled")
	_, err = ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), pin(s), ssh.WithAlgorithms(profile()),
		ssh.WithAuth(auth.PasswordCallback(func(context.Context) (string, error) { return "", cancelled })))
	if !errors.As(err, &ae) || !errors.Is(err, cancelled) {
		t.Fatalf("err = %v, want AuthError wrapping the callback error", err)
	}
}

func TestPublicKeyCertificateAgent(t *testing.T) {
	key := newSigner(t)
	ca := newSigner(t)
	s := testserver.Start(t, testserver.Config{AuthorizedKeys: []keys.PublicKey{key.PublicKey()}, UserCA: ca.PublicKey()})

	t.Run("key", func(t *testing.T) {
		c := dialOK(t, s, ssh.WithAuth(auth.PublicKeys(key)))
		run(t, c, "whoami")
	})

	t.Run("certificate", func(t *testing.T) {
		userKey := newSigner(t)
		cert := &xssh.Certificate{
			Key: bridge.PublicKeyToX(userKey.PublicKey()), CertType: xssh.UserCert, KeyId: "alice",
			ValidPrincipals: []string{"alice"}, ValidBefore: xssh.CertTimeInfinity,
		}
		if err := cert.SignCert(rand.Reader, bridge.SignerToX(ca)); err != nil {
			t.Fatal(err)
		}
		m, err := auth.Certificate(bridge.PublicKeyFromX(cert).(keys.PublicKey), userKey)
		if err != nil {
			t.Fatal(err)
		}
		c := dialOK(t, s, ssh.WithAuth(m))
		run(t, c, "whoami")

		// Without the certificate the bare key is not authorized.
		_, err = ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), pin(s), ssh.WithAlgorithms(profile()),
			ssh.WithAuth(auth.PublicKeys(userKey)))
		if !errors.As(err, new(*ssh.AuthError)) {
			t.Fatalf("bare key: err = %v", err)
		}
	})

	t.Run("agent", func(t *testing.T) {
		a := agent.NewKeyring()
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		pub, _ := keys.NewPublicKey(priv.Public())
		s2 := testserver.Start(t, testserver.Config{AuthorizedKeys: []keys.PublicKey{pub}})
		if err := a.Add(ctxT(t), agent.AddedKey{PrivateKey: priv}); err != nil {
			t.Fatal(err)
		}
		c := dialOK(t, s2, ssh.WithAuth(auth.Agent(a)))
		run(t, c, "whoami")
	})
}

func TestKeyboardInteractiveAndTwoFactor(t *testing.T) {
	answers := map[string]string{"Code: ": "123456", "PIN: ": "0000"}
	var asked []auth.Question
	challenge := func(_ context.Context, _, _ string, qs []auth.Question) ([]string, error) {
		asked = append(asked, qs...)
		out := make([]string, len(qs))
		for i, q := range qs {
			out[i] = answers[q.Text]
		}
		return out, nil
	}

	s := testserver.Start(t, testserver.Config{KeyboardInteractive: answers})
	c := dialOK(t, s, ssh.WithAuth(auth.KeyboardInteractive(challenge)))
	run(t, c, "whoami")
	if len(asked) != 2 || asked[0].Echo {
		t.Fatalf("questions = %+v", asked)
	}

	// Public key, then OTP (partial success).
	key := newSigner(t)
	s2 := testserver.Start(t, testserver.Config{
		AuthorizedKeys: []keys.PublicKey{key.PublicKey()}, KeyboardInteractive: answers, RequireTwoFactor: true,
	})
	c2 := dialOK(t, s2, ssh.WithAuth(auth.PublicKeys(key), auth.KeyboardInteractive(challenge)))
	run(t, c2, "whoami")

	// Only the first factor: AuthError.
	_, err := ssh.Dial(ctxT(t), s2.Addr, ssh.WithUser("alice"), pin(s2), ssh.WithAlgorithms(profile()),
		ssh.WithAuth(auth.PublicKeys(key)))
	var ae *ssh.AuthError
	if !errors.As(err, &ae) || !slices.Contains(ae.Remaining, "keyboard-interactive") {
		t.Fatalf("err = %v", err)
	}
}

func TestHostKeyRejected(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	kh, err := hostkey.NewKnownHosts(t.TempDir() + "/known_hosts")
	if err != nil {
		t.Fatal(err)
	}
	_, err = ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), ssh.WithHostKeys(kh),
		ssh.WithAlgorithms(profile()), ssh.WithAuth(auth.Password("pw")))
	var he *ssh.HostKeyError
	if !errors.As(err, &he) || !he.Unknown || !he.Key.Equal(s.HostKey) {
		t.Fatalf("err = %v, want unknown host", err)
	}

	// TOFU accepts and records; the second dial needs no callback.
	kh.WithTOFU(func(context.Context, string, keys.PublicKey) (bool, error) { return true, nil })
	c := dialOK(t, s, ssh.WithHostKeys(kh), ssh.WithAuth(auth.Password("pw")))
	c.Close()
	kh.WithTOFU(nil)
	c = dialOK(t, s, ssh.WithHostKeys(kh), ssh.WithAuth(auth.Password("pw")))
	run(t, c, "whoami")
}

func TestAlgorithmsAndCompat(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("legacy algorithms are not available in FIPS mode")
	}
	s := testserver.Start(t, testserver.Config{
		Password:     "pw",
		KeyExchanges: []string{algo.KexDH14SHA1},
		Ciphers:      []string{algo.CipherAES128CBC},
		MACs:         []string{algo.MACHMACSHA1},
	})
	_, err := ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), pin(s), ssh.WithAuth(auth.Password("pw")))
	var ae *ssh.AlgorithmError
	if !errors.As(err, &ae) || !slices.Contains(ae.Server, algo.KexDH14SHA1) {
		t.Fatalf("err = %v, want AlgorithmError", err)
	}

	var legacy []string
	obs := observe.ObserverFunc(func(_ context.Context, e observe.Event) {
		if l, ok := e.(observe.LegacyAlgorithmEvent); ok {
			legacy = l.Algorithms
		}
	})
	c := dialOK(t, s, ssh.WithAlgorithms(algo.Compat()), ssh.WithAuth(auth.Password("pw")), ssh.WithObserver(obs))
	run(t, c, "whoami")
	want := []string{algo.KexDH14SHA1, algo.CipherAES128CBC, algo.MACHMACSHA1}
	for _, w := range want {
		if !slices.Contains(c.Info().Legacy, w) || !slices.Contains(legacy, w) {
			t.Errorf("legacy %s not reported: info %v, event %v", w, c.Info().Legacy, legacy)
		}
	}
}

func TestFIPSProfileEnforced(t *testing.T) {
	if !fips140.Enabled() {
		t.Skip("needs FIPS 140-3 mode (make fips)")
	}
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	_, err := ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), pin(s), ssh.WithAuth(auth.Password("pw")))
	if !errors.Is(err, ssh.ErrFIPSProfile) {
		t.Fatalf("err = %v, want ErrFIPSProfile", err)
	}
}

func TestExitErrorsAndSignals(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))

	_, err := c.Run(ctxT(t), "exit 3")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.Status != 3 {
		t.Fatalf("err = %v, want exit 3", err)
	}

	_, err = c.Run(ctxT(t), "stderr boom")
	if !errors.As(err, &ee) || ee.Status != 1 || strings.TrimSpace(string(ee.Stderr)) != "boom" {
		t.Fatalf("err = %v, stderr %q", err, ee.Stderr)
	}

	sess, err := c.NewSession(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.Start(ctxT(t), "sleep"); err != nil {
		t.Fatal(err)
	}
	if err := sess.Signal(ssh.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err = sess.Wait()
	if !errors.As(err, &ee) || ee.Signal != "TERM" || ee.Status != -1 {
		t.Fatalf("err = %v, want killed by TERM", err)
	}
}

func TestSetenvAndStdin(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))

	sess, err := c.NewSession(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Setenv("LANG", "C.UTF-8"); err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output(ctxT(t), "env LANG")
	sess.Close()
	if err != nil || strings.TrimSpace(string(out)) != "C.UTF-8" {
		t.Fatalf("env = %q, %v", out, err)
	}

	sess, err = c.NewSession(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sess.Stdin = strings.NewReader("hello через stdin")
	out, err = sess.Output(ctxT(t), "cat")
	if err != nil || string(out) != "hello через stdin" {
		t.Fatalf("cat = %q, %v", out, err)
	}
}

func TestContextCancellation(t *testing.T) {
	// A TCP server that never speaks SSH: the handshake must end with ctx.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := l.Accept()
		if err == nil {
			io.Copy(io.Discard, c) // say nothing until the client gives up
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = ssh.Dial(ctx, l.Addr().String(), ssh.WithUser("u"), ssh.WithHostKeys(hostkey.Pinned("x")),
		ssh.WithAlgorithms(profile()))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("handshake was not interrupted")
	}
	l.Close()
	wg.Wait()

	// Cancelling a running command kills it and Wait returns ctx's error.
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))
	sess, err := c.NewSession(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	runCtx, runCancel := context.WithCancel(context.Background())
	if err := sess.Start(runCtx, "sleep"); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, runCancel)
	if err := sess.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait = %v, want context.Canceled", err)
	}
	// The client itself is unaffected.
	run(t, c, "whoami")
}

func TestKeepaliveTimeout(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")), ssh.WithKeepalive(50*time.Millisecond, 3))

	// Healthy server: keepalives are answered, connection stays up.
	time.Sleep(300 * time.Millisecond)
	select {
	case <-c.Done():
		t.Fatalf("connection dropped: %v", c.Wait())
	default:
	}

	s.Freeze()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("keepalive did not detect the dead server")
	}
	if err := c.Wait(); !errors.Is(err, ssh.ErrKeepaliveTimeout) {
		t.Fatalf("Wait = %v, want ErrKeepaliveTimeout", err)
	}
	if _, err := c.NewSession(ctxT(t)); !errors.Is(err, ssh.ErrClosed) {
		t.Fatalf("NewSession after drop = %v, want ErrClosed", err)
	}
}

func TestCloseAndWait(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal("Close must be idempotent")
	}
	if err := c.Wait(); err != nil {
		t.Fatalf("Wait after Close = %v, want nil", err)
	}
	if _, err := c.Run(ctxT(t), "whoami"); !errors.Is(err, ssh.ErrClosed) {
		t.Fatalf("Run after Close = %v", err)
	}

	// Server closes all connections: Wait reports it.
	c2 := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))
	s.Close()
	if err := c2.Wait(); err == nil {
		t.Fatal("Wait after server close = nil")
	}
}

func TestMaxChannels(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")), ssh.WithLimits(ssh.Limits{MaxChannels: 1}))

	first, err := c.NewSession(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.NewSession(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second session = %v, want to wait for a slot", err)
	}
	first.Close()
	second, err := c.NewSession(ctxT(t))
	if err != nil {
		t.Fatalf("slot not released: %v", err)
	}
	second.Close()
}

func TestJumpHosts(t *testing.T) {
	jump1 := testserver.Start(t, testserver.Config{User: "j1", Password: "p1", AllowTCPForwarding: true})
	jump2 := testserver.Start(t, testserver.Config{User: "j2", Password: "p2", AllowTCPForwarding: true})
	dest := testserver.Start(t, testserver.Config{Password: "pw"})

	c := dialOK(t, dest, ssh.WithAuth(auth.Password("pw")), ssh.WithJump(
		ssh.Jump{Addr: jump1.Addr, Options: []ssh.Option{ssh.WithUser("j1"), pin(jump1), ssh.WithAuth(auth.Password("p1"))}},
		ssh.Jump{Addr: jump2.Addr, Options: []ssh.Option{ssh.WithUser("j2"), pin(jump2), ssh.WithAuth(auth.Password("p2"))}},
	))
	if got := run(t, c, "whoami"); got != "alice" {
		t.Fatalf("whoami via jumps = %q", got)
	}

	// A failing hop is reported with its address.
	_, err := ssh.Dial(ctxT(t), dest.Addr, ssh.WithUser("alice"), pin(dest), ssh.WithAlgorithms(profile()),
		ssh.WithAuth(auth.Password("pw")),
		ssh.WithJump(ssh.Jump{Addr: jump1.Addr, Options: []ssh.Option{ssh.WithUser("j1"), pin(jump1), ssh.WithAuth(auth.Password("bad"))}}))
	if !errors.As(err, new(*ssh.AuthError)) || !strings.Contains(err.Error(), jump1.Addr) {
		t.Fatalf("err = %v", err)
	}
}

func TestBannerAndObserver(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw", Banner: "Authorized use only\n"})
	var banner string
	var kinds []string
	var mu sync.Mutex
	obs := observe.ObserverFunc(func(_ context.Context, e observe.Event) {
		mu.Lock()
		kinds = append(kinds, e.Kind())
		mu.Unlock()
	})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")), ssh.WithObserver(obs),
		ssh.WithBannerHandler(func(_ context.Context, b string) error { banner = b; return nil }))
	c.Close()
	if banner != "Authorized use only\n" {
		t.Fatalf("banner = %q", banner)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"ssh.hostkey", "ssh.auth", "ssh.connect", "ssh.disconnect"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("events = %v, want %v", kinds, want)
	}
}

func TestOptionValidation(t *testing.T) {
	cases := map[string]ssh.Option{
		"empty user":     ssh.WithUser(""),
		"zero method":    ssh.WithAuth(auth.Method{}),
		"nil verifier":   ssh.WithHostKeys(nil),
		"bad keepalive":  ssh.WithKeepalive(0, 1),
		"bad version":    ssh.WithClientVersion("Go"),
		"negative limit": ssh.WithLimits(ssh.Limits{MaxChannels: -1}),
		"empty jump":     ssh.WithJump(ssh.Jump{}),
		"nil observer":   ssh.WithObserver(nil),
	}
	for name, opt := range cases {
		if _, err := ssh.Dial(ctxT(t), "127.0.0.1:1", opt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	a, b := net.Pipe()
	defer b.Close()
	if _, err := ssh.NewClient(ctxT(t), a, "x:22", ssh.WithJump(ssh.Jump{Addr: "j"})); err == nil {
		t.Error("NewClient accepted WithJump")
	}
}
