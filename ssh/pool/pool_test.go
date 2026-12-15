package pool_test

import (
	"context"
	"crypto/fips140"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ramzes4rules/warren/internal/testserver"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/pool"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func profile() algo.Profile {
	if fips140.Enabled() {
		return algo.FIPS()
	}
	return algo.Modern()
}

// dialer returns a DialFunc to addr counting attempts.
func dialer(addr *atomic.Value, hostKey string, password string, attempts *atomic.Int32) pool.DialFunc {
	return func(ctx context.Context) (*ssh.Client, error) {
		attempts.Add(1)
		return ssh.Dial(ctx, addr.Load().(string), ssh.WithUser("alice"), ssh.WithAlgorithms(profile()),
			ssh.WithHostKeys(hostkey.Pinned(hostKey)), ssh.WithAuth(auth.Password(password)))
	}
}

func TestReuseAndReconnect(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	var addr atomic.Value
	addr.Store(s.Addr)
	var attempts atomic.Int32
	var connects atomic.Int32
	p := pool.New(dialer(&addr, s.HostKey.Fingerprint(), "pw", &attempts),
		pool.WithBackoff(10*time.Millisecond, 50*time.Millisecond),
		pool.WithOnConnect(func(*ssh.Client) { connects.Add(1) }))
	defer p.Close()

	// Concurrent callers share one dial.
	var wg sync.WaitGroup
	clients := make([]*ssh.Client, 8)
	for i := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := p.Client(ctxT(t))
			if err != nil {
				t.Error(err)
			}
			clients[i] = c
		}()
	}
	wg.Wait()
	for _, c := range clients[1:] {
		if c != clients[0] {
			t.Fatal("callers got different connections")
		}
	}
	if attempts.Load() != 1 {
		t.Fatalf("dialled %d times, want 1", attempts.Load())
	}

	// Drop the connection: the next call reconnects.
	clients[0].Close()
	c, err := p.Client(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if c == clients[0] {
		t.Fatal("dead connection returned")
	}
	if _, err := c.Run(ctxT(t), "whoami"); err != nil {
		t.Fatal(err)
	}
	if connects.Load() != 2 {
		t.Fatalf("OnConnect called %d times, want 2", connects.Load())
	}
}

func TestRetryUntilServerReturns(t *testing.T) {
	// Reserve a port with nothing listening, start the server later.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	l.Close()

	s := testserver.Start(t, testserver.Config{Password: "pw"})
	var addr atomic.Value
	addr.Store(dead)
	var attempts atomic.Int32
	p := pool.New(dialer(&addr, s.HostKey.Fingerprint(), "pw", &attempts),
		pool.WithBackoff(10*time.Millisecond, 20*time.Millisecond))
	defer p.Close()

	time.AfterFunc(100*time.Millisecond, func() { addr.Store(s.Addr) })
	if _, err := p.Client(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() < 2 {
		t.Fatalf("attempts = %d, want retries", attempts.Load())
	}
}

func TestPermanentErrorsAreNotRetried(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	var addr atomic.Value
	addr.Store(s.Addr)
	var attempts atomic.Int32
	p := pool.New(dialer(&addr, s.HostKey.Fingerprint(), "wrong", &attempts),
		pool.WithBackoff(time.Millisecond, time.Millisecond))
	defer p.Close()

	_, err := p.Client(ctxT(t))
	if !errors.As(err, new(*ssh.AuthError)) || !pool.Permanent(err) {
		t.Fatalf("err = %v, want AuthError", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("wrong password retried %d times", attempts.Load())
	}
}

func TestMaxAttemptsAndContext(t *testing.T) {
	var attempts atomic.Int32
	failing := func(context.Context) (*ssh.Client, error) {
		attempts.Add(1)
		return nil, errors.New("connection refused")
	}
	p := pool.New(failing, pool.WithMaxAttempts(3), pool.WithBackoff(time.Millisecond, time.Millisecond))
	if _, err := p.Client(ctxT(t)); err == nil || attempts.Load() != 3 {
		t.Fatalf("err = %v after %d attempts", err, attempts.Load())
	}
	p.Close()

	// A caller's context ends its wait, not the shared dial.
	slow := pool.New(failing, pool.WithBackoff(time.Hour, time.Hour))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := slow.Client(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	// Close stops the background dial promptly.
	done := make(chan struct{})
	go func() { slow.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not stop the backoff")
	}
	if _, err := slow.Client(ctxT(t)); !errors.Is(err, pool.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
}

func TestEagerReconnect(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	var addr atomic.Value
	addr.Store(s.Addr)
	var attempts atomic.Int32
	var connects atomic.Int32
	reconnected := make(chan struct{}, 4)
	p := pool.New(dialer(&addr, s.HostKey.Fingerprint(), "pw", &attempts),
		pool.WithEagerReconnect(), pool.WithBackoff(5*time.Millisecond, 10*time.Millisecond),
		pool.WithOnConnect(func(*ssh.Client) {
			if connects.Add(1) > 1 {
				reconnected <- struct{}{}
			}
		}))
	defer p.Close()

	c, err := p.Client(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case <-reconnected:
	case <-time.After(5 * time.Second):
		t.Fatal("no background reconnect")
	}
}

// TestSharedChannels: sessions and tunnels go through the pool's current
// connection, and a dropped connection is replaced transparently.
func TestSharedChannels(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw", AllowTCPForwarding: true})
	var addr atomic.Value
	addr.Store(s.Addr)
	var attempts atomic.Int32
	p := pool.New(dialer(&addr, s.HostKey.Fingerprint(), "pw", &attempts),
		pool.WithBackoff(10*time.Millisecond, 50*time.Millisecond))
	defer p.Close()

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hi"))
			c.Close()
		}
	}()

	for round := range 2 {
		sess, err := p.NewSession(ctxT(t))
		if err != nil {
			t.Fatal(err)
		}
		out, err := sess.Output(ctxT(t), "echo pooled")
		sess.Close()
		if err != nil || string(out) != "pooled\n" {
			t.Fatalf("round %d session: %q %v", round, out, err)
		}
		conn, err := p.DialContext(ctxT(t), "tcp", echo.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2)
		_, err = io.ReadFull(conn, buf)
		conn.Close()
		if err != nil || string(buf) != "hi" {
			t.Fatalf("round %d dial: %q %v", round, buf, err)
		}
		l, err := p.Listen(ctxT(t), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
		s.DropConnections()
	}
	if attempts.Load() < 2 {
		t.Errorf("dial attempts = %d, want a reconnect", attempts.Load())
	}

	p.Close()
	if _, err := p.DialContext(ctxT(t), "tcp", echo.Addr().String()); !errors.Is(err, pool.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
}
