package forward_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/net/proxy"

	"github.com/ramzes4rules/warren/internal/testserver"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/forward"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/observe"
	"github.com/ramzes4rules/warren/ssh/pool"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func ctxT(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func server(t testing.TB) *testserver.Server {
	return testserver.Start(t, testserver.Config{Password: "pw", AllowTCPForwarding: true})
}

func dialOpts(s *testserver.Server) []ssh.Option {
	p := algo.Modern()
	if fips140.Enabled() {
		p = algo.FIPS()
	}
	return []ssh.Option{
		ssh.WithUser("alice"), ssh.WithAuth(auth.Password("pw")), ssh.WithAlgorithms(p),
		ssh.WithHostKeys(hostkey.Pinned(s.HostKey.Fingerprint())),
	}
}

func dial(t testing.TB, s *testserver.Server, opts ...ssh.Option) *ssh.Client {
	t.Helper()
	c, err := ssh.Dial(ctxT(t), s.Addr, append(dialOpts(s), opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// echo serves an echo service on a fresh local listener.
func echo(t testing.TB, network string) net.Listener {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "unix" {
		addr = filepath.Join(t.TempDir(), "echo.sock")
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		wg.Wait()
	})
	return l
}

func target(l net.Listener) forward.Endpoint {
	if l.Addr().Network() == "unix" {
		return forward.Unix(l.Addr().String())
	}
	return forward.TCP(l.Addr().String())
}

// unixEOF reports whether a half-close reliably reaches a reader already
// blocked on a unix socket. On Windows AF_UNIX it sometimes does not (Go's
// own net tests skip unix EOF checks there: "unix sockets not reliable on
// windows"), and an echo over a unix leg can then hang until the test
// times out. The forwarding logic is the same on every OS; Linux and macOS
// cover it.
var unixEOF = runtime.GOOS != "windows"

// roundTrip connects to addr, sends msg, half-closes and expects the echo.
func roundTrip(t testing.TB, network, addr, msg string) {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	check(t, c, msg)
}

// tryRoundTrip is roundTrip that reports failure instead of failing.
func tryRoundTrip(network, addr, msg string) bool {
	c, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		return false
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		return false
	}
	got, err := io.ReadAll(c)
	return err == nil && string(got) == msg
}

func check(t testing.TB, c net.Conn, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != msg {
		t.Fatalf("echo = %d bytes, %v; want %d", len(got), err, len(msg))
	}
}

// events records forward events.
type events struct {
	mu   sync.Mutex
	list []observe.Event
}

func (e *events) Observe(_ context.Context, ev observe.Event) {
	e.mu.Lock()
	e.list = append(e.list, ev)
	e.mu.Unlock()
}

func (e *events) conns() []observe.ForwardConnEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []observe.ForwardConnEvent
	for _, ev := range e.list {
		if c, ok := ev.(observe.ForwardConnEvent); ok {
			out = append(out, c)
		}
	}
	return out
}

func (e *events) forwards() []observe.ForwardEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []observe.ForwardEvent
	for _, ev := range e.list {
		if c, ok := ev.(observe.ForwardEvent); ok {
			out = append(out, c)
		}
	}
	return out
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLocal(t *testing.T) {
	s := server(t)
	c := dial(t, s)
	ev := &events{}
	ran := 0 // subtests not skipped: each adds 2 forward and 4 conn events
	for _, tc := range []struct{ name, listen, target string }{
		{"tcp-tcp", "tcp", "tcp"}, {"tcp-unix", "tcp", "unix"}, {"unix-tcp", "unix", "tcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !unixEOF && (tc.listen == "unix" || tc.target == "unix") {
				t.Skip("unix half-close is unreliable on Windows")
			}
			ran++
			listen := forward.TCP("127.0.0.1:0")
			if tc.listen == "unix" {
				listen = forward.Unix(filepath.Join(t.TempDir(), "l.sock"))
			}
			f, err := forward.Local(ctxT(t), c, listen, target(echo(t, tc.target)), forward.WithObserver(ev))
			if err != nil {
				t.Fatal(err)
			}
			msg := strings.Repeat("x", 300000)
			roundTrip(t, tc.listen, f.Addr().String(), msg)
			roundTrip(t, tc.listen, f.Addr().String(), "second")
			waitFor(t, "connections to end", func() bool { return f.Stats().Active == 0 })
			st := f.Stats()
			want := int64(len(msg) + len("second"))
			if st.Total != 2 || st.Failed != 0 || st.BytesOut != want || st.BytesIn != want {
				t.Fatalf("stats = %+v", st)
			}
			if f.Type() != forward.TypeLocal {
				t.Errorf("Type = %q", f.Type())
			}
			if err := f.Close(); err != nil || f.Wait() != nil {
				t.Fatalf("Close = %v, Wait = %v", err, f.Wait())
			}
			if _, err := net.Dial(tc.listen, f.Addr().String()); err == nil {
				t.Fatal("still listening after Close")
			}
		})
	}

	conns := ev.conns()
	var closed int
	for _, e := range conns {
		if e.Closed {
			closed++
			if e.Err != nil || e.BytesOut == 0 || e.BytesOut != e.BytesIn || e.Origin == "" {
				t.Errorf("close event = %+v", e)
			}
		}
	}
	if closed != 2*ran || len(conns) != 4*ran {
		t.Errorf("%d events, %d closes", len(conns), closed)
	}
	fw := ev.forwards()
	if len(fw) != 2*ran || fw[0].Stopped || !fw[1].Stopped || fw[1].Err != nil || fw[0].Type != "local" {
		t.Errorf("forward events = %+v", fw)
	}
}

func TestLocalTargetFailsAndClientCloses(t *testing.T) {
	s := server(t)
	c := dial(t, s)
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()

	ev := &events{}
	f, err := forward.Local(ctxT(t), c, forward.TCP("127.0.0.1:0"), forward.TCP(deadAddr), forward.WithObserver(ev))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("want the connection closed")
	}
	conn.Close()
	waitFor(t, "failure", func() bool { return f.Stats().Failed == 1 && len(ev.conns()) == 1 })
	var oe *ssh.ChannelOpenError
	if e := ev.conns(); len(e) != 1 || !errors.As(e[0].Err, &oe) {
		t.Fatalf("events = %+v", e)
	}

	// The SSH connection ends: the forward stops with it.
	c.Close()
	select {
	case <-f.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("forward still running after the client closed")
	}
	if err := f.Wait(); !errors.Is(err, ssh.ErrClosed) {
		t.Fatalf("Wait = %v", err)
	}
	f.Close()
}

func TestLocalBadArguments(t *testing.T) {
	s := server(t)
	c := dial(t, s)
	for _, tc := range []struct{ listen, target forward.Endpoint }{
		{forward.TCP("127.0.0.1:0"), forward.TCP("noport")},
		{forward.TCP("127.0.0.1:0"), forward.Endpoint{Network: "udp", Address: "x:1"}},
		{forward.TCP("bad"), forward.TCP("h:1")},
		{forward.Unix(""), forward.TCP("h:1")},
	} {
		if f, err := forward.Local(ctxT(t), c, tc.listen, tc.target); err == nil {
			f.Close()
			t.Errorf("Local(%v, %v): want an error", tc.listen, tc.target)
		}
	}
	busy := echo(t, "tcp")
	if _, err := forward.Local(ctxT(t), c, target(busy), forward.TCP("h:1")); err == nil {
		t.Error("listen on a busy port: want an error")
	}
}

func TestRemote(t *testing.T) {
	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			s := server(t)
			c := dial(t, s)
			listen := forward.TCP("127.0.0.1:0")
			if network == "unix" {
				listen = forward.Unix(filepath.Join(t.TempDir(), "r.sock"))
			}
			f, err := forward.Remote(ctxT(t), c, listen, target(echo(t, "tcp")))
			if err != nil {
				t.Fatal(err)
			}
			if network == "tcp" || unixEOF {
				roundTrip(t, network, f.Addr().String(), strings.Repeat("r", 100000))
			}
			if f.Type() != forward.TypeRemote {
				t.Errorf("Type = %q", f.Type())
			}
			f.Close()
			if conn, err := net.Dial(network, f.Addr().String()); err == nil {
				conn.Close()
				t.Fatal("the server still listens after Close")
			}

			// A plain client that ends stops its remote forwards.
			f, err = forward.Remote(ctxT(t), c, listen, target(echo(t, "tcp")))
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
			if err := f.Wait(); !errors.Is(err, ssh.ErrClosed) {
				t.Fatalf("Wait = %v", err)
			}
		})
	}
}

func TestDynamic(t *testing.T) {
	s := server(t)
	c := dial(t, s)
	e := echo(t, "tcp")
	f, err := forward.Dynamic(ctxT(t), c, forward.TCP("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// An independent SOCKS5 client.
	d, err := proxy.SOCKS5("tcp", f.Addr().String(), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(e.Addr().String())
	for _, host := range []string{"127.0.0.1", "localhost"} {
		conn, err := d.Dial("tcp", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatalf("SOCKS dial %s: %v", host, err)
		}
		check(t, conn, "socks via "+host)
		conn.Close()
	}

	// Reply codes, with raw requests.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	for _, tc := range []struct {
		name  string
		greet []byte
		req   []byte
		want  []byte
	}{
		{"refused", []byte{5, 1, 0}, connectIPv4(127, 0, 0, 1, deadPort), []byte{5, 0, 5, 5}},
		{"auth required", []byte{5, 1, 2}, nil, []byte{5, 0xff}},
		{"bind", []byte{5, 1, 0}, []byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 80}, []byte{5, 0, 5, 7}},
		{"bad atyp", []byte{5, 1, 0}, []byte{5, 1, 0, 9}, []byte{5, 0, 5, 8}},
		{"ipv6", []byte{5, 1, 0}, append([]byte{5, 1, 0, 4}, append(net.IPv6loopback, byte(deadPort>>8), byte(deadPort))...), []byte{5, 0, 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", f.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.Write(append(tc.greet, tc.req...))
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			got, _ := io.ReadAll(conn)
			if !bytes.HasPrefix(got, tc.want) {
				t.Fatalf("reply = %v, want prefix %v", got, tc.want)
			}
		})
	}
	if st := f.Stats(); st.Failed != 5 || st.Total != 7 {
		t.Errorf("stats = %+v", st)
	}
}

func connectIPv4(a, b, c, d byte, port int) []byte {
	return []byte{5, 1, 0, 1, a, b, c, d, byte(port >> 8), byte(port)}
}

func TestDynamicProhibitedAndHandshakeTimeout(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"}) // no forwarding
	c := dial(t, s)
	f, err := forward.Dynamic(ctxT(t), c, forward.TCP("127.0.0.1:0"), forward.WithDialTimeout(200*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	conn, err := net.Dial("tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(append([]byte{5, 1, 0}, connectIPv4(127, 0, 0, 1, 80)...))
	got, _ := io.ReadAll(conn)
	conn.Close()
	if !bytes.HasPrefix(got, []byte{5, 0, 5, 2}) {
		t.Fatalf("reply = %v, want not allowed (2)", got)
	}

	// A client that never finishes the handshake is cut off.
	conn, err = net.Dial("tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte{5})
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("stalled handshake: %v, want EOF", err)
	}
}

func TestRemoteDynamic(t *testing.T) {
	s := server(t)
	c := dial(t, s)
	e := echo(t, "tcp")
	f, err := forward.RemoteDynamic(ctxT(t), c, forward.TCP("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d, _ := proxy.SOCKS5("tcp", f.Addr().String(), nil, proxy.Direct)
	conn, err := d.Dial("tcp", e.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	check(t, conn, "remote socks")
	conn.Close()
}

func TestMaxConnsAndIdleTimeout(t *testing.T) {
	s := server(t)
	c := dial(t, s)
	ev := &events{}
	f, err := forward.Local(ctxT(t), c, forward.TCP("127.0.0.1:0"), target(echo(t, "tcp")),
		forward.WithMaxConns(1), forward.WithIdleTimeout(300*time.Millisecond), forward.WithObserver(ev))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	first, err := net.Dial("tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	io.WriteString(first, "1")
	first.Read(make([]byte, 1))

	// The second waits in the backlog while the first is open...
	second, err := net.Dial("tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	io.WriteString(second, "2")
	second.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := second.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("second connection served while the first holds the slot: %v", err)
	}

	// ...until the idle timeout closes the first; then it is served.
	first.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle connection: %v, want EOF", err)
	}
	second.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := second.Read(make([]byte, 1)); err != nil {
		t.Fatalf("second after the slot freed: %v", err)
	}
	waitFor(t, "idle close event", func() bool {
		for _, e := range ev.conns() {
			if e.Closed && errors.Is(e.Err, forward.ErrIdleTimeout) {
				return true
			}
		}
		return false
	})
}

// TestCloseEndsActiveConnections: Close does not wait for clients.
func TestCloseEndsActiveConnections(t *testing.T) {
	s := server(t)
	c := dial(t, s)
	f, err := forward.Local(ctxT(t), c, forward.TCP("127.0.0.1:0"), target(echo(t, "tcp")))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "x")
	conn.Read(make([]byte, 1))
	f.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("after Close: %v", err)
	}
	f.Close() // idempotent
}

// TestBackpressure: a client that stops reading holds back the target by
// the channel window, and the SSH connection keeps serving other channels.
func TestBackpressure(t *testing.T) {
	s := server(t)
	c := dial(t, s)

	// A target that writes as fast as it can.
	src, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var written atomic.Int64
	srcDone := make(chan struct{})
	go func() {
		defer close(srcDone)
		conn, err := src.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64<<10)
		for {
			n, err := conn.Write(buf)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		src.Close()
		<-srcDone
	}()

	f, err := forward.Local(ctxT(t), c, forward.TCP("127.0.0.1:0"), target(src))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	slow, err := net.Dial("tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	slow.(*net.TCPConn).SetReadBuffer(64 << 10)
	defer slow.Close()
	if _, err := io.ReadFull(slow, make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}

	// Stop reading: the target must stall at a bounded amount (socket
	// buffers on both sides of the server plus one 2 MiB channel window).
	var last int64
	waitFor(t, "the target to stall", func() bool {
		time.Sleep(200 * time.Millisecond)
		n := written.Load()
		stalled := n == last
		last = n
		return stalled
	})
	if last > 64<<20 {
		t.Fatalf("target wrote %d MiB into a stalled tunnel", last>>20)
	}

	// The same SSH connection still serves other forwarded connections.
	e := echo(t, "tcp")
	other, err := forward.Local(ctxT(t), c, forward.TCP("127.0.0.1:0"), target(e))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	roundTrip(t, "tcp", other.Addr().String(), strings.Repeat("o", 1<<20))
	t.Logf("stalled after %d KiB", last>>10)
}

// TestManyShortConnections: thousands of connections through one SSH
// connection, concurrently; nothing leaks (goleak in TestMain).
func TestManyShortConnections(t *testing.T) {
	n, par := 2000, 64
	if testing.Short() {
		n = 200
	}
	s := server(t)
	c := dial(t, s)
	f, err := forward.Local(ctxT(t), c, forward.TCP("127.0.0.1:0"), target(echo(t, "tcp")))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var (
		wg   sync.WaitGroup
		errs atomic.Int64
		sem  = make(chan struct{}, par)
	)
	start := time.Now()
	for i := range n {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := net.Dial("tcp", f.Addr().String())
			if err != nil {
				errs.Add(1)
				return
			}
			defer conn.Close()
			msg := "conn " + strconv.Itoa(i)
			io.WriteString(conn, msg)
			conn.(*net.TCPConn).CloseWrite()
			got, err := io.ReadAll(conn)
			if err != nil || string(got) != msg {
				errs.Add(1)
			}
		}()
	}
	wg.Wait()
	if errs.Load() != 0 {
		t.Fatalf("%d of %d connections failed", errs.Load(), n)
	}
	waitFor(t, "connections to end", func() bool { return f.Stats().Active == 0 })
	if st := f.Stats(); st.Total != int64(n) || st.Failed != 0 {
		t.Fatalf("stats = %+v", st)
	}
	t.Logf("%d connections in %v", n, time.Since(start))
}

// TestPoolReconnect: forwards over a pool.Conn survive a dropped
// connection; the remote listener is re-established.
func TestPoolReconnect(t *testing.T) {
	s := server(t)
	p := pool.New(func(ctx context.Context) (*ssh.Client, error) {
		return ssh.Dial(ctx, s.Addr, dialOpts(s)...)
	}, pool.WithBackoff(10*time.Millisecond, 50*time.Millisecond))
	defer p.Close()

	free, _ := net.Listen("tcp", "127.0.0.1:0")
	port := free.Addr().String()
	free.Close()

	e := echo(t, "tcp")
	ev := &events{}
	local, err := forward.Local(ctxT(t), p, forward.TCP("127.0.0.1:0"), target(e))
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	remote, err := forward.Remote(ctxT(t), p, forward.TCP(port), target(e),
		forward.WithObserver(ev), forward.WithRelistenBackoff(10*time.Millisecond, 50*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()

	sess, err := p.NewSession(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	sess.Close()

	for round := range 3 {
		roundTrip(t, "tcp", local.Addr().String(), fmt.Sprint("local ", round))
		// The server tears down the old connection's listener on its own
		// schedule: a dial may still reach it just before it goes. Wait for
		// a full round trip through the new one.
		waitFor(t, "remote forward", func() bool {
			return tryRoundTrip("tcp", port, fmt.Sprint("remote ", round))
		})
		s.DropConnections()
	}
	select {
	case <-local.Done():
		t.Fatal("local forward stopped")
	case <-remote.Done():
		t.Fatalf("remote forward stopped: %v", remote.Wait())
	default:
	}
	var listening int
	for _, e := range ev.forwards() {
		if !e.Stopped && e.Err == nil {
			listening++
		}
	}
	if listening < 3 {
		t.Errorf("remote forward listened %d times, want 3+", listening)
	}

	// The pool closes: the remote forward stops.
	p.Close()
	s.DropConnections()
	if err := remote.Wait(); !errors.Is(err, pool.ErrClosed) {
		t.Fatalf("Wait after pool Close = %v", err)
	}
}
