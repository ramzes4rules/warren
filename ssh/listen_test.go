package ssh_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/internal/testserver"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/auth"
)

// echoServer accepts on l and echoes until the listener closes.
func echoServer(t *testing.T, l net.Listener) {
	t.Helper()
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
}

func localEcho(t *testing.T, network string) net.Listener {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "unix" {
		addr = filepath.Join(t.TempDir(), "echo.sock")
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	echoServer(t, l)
	return l
}

// unixEOF reports whether a half-close reliably reaches a reader already
// blocked on a unix socket. On Windows AF_UNIX it sometimes does not (Go's
// own net tests skip unix EOF checks there: "unix sockets not reliable on
// windows"), and an echo over a unix leg can then hang until the test
// times out. The forwarding logic is the same on every OS; Linux and macOS
// cover it.
var unixEOF = runtime.GOOS != "windows"

// roundTrip writes msg, half-closes and expects the echo.
func roundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != msg {
		t.Fatalf("echo = %q, %v; want %q", got, err, msg)
	}
}

func forwardingServer(t *testing.T, cfg testserver.Config) (*testserver.Server, *ssh.Client, []ssh.Option) {
	cfg.Password, cfg.AllowTCPForwarding = "pw", true
	s := testserver.Start(t, cfg)
	opts := []ssh.Option{ssh.WithAuth(auth.Password("pw"))}
	return s, dialOK(t, s, opts...), opts
}

func TestDialContextTCPAndUnix(t *testing.T) {
	_, c, _ := forwardingServer(t, testserver.Config{})

	tcp := localEcho(t, "tcp")
	conn, err := c.DialContext(ctxT(t), "tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if ra := conn.RemoteAddr().(*net.TCPAddr); ra.Port != tcp.Addr().(*net.TCPAddr).Port {
		t.Errorf("RemoteAddr = %v", ra)
	}
	if conn.SetDeadline(time.Now()) == nil {
		t.Error("SetDeadline: want an error, deadlines are not supported")
	}
	roundTrip(t, conn, strings.Repeat("tcp", 100000))
	conn.Close()

	if unixEOF {
		unix := localEcho(t, "unix")
		conn, err = c.DialContext(ctxT(t), "unix", unix.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, conn, "unix")
		conn.Close()
	}

	// The target refuses: a typed error with the server's reason.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	_, err = c.DialContext(ctxT(t), "tcp", deadAddr)
	var oe *ssh.ChannelOpenError
	if !errors.As(err, &oe) || oe.Reason != ssh.ConnectionFailed {
		t.Fatalf("dial closed port: %v", err)
	}

	for _, bad := range [][2]string{{"udp", "x:1"}, {"tcp", "noport"}, {"tcp", "h:99999"}} {
		if _, err := c.DialContext(ctxT(t), bad[0], bad[1]); err == nil {
			t.Errorf("DialContext(%q, %q): want an error", bad[0], bad[1])
		}
	}
}

func TestDialContextProhibited(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")))
	_, err := c.DialContext(ctxT(t), "tcp", "127.0.0.1:1")
	var oe *ssh.ChannelOpenError
	if !errors.As(err, &oe) || oe.Reason != ssh.Prohibited || !strings.Contains(err.Error(), "prohibited") {
		t.Fatalf("err = %v", err)
	}
	if _, err := c.Listen(ctxT(t), "tcp", "127.0.0.1:0"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("Listen without forwarding: %v", err)
	}
	c.Close()
	if _, err := c.DialContext(ctxT(t), "tcp", "127.0.0.1:1"); !errors.Is(err, ssh.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
	if _, err := c.Listen(ctxT(t), "tcp", "127.0.0.1:0"); !errors.Is(err, ssh.ErrClosed) {
		t.Fatalf("Listen after Close: %v", err)
	}
}

// acceptEcho echoes every connection l accepts until it fails.
func acceptEcho(l net.Listener) <-chan error {
	done := make(chan error, 1)
	go func() {
		var wg sync.WaitGroup
		defer wg.Wait()
		for {
			c, err := l.Accept()
			if err != nil {
				done <- err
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
	return done
}

func TestListenTCP(t *testing.T) {
	for _, bound := range []bool{false, true} {
		name := "requested-addr"
		if bound {
			name = "bound-addr"
		}
		t.Run(name, func(t *testing.T) {
			_, c, _ := forwardingServer(t, testserver.Config{ReportBoundAddr: bound})
			l, err := c.Listen(ctxT(t), "tcp", "localhost:0")
			if err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(l.Addr().String())
			if port == "0" || l.Addr().Network() != "tcp" {
				t.Fatalf("Addr = %v", l.Addr())
			}
			done := acceptEcho(l)

			// The test server listens on 127.0.0.1 for any requested host.
			for i := range 3 {
				conn, err := net.Dial("tcp", "127.0.0.1:"+port)
				if err != nil {
					t.Fatal(err)
				}
				roundTrip(t, conn, strings.Repeat("r", 1+i*70000))
				conn.Close()
			}

			if err := l.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if err := <-done; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Accept after Close = %v", err)
			}
			// cancel-tcpip-forward: the server stopped listening.
			if conn, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
				conn.Close()
				t.Fatal("the server still listens after Close")
			}
			if err := l.Close(); err != nil {
				t.Fatalf("second Close: %v", err)
			}
		})
	}
}

func TestListenUnixAndClientClose(t *testing.T) {
	_, c, _ := forwardingServer(t, testserver.Config{})
	path := filepath.Join(t.TempDir(), "remote.sock")
	l, err := c.Listen(ctxT(t), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if l.Addr().String() != path {
		t.Fatalf("Addr = %v", l.Addr())
	}
	done := acceptEcho(l)
	if unixEOF {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, conn, "via unix")
		conn.Close()

		// Both kinds through the same connection: DialContext reaches the
		// remote socket, which forwards back to us.
		rc, err := c.DialContext(ctxT(t), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, rc, "loop")
		rc.Close()
	}

	c.Close()
	if err := <-done; !errors.Is(err, ssh.ErrClosed) {
		t.Fatalf("Accept after client Close = %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("listener Close after client Close: %v", err)
	}
}

func TestListenLimitsAndBacklog(t *testing.T) {
	cfg := testserver.Config{Password: "pw", AllowTCPForwarding: true}
	s := testserver.Start(t, cfg)
	c := dialOK(t, s, ssh.WithAuth(auth.Password("pw")), ssh.WithLimits(ssh.Limits{MaxChannels: 2}))
	l, err := c.Listen(ctxT(t), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port

	// Nobody calls Accept: two connections take the channel slots and wait
	// in the backlog, the third is refused at once.
	var conns []net.Conn
	for range 3 {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns = append(conns, conn)
	}
	// Which one is refused depends on arrival order: exactly one sees EOF.
	results := make(chan error, len(conns))
	for _, conn := range conns {
		go func() {
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err := conn.Read(make([]byte, 1))
			results <- err
		}()
	}
	refused := 0
	for range conns {
		if err := <-results; err == io.EOF {
			refused++
		} else if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read: %v", err)
		}
	}
	if refused != 1 {
		t.Fatalf("%d connections refused, want 1", refused)
	}

	// The connection itself is not stalled: sessions still open, once
	// a slot is free.
	a, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if got := run(t, c, "echo alive"); got != "alive" {
		t.Fatalf("run = %q", got)
	}
}

func TestListenContextAndErrors(t *testing.T) {
	_, c, _ := forwardingServer(t, testserver.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Listen(ctx, "tcp", "127.0.0.1:0"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx: %v", err)
	}
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	if _, err := c.Listen(ctxT(t), "tcp", busy.Addr().String()); err == nil {
		t.Fatal("port in use: want an error")
	}
	for _, bad := range [][2]string{{"udp", "x:1"}, {"tcp", "noport"}} {
		if _, err := c.Listen(ctxT(t), bad[0], bad[1]); err == nil {
			t.Errorf("Listen(%q, %q): want an error", bad[0], bad[1])
		}
	}
	// Still usable.
	l, err := c.Listen(ctxT(t), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

// TestListenAbandoned: a reply that arrives after the caller gave up does
// not leave the server listening.
func TestListenAbandoned(t *testing.T) {
	_, c, _ := forwardingServer(t, testserver.Config{ForwardReplyDelay: 300 * time.Millisecond})
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := free.Addr().String()
	free.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Listen(ctx, "tcp", addr); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Listen = %v, want the deadline", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		time.Sleep(100 * time.Millisecond)
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			break // cancelled on the server
		}
		conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("the abandoned listener is still open on the server")
		}
	}
}
