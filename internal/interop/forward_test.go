package interop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/forward"
	"github.com/ramzes4rules/warren/ssh/observe"
	"github.com/ramzes4rules/warren/ssh/pool"
)

// dialTarget connects to tg with the profile it needs.
func dialTarget(t *testing.T, tg target) *ssh.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	opts := []ssh.Option{ssh.WithUser(tg.User), ssh.WithHostKeys(knownHosts(t)), ssh.WithAuth(auth.Password(tg.Password))}
	switch {
	case fipsMode():
		opts = append(opts, ssh.WithAlgorithms(algo.FIPS()))
	case tg.Profile == "compat":
		opts = append(opts, ssh.WithAlgorithms(algo.Compat()))
	}
	c, err := ssh.Dial(ctx, tg.Addr, opts...)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// localEcho is the final target of every forward test: an echo server on
// this machine, reached through the server and back.
func localEcho(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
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

func echoCheck(t *testing.T, c net.Conn, msg string) error {
	t.Helper()
	defer c.Close()
	if _, err := io.WriteString(c, msg); err != nil {
		return err
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		return err
	}
	got, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if string(got) != msg {
		return fmt.Errorf("echo: got %d bytes, want %d", len(got), len(msg))
	}
	return nil
}

func roundTrip(t *testing.T, network, addr, msg string) {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoCheck(t, c, msg); err != nil {
		t.Fatal(err)
	}
}

// TestInteropForward runs every kind of forward against the servers. The
// path of each test connection: this machine -> SSH (direct-tcpip) ->
// server -> its remote-forward listener -> SSH (forwarded-tcpip) -> this
// machine's echo server. That needs nothing installed on the servers.
func TestInteropForward(t *testing.T) {
	for _, tg := range loadTargets(t) {
		if tg.Forward == "" {
			continue
		}
		t.Run(tg.Name, func(t *testing.T) {
			if fipsMode() && tg.Profile == "compat" {
				t.Skip("legacy algorithms are not available in FIPS mode")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			c := dialTarget(t, tg)
			echo := localEcho(t)

			// -R with a server-chosen port, by host name and by address.
			var remotePort string
			for _, host := range []string{"localhost", "127.0.0.1"} {
				r, err := forward.Remote(ctx, c, forward.TCP(host+":0"), forward.TCP(echo.Addr().String()))
				if err != nil {
					t.Fatalf("remote %s: %v", host, err)
				}
				defer r.Close()
				_, remotePort, _ = net.SplitHostPort(r.Addr().String())
				if remotePort == "0" {
					t.Fatalf("remote Addr = %v", r.Addr())
				}
				t.Logf("remote forward on %s", r.Addr())
			}
			serverSide := net.JoinHostPort("127.0.0.1", remotePort)

			// -L to the remote forward: a large transfer, half-close.
			l, err := forward.Local(ctx, c, forward.TCP("127.0.0.1:0"), forward.TCP(serverSide))
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			big := strings.Repeat("0123456789abcdef", 1<<16) // 1 MiB
			roundTrip(t, "tcp", l.Addr().String(), big)

			// Many short connections at once.
			n, par := 300, 16
			if tg.Name == "legacy" {
				n = 50 // slow CBC/SHA-1 container
			}
			var (
				wg   sync.WaitGroup
				fail atomic.Int64
				sem  = make(chan struct{}, par)
			)
			start := time.Now()
			for i := range n {
				wg.Add(1)
				sem <- struct{}{}
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					conn, err := net.Dial("tcp", l.Addr().String())
					if err == nil {
						err = echoCheck(t, conn, fmt.Sprint("short ", i))
					}
					if err != nil && fail.Add(1) == 1 {
						t.Errorf("short connection: %v", err)
					}
				}()
			}
			wg.Wait()
			t.Logf("%d short connections in %v, %d failed", n, time.Since(start), fail.Load())

			// -D: an independent SOCKS5 client, by IP and by name (the
			// server resolves it).
			// Each connection's outcome goes to the log: where data stops if
			// an echo comes back short.
			logEvents := forward.WithObserver(observe.ObserverFunc(func(_ context.Context, e observe.Event) {
				if ce, ok := e.(observe.ForwardConnEvent); ok && ce.Closed {
					t.Logf("SOCKS connection to %s: out %d, in %d bytes, %v, err %v", ce.Target, ce.BytesOut, ce.BytesIn, ce.Duration, ce.Err)
				}
			}))
			d, err := forward.Dynamic(ctx, c, forward.TCP("127.0.0.1:0"), logEvents)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			socks, _ := proxy.SOCKS5("tcp", d.Addr().String(), nil, proxy.Direct)
			// Win32-OpenSSH (seen with 9.5) confirms direct-tcpip before it
			// connects, then closes the channel if the connect fails; it
			// resolves "localhost" to ::1 first, where the target does not
			// listen. So by name, and to a closed port, it gives an open
			// channel and EOF instead of a refusal.
			win32 := strings.Contains(c.Info().ServerVersion, "_for_Windows")
			for _, host := range []string{"127.0.0.1", "localhost"} {
				if host == "localhost" && win32 {
					t.Log("SOCKS by name skipped: Win32-OpenSSH reports a failed connect as EOF")
					continue
				}
				conn, err := socks.Dial("tcp", net.JoinHostPort(host, remotePort))
				if err != nil {
					t.Fatalf("SOCKS %s: %v", host, err)
				}
				if err := echoCheck(t, conn, "socks "+host); err != nil {
					t.Fatal(err)
				}
			}

			// A refused target is a typed error (Win32-OpenSSH: EOF).
			conn, err := c.DialContext(ctx, "tcp", "127.0.0.1:1")
			var oe *ssh.ChannelOpenError
			switch {
			case win32 && err == nil:
				if n, rerr := conn.Read(make([]byte, 1)); n != 0 || rerr == nil {
					t.Errorf("Win32-OpenSSH, closed port: read %d, %v; want EOF", n, rerr)
				}
				conn.Close()
			case !errors.As(err, &oe) || oe.Reason != ssh.ConnectionFailed:
				t.Errorf("dial a closed port: %v", err)
			}

			// cancel-tcpip-forward: after Close the server releases the
			// port and the same port can be requested again.
			fixed, err := forward.Remote(ctx, c, forward.TCP(serverSide), forward.TCP(echo.Addr().String()))
			if err == nil {
				fixed.Close()
				// Windows lets a second socket bind the same port.
				if !win32 {
					t.Fatal("listening twice on the same server port: want a refusal")
				}
			}
			rl, err := c.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port2 := rl.Addr().(*net.TCPAddr).Port
			err = rl.Close()
			if strings.Contains(strings.ToLower(c.Info().ServerVersion), "dropbear") {
				// Dropbear (2025.88) refuses every cancel-tcpip-forward: the port stays
				// bound until the connection ends.
				if err == nil {
					t.Error("Dropbear accepted cancel-tcpip-forward: update this test and the ssh/forward docs")
				}
			} else {
				if err != nil {
					t.Fatalf("cancel-tcpip-forward: %v", err)
				}
				r3, err := c.Listen(ctx, "tcp", fmt.Sprint("127.0.0.1:", port2))
				if err != nil {
					t.Fatalf("re-listen after cancel: %v", err)
				}
				r3.Close()
			}

			if tg.Forward != "openssh" {
				// Unix sockets are an OpenSSH extension: a clear refusal.
				_, err := c.Listen(ctx, "unix", "/tmp/warren.sock")
				if err == nil {
					t.Error("streamlocal-forward: want a refusal")
				}
				return
			}

			// Unix sockets on the server, both directions.
			sock := "/tmp/warren-" + randHex() + ".sock"
			ru, err := forward.Remote(ctx, c, forward.Unix(sock), forward.TCP(echo.Addr().String()))
			if err != nil {
				t.Fatalf("remote unix: %v", err)
			}
			defer ru.Close()
			lu, err := forward.Local(ctx, c, forward.TCP("127.0.0.1:0"), forward.Unix(sock))
			if err != nil {
				t.Fatal(err)
			}
			defer lu.Close()
			roundTrip(t, "tcp", lu.Addr().String(), big)
		})
	}
}

func randHex() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// TestInteropForwardReconnect: a remote forward over a pool.Conn comes back
// on the same server port after the connection drops; the server must
// first release the old listener.
func TestInteropForwardReconnect(t *testing.T) {
	for _, tg := range loadTargets(t) {
		if tg.Forward == "" || tg.Profile == "compat" {
			continue
		}
		t.Run(tg.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			p := pool.New(func(ctx context.Context) (*ssh.Client, error) {
				opts := []ssh.Option{ssh.WithUser(tg.User), ssh.WithHostKeys(knownHosts(t)), ssh.WithAuth(auth.Password(tg.Password))}
				if fipsMode() {
					opts = append(opts, ssh.WithAlgorithms(algo.FIPS()))
				}
				return ssh.Dial(ctx, tg.Addr, opts...)
			}, pool.WithBackoff(50*time.Millisecond, time.Second))
			defer p.Close()
			echo := localEcho(t)

			// A port the server is free to use: ask for one, then give it
			// back by dropping the connection.
			first, err := p.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := first.Addr().(*net.TCPAddr).Port
			cl, _ := p.Client(ctx)
			cl.Close()

			r, err := forward.Remote(ctx, p, forward.TCP(fmt.Sprint("127.0.0.1:", port)), forward.TCP(echo.Addr().String()),
				forward.WithRelistenBackoff(50*time.Millisecond, time.Second))
			for i := 0; err != nil && i < 50; i++ { // the server may still hold the port
				time.Sleep(100 * time.Millisecond)
				r, err = forward.Remote(ctx, p, forward.TCP(fmt.Sprint("127.0.0.1:", port)), forward.TCP(echo.Addr().String()),
					forward.WithRelistenBackoff(50*time.Millisecond, time.Second))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			l, err := forward.Local(ctx, p, forward.TCP("127.0.0.1:0"), forward.TCP(fmt.Sprint("127.0.0.1:", port)))
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()

			for round := range 3 {
				deadline := time.Now().Add(30 * time.Second)
				for {
					conn, err := net.Dial("tcp", l.Addr().String())
					if err == nil {
						err = echoCheck(t, conn, fmt.Sprint("round ", round))
					}
					if err == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("round %d: %v", round, err)
					}
					time.Sleep(100 * time.Millisecond)
				}
				cl, err := p.Client(ctx)
				if err != nil {
					t.Fatal(err)
				}
				cl.Close() // drop: both forwards must recover
			}
		})
	}
}
