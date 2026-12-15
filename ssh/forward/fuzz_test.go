package forward

import (
	"bytes"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
)

// FuzzParseSpec: -L/-R/-D specifications from users and ssh_config.
func FuzzParseSpec(f *testing.F) {
	for _, s := range []string{
		"8080:localhost:80", "127.0.0.1:8080:db:5432", "[::1]:80:[fe80::1]:22",
		"/tmp/s:host:22", "8080:/var/run/x.sock", "*:1080", "1080", "localhost 8080 db 80",
		"[]:1:2:3", "::::", "65536:h:1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		check := func(e Endpoint) {
			if e.IsZero() {
				t.Fatalf("%q: zero endpoint without error", spec)
			}
			_ = e.String()
		}
		if l, tg, err := ParseLocal(spec); err == nil {
			check(l)
			check(tg)
		}
		if l, tg, err := ParseRemote(spec); err == nil {
			check(l)
			if !tg.IsZero() {
				check(tg)
			}
		}
		if l, err := ParseDynamic(spec); err == nil {
			check(l)
		}
	})
}

type socksConn struct {
	in  io.Reader
	out bytes.Buffer
}

func (c *socksConn) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *socksConn) Write(p []byte) (int, error) { return c.out.Write(p) }

// FuzzSOCKS: the SOCKS5 greeting and request come from any local program
// that can reach the listener.
func FuzzSOCKS(f *testing.F) {
	f.Add([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{5, 1, 0, 5, 1, 0, 3, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 1, 187})
	f.Add(append([]byte{5, 1, 0, 5, 1, 0, 4}, append(make([]byte, 16), 0, 22)...))
	f.Add([]byte{4, 1, 0, 80, 127, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		c := &socksConn{in: bytes.NewReader(in)}
		addr, err := socksRequest(c)
		if err != nil {
			_ = socksCode(err)
			return
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || strings.ContainsAny(host, "\x00/") {
			t.Fatalf("accepted %q", addr)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
			t.Fatalf("port %q", port)
		}
	})
}
