package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

// ListenBacklog is how many incoming forwarded connections a remote
// listener holds while waiting for Accept; more are refused.
const ListenBacklog = 128

// forwards routes forwarded-tcpip and forwarded-streamlocal channels to the
// listeners that requested them. The router never blocks: a connection
// nobody waits for is refused instead of stalling the whole SSH connection.
type forwards struct {
	once     sync.Once
	mu       sync.Mutex
	list     []*remoteListener
	inflight int       // Listen requests awaiting the server's reply
	limbo    []pending // connections that may belong to an in-flight Listen
}

type pending struct {
	nc      xssh.NewChannel
	network string
	host    string
	port    uint32
	path    string
	raddr   net.Addr
}

type remoteListener struct {
	c       *Client
	network string // "tcp" or "unix"
	host    string // tcp: the address as requested
	port    uint32 // tcp: the bound port
	path    string // unix: the socket path
	laddr   net.Addr

	queue chan accepted
	done  chan struct{}
	once  sync.Once
	err   error
}

type accepted struct {
	nc      xssh.NewChannel
	raddr   net.Addr
	release func()
}

// Listen asks the server to listen on address and forward the connections
// it accepts to this client: network "tcp" (tcpip-forward, the -R
// primitive; "tcp4" and "tcp6" are the same) or "unix", a socket path on
// the server (streamlocal-forward@openssh.com, OpenSSH only).
//
// For "tcp", host "" means all interfaces and "localhost" the loopback
// interfaces; the server's configuration (OpenSSH GatewayPorts) has the
// final word. Port 0 lets the server choose; Addr reports the port it
// chose. A refusal (port in use, forwarding disabled) is an error.
//
// Accepted connections count towards Limits.MaxChannels. Connections that
// arrive while ListenBacklog of them already wait for Accept, or when no
// channel slot is free, are refused, so a slow Accept never stalls the
// rest of the SSH connection. Close cancels the forwarding on the server;
// closing the client closes its listeners.
func (c *Client) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	l := &remoteListener{c: c, queue: make(chan accepted, ListenBacklog), done: make(chan struct{})}
	var (
		name    string
		payload []byte
	)
	switch network {
	case "tcp", "tcp4", "tcp6":
		host, port, err := splitPort(address)
		if err != nil {
			return nil, fmt.Errorf("ssh: listen %s: %w", address, err)
		}
		l.network, l.host, l.port = "tcp", host, port
		name = "tcpip-forward"
		payload = xssh.Marshal(struct {
			Host string
			Port uint32
		}{host, port})
	case "unix":
		l.network, l.path = "unix", address
		l.laddr = &net.UnixAddr{Name: address, Net: "unix"}
		name = "streamlocal-forward@openssh.com"
		payload = xssh.Marshal(struct{ Path string }{address})
	default:
		return nil, fmt.Errorf("ssh: listen: unsupported network %q", network)
	}
	if c.isClosed() {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.fwd.once.Do(func() { c.routeForwards() })

	type result struct {
		l   *remoteListener
		err error
	}
	res := make(chan result) // unbuffered: a late reply must see abandoned
	abandoned := make(chan struct{})
	c.fwd.mu.Lock()
	c.fwd.inflight++
	c.fwd.mu.Unlock()
	go func() {
		ok, reply, err := c.x.SendRequest(name, true, payload)
		if err != nil && c.lost(err) {
			err = ErrClosed
		}
		if err == nil && !ok {
			err = fmt.Errorf("ssh: listen %s %s: refused by the server", network, address)
		}
		if err == nil && l.network == "tcp" && l.port == 0 {
			var p struct{ Port uint32 }
			if uerr := xssh.Unmarshal(reply, &p); uerr != nil || p.Port == 0 || p.Port > 65535 {
				err = fmt.Errorf("ssh: listen %s: the server did not report the port", address)
				_ = l.cancel() // the server listens on a port we do not know
			} else {
				l.port = p.Port
			}
		}
		if err == nil && l.network == "tcp" {
			l.laddr = tcpAddr(l.host, int(l.port))
		}
		c.fwd.settle(c, l, err == nil)
		select {
		case res <- result{l, err}:
		case <-abandoned:
			if err == nil {
				_ = l.Close()
			}
		}
	}()
	select {
	case r := <-res:
		return r.l, r.err
	case <-ctx.Done():
		close(abandoned)
		// The reply may have arrived at the same moment.
		select {
		case r := <-res:
			if r.err == nil {
				_ = r.l.Close()
			}
		default:
		}
		return nil, ctx.Err()
	}
}

// routeForwards starts the goroutines that route incoming forwarded
// connections. They end when the connection closes.
func (c *Client) routeForwards() {
	for _, kind := range []string{"forwarded-tcpip", "forwarded-streamlocal@openssh.com"} {
		in := c.x.HandleChannelOpen(kind)
		if in == nil {
			continue
		}
		go func() {
			for nc := range in {
				c.fwd.route(c, nc)
			}
		}()
	}
}

// route hands nc to its listener, or refuses it.
func (f *forwards) route(c *Client, nc xssh.NewChannel) {
	p := pending{nc: nc}
	switch nc.ChannelType() {
	case "forwarded-tcpip":
		// RFC 4254 §7.2: the address that was connected (as requested in
		// tcpip-forward) and the originator's address.
		var m struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if xssh.Unmarshal(nc.ExtraData(), &m) != nil {
			_ = nc.Reject(xssh.ConnectionFailed, "malformed forwarded-tcpip")
			return
		}
		p.network, p.host, p.port = "tcp", m.Host, m.Port
		p.raddr = tcpAddr(m.OriginHost, int(m.OriginPort))
	default: // forwarded-streamlocal@openssh.com
		var m struct {
			Path      string
			Reserved0 string
		}
		if xssh.Unmarshal(nc.ExtraData(), &m) != nil {
			_ = nc.Reject(xssh.ConnectionFailed, "malformed forwarded-streamlocal")
			return
		}
		p.network, p.path = "unix", m.Path
		p.raddr = &net.UnixAddr{Name: "@", Net: "unix"}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if l := f.match(p); l != nil {
		l.offer(p)
		return
	}
	if f.inflight > 0 {
		// The server may open a channel before we have seen its reply to
		// the listen request: decide when the reply arrives.
		f.limbo = append(f.limbo, p)
		return
	}
	// RFC 4254 §7.2: spurious connections MUST be refused.
	_ = nc.Reject(xssh.Prohibited, "no forwarding for this address")
}

// match finds the listener for p. Servers differ in the address they
// report (as requested, or as bound), so a TCP connection with an unknown
// address goes to the only listener on its port.
func (f *forwards) match(p pending) *remoteListener {
	var byPort *remoteListener
	n := 0
	for _, l := range f.list {
		if l.network != p.network {
			continue
		}
		if p.network == "unix" {
			if l.path == p.path {
				return l
			}
			continue
		}
		if l.port != p.port {
			continue
		}
		if l.host == p.host {
			return l
		}
		byPort = l
		n++
	}
	if n == 1 {
		return byPort
	}
	return nil
}

// settle records the end of a Listen request and decides the connections
// that waited for it.
func (f *forwards) settle(c *Client, l *remoteListener, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ok {
		f.list = append(f.list, l)
	}
	f.inflight--
	rest := f.limbo[:0]
	for _, p := range f.limbo {
		if m := f.match(p); m != nil {
			m.offer(p)
		} else if f.inflight > 0 {
			rest = append(rest, p)
		} else {
			_ = p.nc.Reject(xssh.Prohibited, "no forwarding for this address")
		}
	}
	clear(f.limbo[len(rest):])
	f.limbo = rest
}

// offer queues p for Accept or refuses it. Called with forwards.mu held.
func (l *remoteListener) offer(p pending) {
	release, ok := l.c.tryAcquire()
	if !ok {
		_ = p.nc.Reject(xssh.ResourceShortage, "too many channels")
		return
	}
	select {
	case l.queue <- accepted{nc: p.nc, raddr: p.raddr, release: release}:
	default:
		release()
		_ = p.nc.Reject(xssh.ResourceShortage, "too many connections waiting")
	}
}

// Accept waits for the next forwarded connection. It returns net.ErrClosed
// after Close and ErrClosed when the SSH connection has ended.
func (l *remoteListener) Accept() (net.Conn, error) {
	for {
		select {
		case a := <-l.queue:
			ch, reqs, err := a.nc.Accept()
			if err != nil {
				a.release()
				if l.c.lost(err) {
					return nil, ErrClosed
				}
				continue // the peer gave up on this one
			}
			go xssh.DiscardRequests(reqs)
			return newChannelConn(ch, l.laddr, a.raddr, a.release), nil
		case <-l.done:
			return nil, net.ErrClosed
		case <-l.c.done:
			return nil, ErrClosed
		}
	}
}

// Close stops accepting, refuses queued connections and cancels the
// forwarding on the server. Connections already accepted stay open.
func (l *remoteListener) Close() error {
	l.once.Do(func() {
		f := &l.c.fwd
		f.mu.Lock()
		for i, e := range f.list {
			if e == l {
				f.list = append(f.list[:i], f.list[i+1:]...)
				break
			}
		}
		close(l.done)
		f.mu.Unlock()
		for {
			select {
			case a := <-l.queue:
				a.release()
				_ = a.nc.Reject(xssh.Prohibited, "listener closed")
				continue
			default:
			}
			break
		}
		if !l.c.isClosed() {
			l.err = l.cancel()
		}
	})
	return l.err
}

// cancel asks the server to stop listening.
func (l *remoteListener) cancel() error {
	if l.network == "unix" {
		return l.cancelRequest("cancel-streamlocal-forward@openssh.com", xssh.Marshal(struct{ Path string }{l.path}))
	}
	msg := func(port uint32) []byte {
		return xssh.Marshal(struct {
			Host string
			Port uint32
		}{l.host, port})
	}
	// Dropbear (2025.88) refuses every cancel-tcpip-forward: its
	// listener stays until the connection ends, refusing connections
	// since this side no longer routes them.
	return l.cancelRequest("cancel-tcpip-forward", msg(l.port))
}

var errRefused = errors.New("refused by the server")

func (l *remoteListener) cancelRequest(name string, payload []byte) error {
	ok, _, err := l.c.x.SendRequest(name, true, payload)
	if err != nil {
		if l.c.lost(err) {
			return nil // the forwarding ended with the connection
		}
		return fmt.Errorf("ssh: %s: %w", name, err)
	}
	if !ok {
		return fmt.Errorf("ssh: %s: %w", name, errRefused)
	}
	return nil
}

// Addr is the address the server listens on: a *net.TCPAddr when it was
// given as an IP address or empty, a host:port net.Addr for host names,
// a *net.UnixAddr for sockets.
func (l *remoteListener) Addr() net.Addr { return l.laddr }

// tryAcquire takes a channel slot without waiting.
func (c *Client) tryAcquire() (release func(), ok bool) {
	if c.sem == nil {
		return func() {}, true
	}
	select {
	case c.sem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-c.sem }) }, true
	default:
		return nil, false
	}
}
