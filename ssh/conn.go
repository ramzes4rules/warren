package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

// ChannelRejection is the reason a peer gave for refusing to open a
// channel (RFC 4254 §5.1).
type ChannelRejection uint32

// Reason codes of RFC 4254 §5.1.
const (
	Prohibited         ChannelRejection = 1 // administratively prohibited
	ConnectionFailed   ChannelRejection = 2 // e.g. the target refused the connection
	UnknownChannelType ChannelRejection = 3 // the server does not know the channel type
	ResourceShortage   ChannelRejection = 4 // e.g. too many channels or forwards
)

func (r ChannelRejection) String() string {
	switch r {
	case Prohibited:
		return "administratively prohibited"
	case ConnectionFailed:
		return "connect failed"
	case UnknownChannelType:
		return "unknown channel type"
	case ResourceShortage:
		return "resource shortage"
	}
	return "reason " + strconv.FormatUint(uint64(r), 10)
}

// ChannelOpenError: the server refused to open a channel, for example a
// forwarded connection to a target it cannot reach or may not reach.
type ChannelOpenError struct {
	Reason  ChannelRejection
	Message string // from the server, may be empty
}

func (e *ChannelOpenError) Error() string {
	if e.Message == "" {
		return "ssh: channel open refused: " + e.Reason.String()
	}
	return fmt.Sprintf("ssh: channel open refused: %s: %s", e.Reason, e.Message)
}

// openError converts the protocol layer's rejection.
func openError(err error) error {
	var oe *xssh.OpenChannelError
	if errors.As(err, &oe) {
		return &ChannelOpenError{Reason: ChannelRejection(oe.Reason), Message: oe.Message}
	}
	return err
}

// openChannel opens a channel of type kind, bounded by ctx. A channel that
// opens after ctx ended is closed.
func (c *Client) openChannel(ctx context.Context, kind string, payload []byte) (xssh.Channel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		ch  xssh.Channel
		err error
	}
	done := make(chan result, 1)
	go func() {
		ch, reqs, err := c.x.OpenChannel(kind, payload)
		if err == nil {
			go xssh.DiscardRequests(reqs)
		}
		done <- result{ch, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			if c.lost(r.err) {
				return nil, ErrClosed
			}
			return nil, openError(r.err)
		}
		return r.ch, nil
	case <-ctx.Done():
		go func() {
			if r := <-done; r.err == nil {
				_ = r.ch.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// channelConn is a forwarding channel as a net.Conn. Deadlines are not
// supported: SSH channels cannot interrupt a blocked read.
type channelConn struct {
	ch           xssh.Channel
	laddr, raddr net.Addr
	release      func()
}

func newChannelConn(ch xssh.Channel, laddr, raddr net.Addr, release func()) *channelConn {
	// Forwarding channels carry no extended data; drain it so that a
	// misbehaving peer cannot fill the window with it.
	go func() { _, _ = io.Copy(io.Discard, ch.Stderr()) }()
	return &channelConn{ch: ch, laddr: laddr, raddr: raddr, release: release}
}

func (c *channelConn) Read(p []byte) (int, error)  { return c.ch.Read(p) }
func (c *channelConn) Write(p []byte) (int, error) { return c.ch.Write(p) }

// CloseWrite sends EOF to the peer and keeps reading (TCP half-close).
func (c *channelConn) CloseWrite() error { return c.ch.CloseWrite() }

func (c *channelConn) Close() error {
	err := c.ch.Close()
	if c.release != nil {
		c.release()
	}
	if errors.Is(err, io.EOF) {
		err = nil // already closed by the peer
	}
	return err
}

func (c *channelConn) LocalAddr() net.Addr  { return c.laddr }
func (c *channelConn) RemoteAddr() net.Addr { return c.raddr }

var errDeadline = errors.New("ssh: deadlines are not supported on forwarded connections")

func (c *channelConn) SetDeadline(time.Time) error      { return errDeadline }
func (c *channelConn) SetReadDeadline(time.Time) error  { return errDeadline }
func (c *channelConn) SetWriteDeadline(time.Time) error { return errDeadline }

// addr is a net.Addr for addresses that are not IP addresses (host names
// as given to the server).
type addr struct{ network, address string }

func (a addr) Network() string { return a.network }
func (a addr) String() string  { return a.address }

// tcpAddr returns a *net.TCPAddr when host is an IP address (or empty) and
// a host:port addr otherwise.
func tcpAddr(host string, port int) net.Addr {
	if host == "" {
		return &net.TCPAddr{Port: port}
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.TCPAddr{IP: ip, Port: port}
	}
	return addr{"tcp", net.JoinHostPort(host, strconv.Itoa(port))}
}

// splitPort splits host:port with a numeric port.
func splitPort(hostport string) (string, uint32, error) {
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q", p)
	}
	return host, uint32(port), nil
}

// DialContext opens a connection from the server to addr: network "tcp"
// (also "tcp4", "tcp6"; direct-tcpip, the -L primitive) or "unix", a socket
// path on the server (direct-streamlocal@openssh.com, OpenSSH only). The
// host name is resolved by the server.
//
// A refusal by the server is a *ChannelOpenError. Like every forwarded
// connection, the returned conn does not support deadlines; its CloseWrite
// half-closes it.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var (
		kind         string
		payload      []byte
		laddr, raddr net.Addr
	)
	switch network {
	case "tcp", "tcp4", "tcp6":
		host, port, err := splitPort(address)
		if err != nil {
			return nil, fmt.Errorf("ssh: dial %s: %w", address, err)
		}
		kind = "direct-tcpip"
		// RFC 4254 §7.2: the originator address is informational.
		payload = xssh.Marshal(struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}{host, port, "127.0.0.1", 0})
		laddr, raddr = &net.TCPAddr{IP: net.IPv4zero}, tcpAddr(host, int(port))
	case "unix":
		kind = "direct-streamlocal@openssh.com"
		payload = xssh.Marshal(struct {
			Path      string
			Reserved0 string
			Reserved1 uint32
		}{Path: address})
		laddr, raddr = &net.UnixAddr{Name: "@", Net: "unix"}, &net.UnixAddr{Name: address, Net: "unix"}
	default:
		return nil, fmt.Errorf("ssh: dial: unsupported network %q", network)
	}

	release, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	ch, err := c.openChannel(ctx, kind, payload)
	if err != nil {
		release()
		if errors.Is(err, ErrClosed) || ctx.Err() != nil {
			return nil, err
		}
		return nil, fmt.Errorf("ssh: dial %s via %s: %w", address, c.info.Addr, err)
	}
	return newChannelConn(ch, laddr, raddr, release), nil
}
