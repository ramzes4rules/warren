package ssh

import (
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	xagent "github.com/ramzes4rules/warren/internal/xssh/agent"
	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/keys"
	"github.com/ramzes4rules/warren/ssh/observe"
)

// Client is an authenticated SSH connection. It is safe for concurrent use.
type Client struct {
	x     *xssh.Client
	info  ConnInfo
	o     *options
	jumps []*Client // jump host clients this connection runs through

	sem chan struct{} // channel slots when Limits.MaxChannels > 0
	fwd forwards      // remote listeners (Listen)

	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	reason    error // why the connection ended, if not by Close
	done      chan struct{}
}

// ConnInfo describes an established connection.
type ConnInfo struct {
	Addr          string   // address as dialled, host:port
	RemoteAddr    net.Addr // address actually connected to
	User          string
	ServerVersion string
	ClientVersion string
	SessionID     []byte
	Profile       string
	KeyExchange   string
	HostKeyAlgo   string
	CipherOut     string // client to server
	CipherIn      string // server to client
	MACOut        string // empty for AEAD ciphers
	MACIn         string
	HostKey       keys.PublicKey
	// Legacy lists negotiated algorithms that only the compat profile allows.
	Legacy []string
}

// Dial connects to addr ("host" or "host:port", port 22 by default), runs
// the key exchange, verifies the host key and authenticates.
//
// ctx bounds the whole setup; cancelling it later has no effect on the
// returned client, whose lifetime ends with Close.
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error) {
	o, err := buildOptions(opts)
	if err != nil {
		return nil, err
	}
	if err := o.fill(); err != nil {
		return nil, err
	}
	return dial(ctx, withPort(addr), o)
}

// NewClient runs SSH over an established connection (a proxy, a tunnel,
// net.Pipe in tests). The client owns conn and closes it. Jump options are
// not allowed here.
func NewClient(ctx context.Context, conn net.Conn, addr string, opts ...Option) (*Client, error) {
	o, err := buildOptions(opts)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if len(o.jumps) > 0 {
		_ = conn.Close()
		return nil, errors.New("ssh: NewClient: WithJump is not allowed on an existing connection")
	}
	if err := o.fill(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return handshake(ctx, conn, withPort(addr), o)
}

func withPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), "22")
}

func dial(ctx context.Context, addr string, o *options) (*Client, error) {
	if len(o.jumps) == 0 {
		conn, err := o.dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("ssh: dial %s: %w", addr, err)
		}
		return handshake(ctx, conn, addr, o)
	}

	// Jump chain: hop 0 directly, each next hop through the previous one.
	var (
		chain []*Client
		prev  *Client
	)
	fail := func(err error) (*Client, error) {
		for i := len(chain) - 1; i >= 0; i-- {
			_ = chain[i].Close()
		}
		return nil, err
	}
	for _, hop := range o.jumps {
		ho, err := o.inherit(hop.Options)
		if err == nil {
			err = ho.fill()
		}
		if err != nil {
			return fail(err)
		}
		hopAddr := withPort(hop.Addr)
		var c *Client
		if prev == nil {
			c, err = dial(ctx, hopAddr, ho)
		} else {
			var conn net.Conn
			conn, err = prev.DialContext(ctx, "tcp", hopAddr)
			if err == nil {
				c, err = handshake(ctx, conn, hopAddr, ho)
			}
		}
		if err != nil {
			return fail(fmt.Errorf("ssh: jump host %s: %w", hopAddr, err))
		}
		chain = append(chain, c)
		prev = c
	}
	conn, err := prev.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail(fmt.Errorf("ssh: dial %s via %s: %w", addr, prev.info.Addr, err))
	}
	c, err := handshake(ctx, conn, addr, o)
	if err != nil {
		return fail(err)
	}
	c.jumps = chain
	return c, nil
}

// handshake runs key exchange and authentication on conn under ctx.
func handshake(ctx context.Context, conn net.Conn, addr string, o *options) (*Client, error) {
	start := time.Now()
	if fips140.Enabled() && o.profile.Name() != algo.NameFIPS {
		_ = conn.Close()
		return nil, ErrFIPSProfile
	}

	host, _, _ := net.SplitHostPort(addr)
	profile := o.profile
	if h, ok := o.verifier.(hostkey.AlgorithmHinter); ok {
		profile = profile.PreferHostKeys(h.HostKeyAlgorithms(addr)...)
	}

	// Authentication methods are built per connection so that callbacks see
	// this connection's context.
	env := &bridge.AuthEnv{Ctx: ctx, User: o.user, Host: host}
	var methods []xssh.AuthMethod
	for _, m := range o.auth {
		_, build := bridge.MethodBuild(m)
		ms, err := build(env)
		if err != nil {
			_ = conn.Close()
			return nil, &AuthError{User: o.user, Err: err}
		}
		methods = append(methods, ms...)
	}

	var (
		hostKey      keys.PublicKey
		hostKeyErr   error
		hostKeyOK    bool
		authStarted  bool
		tried, allow []string
	)
	cfg := &xssh.ClientConfig{
		Config: xssh.Config{
			KeyExchanges: profile.KeyExchanges(),
			Ciphers:      profile.Ciphers(),
			MACs:         profile.MACs(),
		},
		User:              o.user,
		Auth:              methods,
		HostKeyAlgorithms: profile.HostKeys(),
		ClientVersion:     o.clientVersion,
		HostKeyCallback: func(_ string, remote net.Addr, k xssh.PublicKey) error {
			hostKey = bridge.PublicKeyFromX(k).(keys.PublicKey)
			err := o.verifier.Verify(ctx, addr, remote, hostKey)
			o.observer.Observe(ctx, observe.HostKeyEvent{
				Host: addr, KeyType: hostKey.Type(), Fingerprint: hostKey.Fingerprint(),
				Accepted: err == nil, Err: err,
			})
			hostKeyErr, hostKeyOK = err, err == nil
			return err
		},
		AuthCallback: func(c *xssh.ClientAuthContext) (xssh.AuthMethod, error) {
			authStarted = true
			tried = slices.Clone(c.TriedMethods)
			allow = slices.Clone(c.AllowedMethods)
			return nil, nil // default order: the methods in cfg.Auth
		},
	}
	if o.banner != nil {
		cfg.BannerCallback = func(msg string) error { return o.banner(ctx, msg) }
	}

	// Bound the handshake by ctx: an expired deadline unblocks reads/writes.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Unix(1, 0))
		close(interrupted)
	})

	xc, chans, reqs, err := xssh.NewClientConn(conn, addr, cfg)
	o.cleanup.run()

	if !stop() {
		<-interrupted // the interrupt ran: the connection is unusable
		if err == nil {
			_ = xc.Close()
		}
		err = ctx.Err()
	} else if dl, ok := ctx.Deadline(); ok && err != nil && !time.Now().Before(dl) {
		// The socket deadline can fire just before ctx's own timer.
		err = context.DeadlineExceeded
	}
	if err != nil {
		_ = conn.Close()
		err = classify(ctx, err, o.user, hostKeyErr, hostKeyOK, authStarted, tried, allow)
		o.observer.Observe(ctx, observe.ConnectEvent{
			Addr: addr, User: o.user, Profile: profile.Name(), Duration: time.Since(start), Err: err,
		})
		var ae *AuthError
		if errors.As(err, &ae) {
			o.observer.Observe(ctx, observe.AuthEvent{Addr: addr, User: o.user, Tried: ae.Tried, Err: err})
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	c := &Client{x: xssh.NewClient(xc, chans, reqs), o: o, done: make(chan struct{})}
	c.info = ConnInfo{
		Addr: addr, RemoteAddr: xc.RemoteAddr(), User: o.user,
		ServerVersion: string(xc.ServerVersion()), ClientVersion: string(xc.ClientVersion()),
		SessionID: xc.SessionID(), Profile: profile.Name(), HostKey: hostKey,
	}
	if m, ok := xc.(xssh.AlgorithmsConnMetadata); ok {
		a := m.Algorithms()
		c.info.KeyExchange, c.info.HostKeyAlgo = a.KeyExchange, a.HostKey
		c.info.CipherOut, c.info.MACOut = a.Write.Cipher, macUnlessAEAD(a.Write)
		c.info.CipherIn, c.info.MACIn = a.Read.Cipher, macUnlessAEAD(a.Read)
		for _, alg := range []string{a.KeyExchange, a.HostKey, a.Write.Cipher, a.Read.Cipher, c.info.MACOut, c.info.MACIn} {
			if alg != "" && algo.IsLegacy(alg) && !slices.Contains(c.info.Legacy, alg) {
				c.info.Legacy = append(c.info.Legacy, alg)
			}
		}
	}
	if o.maxChannels > 0 {
		c.sem = make(chan struct{}, o.maxChannels)
	}

	o.observer.Observe(ctx, observe.AuthEvent{Addr: addr, User: o.user, Tried: tried, Success: true})
	o.observer.Observe(ctx, observe.ConnectEvent{
		Addr: addr, User: o.user, Profile: profile.Name(), ServerVersion: c.info.ServerVersion,
		KeyExchange: c.info.KeyExchange, HostKeyAlgo: c.info.HostKeyAlgo,
		Cipher: c.info.CipherOut, MAC: c.info.MACOut, Duration: time.Since(start),
	})
	if len(c.info.Legacy) > 0 {
		o.observer.Observe(ctx, observe.LegacyAlgorithmEvent{Addr: addr, Algorithms: c.info.Legacy})
	}

	// #nosec G118 -- the connection outlives the Dial context by design
	go c.watch()
	if o.forwardAgent != nil {
		if err := c.ForwardAgent(o.forwardAgent); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	if o.keepalive > 0 {
		go c.keepalive()
	}
	return c, nil
}

func macUnlessAEAD(d xssh.DirectionAlgorithms) string {
	if strings.Contains(d.Cipher, "gcm") || strings.Contains(d.Cipher, "poly1305") {
		return ""
	}
	return d.MAC
}

// classify maps a handshake error to the library's error types.
func classify(ctx context.Context, err error, user string, hostKeyErr error, hostKeyOK, authStarted bool, tried, allow []string) error {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("ssh: handshake: %w", err)
	}
	if hostKeyErr != nil {
		return hostKeyErr
	}
	var neg *xssh.AlgorithmNegotiationError
	if errors.As(err, &neg) {
		return &AlgorithmError{Kind: neg.What, Client: neg.SupportedAlgorithms, Server: neg.RequestedAlgorithms}
	}
	if hostKeyOK && (authStarted || strings.Contains(err.Error(), "unable to authenticate")) {
		ae := &AuthError{User: user, Tried: tried, Remaining: allow}
		if !strings.Contains(err.Error(), "unable to authenticate") {
			ae.Err = err // a method's callback failed
		}
		return ae
	}
	return &handshakeError{err: err}
}

// handshakeError matches ErrHandshake and keeps the cause.
type handshakeError struct{ err error }

func (e *handshakeError) Error() string {
	return "ssh: handshake failed: " + strings.TrimPrefix(e.err.Error(), "ssh: handshake failed: ")
}
func (e *handshakeError) Is(target error) bool { return target == ErrHandshake }
func (e *handshakeError) Unwrap() error        { return e.err }

// watch waits for the connection to end and records why.
func (c *Client) watch() {
	err := c.x.Wait()
	c.mu.Lock()
	if c.closed {
		err = nil
	} else if c.reason == nil {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.EOF
		}
		c.reason = err
	} else {
		err = c.reason
	}
	c.mu.Unlock()
	c.o.observer.Observe(context.Background(), observe.DisconnectEvent{Addr: c.info.Addr, Err: err})
	close(c.done)
	if c.o.ownsAgent {
		_ = c.o.forwardAgent.Close()
	}
	for i := len(c.jumps) - 1; i >= 0; i-- {
		_ = c.jumps[i].Close()
	}
}

// keepalive implements WithKeepalive.
func (c *Client) keepalive() {
	t := time.NewTicker(c.o.keepalive)
	defer t.Stop()
	missed := 0
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
		}
		reply := make(chan error, 1)
		go func() {
			// Any reply, even "request failed", proves the server is alive.
			_, _, err := c.x.SendRequest("keepalive@openssh.com", true, nil)
			reply <- err
		}()
		select {
		case <-c.done:
			return
		case err := <-reply:
			if err == nil {
				missed = 0
				continue
			}
			missed++
		case <-time.After(c.o.keepalive):
			missed++
		}
		if missed >= c.o.keepaliveMax {
			c.mu.Lock()
			if c.reason == nil {
				c.reason = ErrKeepaliveTimeout
			}
			c.mu.Unlock()
			_ = c.x.Close()
			return
		}
	}
}

// Info describes the connection.
func (c *Client) Info() ConnInfo {
	info := c.info
	info.SessionID = slices.Clone(info.SessionID)
	info.Legacy = slices.Clone(info.Legacy)
	return info
}

// Wait blocks until the connection ends. It returns nil after Close,
// ErrKeepaliveTimeout when keepalives went unanswered, or the transport
// error (io.EOF when the server closed the connection).
func (c *Client) Wait() error {
	<-c.done
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	return c.reason
}

// Done is closed when the connection ends.
func (c *Client) Done() <-chan struct{} { return c.done }

// Close closes the connection and any jump host connections under it.
// It is idempotent.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		_ = c.x.Close()
	})
	<-c.done
	return nil
}

// lost reports whether err from opening a channel or sending a global
// request means the connection is gone. Apart from a channel open refusal,
// such errors come from the transport (EOF, broken pipe, reset), a moment
// before the connection is marked done: wait for that.
func (c *Client) lost(err error) bool {
	if c.isClosed() {
		return true
	}
	if err == nil || errors.As(err, new(*xssh.OpenChannelError)) {
		return false
	}
	select {
	case <-c.done:
		return true
	case <-time.After(time.Second):
		return false
	}
}

func (c *Client) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// acquire takes a channel slot (Limits.MaxChannels); release gives it back.
func (c *Client) acquire(ctx context.Context) (release func(), err error) {
	if c.isClosed() {
		return nil, ErrClosed
	}
	if c.sem == nil {
		return func() {}, nil
	}
	select {
	case c.sem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-c.sem }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, ErrClosed
	}
}

// ForwardAgent lets sessions that call Session.RequestAgentForwarding use
// a. It can be called once per client.
func (c *Client) ForwardAgent(a *agent.Agent) error {
	if err := xagent.ForwardToAgent(c.x, bridge.AgentToX(a)); err != nil {
		return fmt.Errorf("ssh: forward agent: %w", err)
	}
	return nil
}

// Run runs cmd in a new session and returns its standard output. A non-zero
// exit is an *ExitError carrying the tail of standard error.
func (c *Client) Run(ctx context.Context, cmd string) ([]byte, error) {
	s, err := c.NewSession(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.Output(ctx, cmd)
}
