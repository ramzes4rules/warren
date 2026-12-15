package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/observe"
	"github.com/ramzes4rules/warren/ssh/pool"
)

// Dialer opens connections to targets. *ssh.Client and *pool.Conn dial
// through the SSH server; *net.Dialer dials locally.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Listener asks an SSH server to listen: *ssh.Client or *pool.Conn.
type Listener interface {
	Listen(ctx context.Context, network, address string) (net.Listener, error)
}

// ErrIdleTimeout ends a forwarded connection that carried no data in
// either direction for the WithIdleTimeout period.
var ErrIdleTimeout = errors.New("forward: idle timeout")

// Forward types, as reported in Stats and events.
const (
	TypeLocal         = "local"
	TypeRemote        = "remote"
	TypeDynamic       = "dynamic"
	TypeRemoteDynamic = "remote-dynamic"
)

type options struct {
	maxConns     int
	idle         time.Duration
	dialTimeout  time.Duration
	obs          observe.Observer
	local        Dialer
	initial, max time.Duration
}

// Option configures a forward.
type Option func(*options)

// WithMaxConns caps concurrently forwarded connections. When the cap is
// reached, the forward stops accepting until one ends: new connections wait
// in the listener's backlog. Zero (default): no cap. Channels are also
// capped per SSH connection by ssh.Limits.MaxChannels.
func WithMaxConns(n int) Option { return func(o *options) { o.maxConns = n } }

// WithIdleTimeout closes a forwarded connection that carried no data in
// either direction for d. Zero (default): never.
func WithIdleTimeout(d time.Duration) Option { return func(o *options) { o.idle = d } }

// WithDialTimeout bounds opening the target, including the SOCKS handshake
// of dynamic forwards. Default: 30s.
func WithDialTimeout(d time.Duration) Option { return func(o *options) { o.dialTimeout = d } }

// WithObserver receives a ForwardEvent when the forward starts and stops
// and a ForwardConnEvent when each connection opens and closes.
func WithObserver(obs observe.Observer) Option { return func(o *options) { o.obs = obs } }

// WithLocalDialer sets how remote forwards reach their targets on this
// side. Default: a net.Dialer.
func WithLocalDialer(d Dialer) Option { return func(o *options) { o.local = d } }

// WithRelistenBackoff sets the delays between attempts to re-establish a
// remote forward's listener after the SSH connection was replaced (a
// pool.Conn reconnected). Default: 1s doubling up to 30s.
func WithRelistenBackoff(initial, max time.Duration) Option {
	return func(o *options) { o.initial, o.max = initial, max }
}

// Stats are a forward's counters.
type Stats struct {
	Active   int   // connections open now
	Total    int64 // connections accepted
	Failed   int64 // connections whose target could not be opened
	BytesOut int64 // towards the target
	BytesIn  int64 // from the target
}

// Forward is a running port forward. Its methods are safe for concurrent
// use.
type Forward struct {
	typ    string
	listen Endpoint
	target Endpoint // zero for dynamic forwards
	o      options

	dial   Dialer   // how targets are reached
	remote Listener // remote forwards: how to listen again

	ctx    context.Context // cancelled when the forward stops
	cancel context.CancelFunc
	slots  chan struct{}
	wg     sync.WaitGroup
	done   chan struct{}

	mu    sync.Mutex
	ln    net.Listener
	addr  net.Addr
	conns map[*pair]struct{}
	err   error
	stop  bool

	active                 atomic.Int64
	total, failed, out, in atomic.Int64
}

// Local forwards connections accepted on listen (on this machine) to target
// through d (the server): ssh -L. A TCP listen address with port 0 gets a
// free port; see Addr.
func Local(ctx context.Context, d Dialer, listen, target Endpoint, opts ...Option) (*Forward, error) {
	if err := target.valid(); err != nil {
		return nil, err
	}
	return startLocal(ctx, TypeLocal, d, listen, target, opts)
}

// Dynamic runs a SOCKS5 proxy on listen (on this machine) whose
// connections are opened through d (the server): ssh -D. Only CONNECT
// without authentication is supported; domain names are resolved by the
// server. Keep the listener on localhost: anyone who can connect to it
// can use the tunnel.
func Dynamic(ctx context.Context, d Dialer, listen Endpoint, opts ...Option) (*Forward, error) {
	return startLocal(ctx, TypeDynamic, d, listen, Endpoint{}, opts)
}

func startLocal(ctx context.Context, typ string, d Dialer, listen, target Endpoint, opts []Option) (*Forward, error) {
	if err := listen.valid(); err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, listen.Network, listen.Address)
	if err != nil {
		return nil, fmt.Errorf("forward: listen %s: %w", listen, err)
	}
	f := newForward(typ, listen, target, opts)
	f.dial = d
	f.start(ln)
	if w, ok := d.(interface{ Done() <-chan struct{} }); ok {
		// An *ssh.Client that ends takes its forwards with it.
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			select {
			case <-w.Done():
				f.shutdown(ssh.ErrClosed)
			case <-f.ctx.Done():
			}
		}()
	}
	return f, nil
}

// Remote asks the server, through l, to listen on listen and forwards the
// connections it accepts to target on this side: ssh -R. With a pool.Conn
// the listener is re-established after every reconnection; with an
// *ssh.Client the forward stops when the connection ends.
func Remote(ctx context.Context, l Listener, listen, target Endpoint, opts ...Option) (*Forward, error) {
	if err := target.valid(); err != nil {
		return nil, err
	}
	return startRemote(ctx, TypeRemote, l, listen, target, opts)
}

// RemoteDynamic asks the server to listen on listen and serves SOCKS5 on
// the connections it accepts, opening their destinations from this side
// (ssh -R port without a target).
func RemoteDynamic(ctx context.Context, l Listener, listen Endpoint, opts ...Option) (*Forward, error) {
	return startRemote(ctx, TypeRemoteDynamic, l, listen, Endpoint{}, opts)
}

func startRemote(ctx context.Context, typ string, l Listener, listen, target Endpoint, opts []Option) (*Forward, error) {
	if err := listen.valid(); err != nil {
		return nil, err
	}
	ln, err := l.Listen(ctx, listen.Network, listen.Address)
	if err != nil {
		return nil, fmt.Errorf("forward: remote listen %s: %w", listen, err)
	}
	f := newForward(typ, listen, target, opts)
	f.dial, f.remote = f.o.local, l
	f.start(ln)
	return f, nil
}

func newForward(typ string, listen, target Endpoint, opts []Option) *Forward {
	o := options{dialTimeout: 30 * time.Second, initial: time.Second, max: 30 * time.Second}
	for _, fn := range opts {
		fn(&o)
	}
	if o.obs == nil {
		o.obs = observe.ObserverFunc(func(context.Context, observe.Event) {})
	}
	if o.local == nil {
		o.local = &net.Dialer{}
	}
	if o.initial <= 0 {
		o.initial = time.Second
	}
	if o.max < o.initial {
		o.max = o.initial
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := &Forward{
		typ: typ, listen: listen, target: target, o: o,
		ctx: ctx, cancel: cancel, done: make(chan struct{}), conns: map[*pair]struct{}{},
	}
	if o.maxConns > 0 {
		f.slots = make(chan struct{}, o.maxConns)
	}
	return f
}

func (f *Forward) start(ln net.Listener) {
	f.ln, f.addr = ln, ln.Addr()
	f.event(nil, false)
	go f.serve()
}

func (f *Forward) event(err error, stopped bool) {
	f.o.obs.Observe(context.Background(), observe.ForwardEvent{
		Type: f.typ, Listen: f.listen.String(), Target: f.target.String(), Stopped: stopped, Err: err,
	})
}

// serve accepts until the forward stops, then waits for its connections.
func (f *Forward) serve() {
	defer func() {
		f.wg.Wait()
		f.mu.Lock()
		err := f.err
		f.mu.Unlock()
		f.event(err, true)
		close(f.done)
	}()
	delay := 5 * time.Millisecond
	for {
		if f.slots != nil {
			select {
			case f.slots <- struct{}{}:
			case <-f.ctx.Done():
				return
			}
		}
		f.mu.Lock()
		ln := f.ln
		f.mu.Unlock()
		c, err := ln.Accept()
		if err != nil {
			f.release()
			if f.ctx.Err() != nil {
				return
			}
			if f.remote != nil {
				if !f.relisten(err) {
					return
				}
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				f.shutdown(err)
				return
			}
			// Out of file descriptors and the like: back off, as
			// net/http does.
			select {
			case <-time.After(delay):
			case <-f.ctx.Done():
				return
			}
			delay = min(2*delay, time.Second)
			continue
		}
		delay = 5 * time.Millisecond
		f.total.Add(1)
		f.wg.Add(1)
		go f.handle(c)
	}
}

func (f *Forward) release() {
	if f.slots != nil {
		<-f.slots
	}
}

// relisten re-establishes a remote listener after acceptErr. It reports
// false when the forward stops.
func (f *Forward) relisten(acceptErr error) bool {
	if final(acceptErr) && !errors.Is(acceptErr, ssh.ErrClosed) {
		f.shutdown(acceptErr)
		return false
	}
	f.mu.Lock()
	_ = f.ln.Close()
	f.mu.Unlock()
	delay := f.o.initial
	for {
		ln, err := f.remote.Listen(f.ctx, f.listen.Network, f.listen.Address)
		if err == nil {
			f.mu.Lock()
			if f.stop {
				f.mu.Unlock()
				_ = ln.Close()
				return false
			}
			f.ln, f.addr = ln, ln.Addr()
			f.mu.Unlock()
			f.event(nil, false)
			return true
		}
		if f.ctx.Err() != nil {
			return false
		}
		if final(err) {
			f.shutdown(err)
			return false
		}
		// The server may still hold the old connection's listener.
		f.event(err, false)
		select {
		case <-time.After(delay):
		case <-f.ctx.Done():
			return false
		}
		delay = min(2*delay, f.o.max)
	}
}

// final reports errors that end a forward: its SSH connection or pool is
// gone for good.
func final(err error) bool {
	return errors.Is(err, ssh.ErrClosed) || errors.Is(err, pool.ErrClosed) ||
		errors.Is(err, net.ErrClosed) || pool.Permanent(err)
}

// handle forwards one accepted connection.
func (f *Forward) handle(c net.Conn) {
	defer f.wg.Done()
	defer f.release()
	start := time.Now()
	ev := observe.ForwardConnEvent{Type: f.typ, Listen: f.listen.String(), Target: f.target.String()}
	if ra := c.RemoteAddr(); ra != nil {
		// Unix-socket clients are unnamed: macOS reports "", Linux "@".
		if ev.Origin = ra.String(); ev.Origin == "" || ev.Origin == "@" {
			ev.Origin = ra.Network()
		}
	}

	t, err := f.open(c, &ev.Target)
	if err != nil {
		f.failed.Add(1)
		_ = c.Close()
		ev.Err = err
		f.o.obs.Observe(f.ctx, ev)
		if final(err) {
			f.shutdown(err)
		}
		return
	}

	p := &pair{a: c, b: t, idle: f.o.idle}
	f.mu.Lock()
	if f.stop {
		f.mu.Unlock()
		_ = c.Close()
		_ = t.Close()
		return
	}
	f.conns[p] = struct{}{}
	f.mu.Unlock()
	f.active.Add(1)
	f.o.obs.Observe(f.ctx, ev)

	err = p.run(&f.out, &f.in)

	f.active.Add(-1)
	f.mu.Lock()
	delete(f.conns, p)
	f.mu.Unlock()
	ev.Closed, ev.Duration, ev.Err = true, time.Since(start), err
	ev.BytesOut, ev.BytesIn = p.out.Load(), p.in.Load()
	f.o.obs.Observe(f.ctx, ev)
}

// open reaches the target (after the SOCKS handshake for dynamic forwards).
func (f *Forward) open(c net.Conn, target *string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(f.ctx, f.o.dialTimeout)
	defer cancel()
	if f.target.Network != "" {
		return f.dial.DialContext(ctx, f.target.Network, f.target.Address)
	}

	// SOCKS: forwarded channels have no deadlines, so a stuck client is
	// cut off by closing the connection.
	timer := time.AfterFunc(f.o.dialTimeout, func() { _ = c.Close() })
	defer timer.Stop()
	dest, err := socksRequest(c)
	if err != nil {
		var se *socksError
		if errors.As(err, &se) && se.rep != 0 {
			_ = socksReply(c, se.rep)
		}
		return nil, err
	}
	*target = dest
	t, err := f.dial.DialContext(ctx, "tcp", dest)
	if err != nil {
		_ = socksReply(c, socksCode(err))
		return nil, err
	}
	if err := socksReply(c, repSucceeded); err != nil {
		_ = t.Close()
		return nil, err
	}
	if !timer.Stop() {
		_ = t.Close()
		return nil, context.DeadlineExceeded
	}
	return t, nil
}

// shutdown stops the forward with err (nil for Close): no more accepts,
// open connections are closed.
func (f *Forward) shutdown(err error) {
	f.mu.Lock()
	if f.stop {
		f.mu.Unlock()
		return
	}
	f.stop, f.err = true, err
	ln := f.ln
	conns := make([]*pair, 0, len(f.conns))
	for p := range f.conns {
		conns = append(conns, p)
	}
	f.mu.Unlock()
	f.cancel()
	if ln != nil {
		_ = ln.Close()
	}
	for _, p := range conns {
		p.close()
	}
}

// Addr is the address the forward listens on: local for Local and
// Dynamic, on the server for Remote (it can change when a remote listener
// with port 0 is re-established).
func (f *Forward) Addr() net.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addr
}

// Type is TypeLocal, TypeRemote, TypeDynamic or TypeRemoteDynamic.
func (f *Forward) Type() string { return f.typ }

// Stats returns the forward's counters.
func (f *Forward) Stats() Stats {
	return Stats{
		Active: int(f.active.Load()), Total: f.total.Load(), Failed: f.failed.Load(),
		BytesOut: f.out.Load(), BytesIn: f.in.Load(),
	}
}

// Close stops listening, closes the forwarded connections and waits for
// them. It is idempotent.
func (f *Forward) Close() error {
	f.shutdown(nil)
	<-f.done
	return nil
}

// Done is closed when the forward has stopped.
func (f *Forward) Done() <-chan struct{} { return f.done }

// Wait blocks until the forward stops: nil after Close; ssh.ErrClosed when
// its SSH connection ended; pool.ErrClosed or a permanent dial error when
// a pool can no longer reconnect.
func (f *Forward) Wait() error {
	<-f.done
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

// bufSize matches the SSH maximum packet payload used by the channels.
const bufSize = 32 << 10

var bufs = sync.Pool{New: func() any { b := make([]byte, bufSize); return &b }}

// pair copies between an accepted connection a and its target b.
type pair struct {
	a, b    net.Conn
	idle    time.Duration
	out, in atomic.Int64
	last    atomic.Int64 // UnixNano of the last data

	mu      sync.Mutex
	closing bool  // set by the first close: later errors are its echo
	err     error // the failure that ended the pair, if any
}

func (p *pair) close() { p.fail(nil) }

// fail records err if it is the first event to end the pair, and closes
// both sides so that the other direction ends too.
func (p *pair) fail(err error) {
	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		return
	}
	p.closing, p.err = true, err
	p.mu.Unlock()
	_ = p.a.Close()
	_ = p.b.Close()
}

// run copies both ways with half-close until both directions end. Flow
// control is end to end: a side that does not read stops the copy, which
// stops reading the other side (the SSH channel window or the TCP window
// then holds the sender). It returns nil for a normal end or Close,
// ErrIdleTimeout, or the I/O error that broke the connection.
func (p *pair) run(out, in *atomic.Int64) error {
	p.last.Store(time.Now().UnixNano())
	if p.idle > 0 {
		var (
			mu    sync.Mutex
			timer *time.Timer
		)
		mu.Lock()
		timer = time.AfterFunc(p.idle, func() {
			since := time.Since(time.Unix(0, p.last.Load()))
			if since >= p.idle {
				p.fail(ErrIdleTimeout)
				return
			}
			mu.Lock()
			timer.Reset(p.idle - since)
			mu.Unlock()
		})
		mu.Unlock()
		defer func() {
			mu.Lock()
			timer.Stop()
			mu.Unlock()
		}()
	}
	done := make(chan struct{})
	go func() {
		p.copy(p.b, p.a, &p.out, out)
		close(done)
	}()
	p.copy(p.a, p.b, &p.in, in)
	<-done
	p.close()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// copy copies src to dst and half-closes dst at EOF.
func (p *pair) copy(dst, src net.Conn, n, total *atomic.Int64) {
	bp := bufs.Get().(*[]byte)
	defer bufs.Put(bp)
	buf := *bp
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			p.last.Store(time.Now().UnixNano())
			nw, werr := dst.Write(buf[:nr])
			n.Add(int64(nw))
			total.Add(int64(nw))
			if werr != nil {
				p.fail(werr)
				return
			}
		}
		if rerr == io.EOF {
			if cw, ok := dst.(interface{ CloseWrite() error }); !ok || cw.CloseWrite() != nil {
				p.close() // no half-close: end both directions
			}
			return
		}
		if rerr != nil {
			p.fail(rerr)
			return
		}
	}
}
