package pool

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/ramzes4rules/warren/ssh"
)

// DialFunc opens a new connection, typically a closure over ssh.Dial or
// ssh.DialConfig.
type DialFunc func(ctx context.Context) (*ssh.Client, error)

// ErrClosed is returned after Close.
var ErrClosed = errors.New("pool: closed")

// Conn keeps one SSH connection available: Client returns the current
// connection, or dials a new one when there is none or it has dropped.
// Sessions and tunnels share the connection. Conn is safe for concurrent
// use; concurrent callers wait for one dial instead of each dialling.
type Conn struct {
	dial DialFunc
	opt  options

	mu      sync.Mutex
	client  *ssh.Client
	dialing chan struct{} // closed when the current dial attempt ends
	lastErr error
	closed  bool
	ctx     context.Context // cancelled by Close; bounds background work
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

type options struct {
	initial, max time.Duration
	attempts     int
	onConnect    func(*ssh.Client)
	eager        bool
}

// Option configures a Conn.
type Option func(*options)

// WithBackoff sets the delay before the first retry and its upper bound.
// Default: 500ms, doubling up to 30s, with ±20% jitter.
func WithBackoff(initial, max time.Duration) Option {
	return func(o *options) { o.initial, o.max = initial, max }
}

// WithMaxAttempts caps dial attempts per Client call (0: until the context
// ends). Default: 0.
func WithMaxAttempts(n int) Option { return func(o *options) { o.attempts = n } }

// WithOnConnect is called after every successful (re)connection, e.g. to
// re-establish port forwards.
func WithOnConnect(f func(*ssh.Client)) Option { return func(o *options) { o.onConnect = f } }

// WithEagerReconnect reconnects in the background as soon as the
// connection drops, instead of at the next Client call.
func WithEagerReconnect() Option { return func(o *options) { o.eager = true } }

// New returns a Conn. It does not dial until Client is called.
func New(dial DialFunc, opts ...Option) *Conn {
	o := options{initial: 500 * time.Millisecond, max: 30 * time.Second}
	for _, f := range opts {
		f(&o)
	}
	if o.initial <= 0 {
		o.initial = 500 * time.Millisecond
	}
	if o.max < o.initial {
		o.max = o.initial
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Conn{dial: dial, opt: o, ctx: ctx, cancel: cancel}
}

// Permanent reports errors that retrying cannot fix: a rejected host key,
// failed authentication, no common algorithms, configuration errors.
// Client returns them at once instead of retrying (retrying a wrong
// password can lock the account).
func Permanent(err error) bool {
	return errors.As(err, new(*ssh.HostKeyError)) ||
		errors.As(err, new(*ssh.AuthError)) ||
		errors.As(err, new(*ssh.AlgorithmError)) ||
		errors.Is(err, ssh.ErrFIPSProfile) ||
		errors.Is(err, ssh.ErrProxyCommand)
}

// Client returns a live connection, dialling if needed.
func (c *Conn) Client(ctx context.Context) (*ssh.Client, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, ErrClosed
		}
		if c.client != nil && !isDone(c.client) {
			cl := c.client
			c.mu.Unlock()
			return cl, nil
		}
		if c.dialing == nil {
			c.dialing = make(chan struct{})
			c.wg.Add(1)
			go c.connect(c.dialing)
		}
		wait := c.dialing
		c.mu.Unlock()

		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c.mu.Lock()
		cl, err := c.client, c.lastErr
		c.mu.Unlock()
		if cl != nil && !isDone(cl) {
			return cl, nil
		}
		if err != nil {
			return nil, err
		}
		// Connected and dropped already: loop and dial again.
	}
}

// connect dials with backoff until success, a permanent error, the attempt
// limit, or Close. It runs detached from any caller's context so that one
// impatient caller does not abort the dial for the others.
func (c *Conn) connect(done chan struct{}) {
	defer c.wg.Done()
	delay := c.opt.initial
	var (
		cl  *ssh.Client
		err error
	)
	for attempt := 1; ; attempt++ {
		cl, err = c.dial(c.ctx)
		if err == nil || Permanent(err) || c.ctx.Err() != nil ||
			(c.opt.attempts > 0 && attempt >= c.opt.attempts) {
			break
		}
		// #nosec G404 -- jitter only spreads retries, it is not a secret
		jitter := time.Duration(float64(delay) * (0.8 + 0.4*rand.Float64()))
		select {
		case <-time.After(jitter):
		case <-c.ctx.Done():
		}
		if c.ctx.Err() != nil {
			err = ErrClosed
			break
		}
		delay = min(delay*2, c.opt.max)
	}

	c.mu.Lock()
	if c.closed && cl != nil {
		_ = cl.Close()
		cl = nil
		err = ErrClosed
	}
	c.client, c.lastErr, c.dialing = cl, err, nil
	c.mu.Unlock()
	close(done)

	if cl == nil {
		return
	}
	if c.opt.onConnect != nil {
		c.opt.onConnect(cl)
	}
	if c.opt.eager {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			select {
			case <-cl.Done():
				_, _ = c.Client(c.ctx)
			case <-c.ctx.Done():
			}
		}()
	}
}

func isDone(cl *ssh.Client) bool {
	select {
	case <-cl.Done():
		return true
	default:
		return false
	}
}

// Close closes the current connection and stops reconnecting.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cl := c.client
	c.client = nil
	c.mu.Unlock()
	c.cancel()
	if cl != nil {
		_ = cl.Close()
	}
	c.wg.Wait()
	return nil
}

// retry runs op on a live connection. When the connection turns out to have
// dropped under op, it reconnects and runs op once more.
func retry[T any](ctx context.Context, c *Conn, op func(*ssh.Client) (T, error)) (T, error) {
	var zero T
	for attempt := 0; ; attempt++ {
		cl, err := c.Client(ctx)
		if err != nil {
			return zero, err
		}
		v, err := op(cl)
		if err != nil && errors.Is(err, ssh.ErrClosed) && attempt == 0 && ctx.Err() == nil {
			continue
		}
		return v, err
	}
}

// DialContext opens a connection through the server (see
// ssh.Client.DialContext), reconnecting first if needed. Connections
// already open end with the SSH connection that carries them.
func (c *Conn) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return retry(ctx, c, func(cl *ssh.Client) (net.Conn, error) {
		return cl.DialContext(ctx, network, address)
	})
}

// Listen asks the server to listen (see ssh.Client.Listen), reconnecting
// first if needed. The listener belongs to the current connection: its
// Accept returns ssh.ErrClosed when that connection ends. forward.Remote
// then listens again through the Conn.
func (c *Conn) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return retry(ctx, c, func(cl *ssh.Client) (net.Listener, error) {
		return cl.Listen(ctx, network, address)
	})
}

// NewSession opens a session on the current connection, reconnecting
// first if needed.
func (c *Conn) NewSession(ctx context.Context) (*ssh.Session, error) {
	return retry(ctx, c, func(cl *ssh.Client) (*ssh.Session, error) {
		return cl.NewSession(ctx)
	})
}
