package ssh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/observe"
)

// Option configures Dial, NewClient and jump hosts.
type Option interface {
	apply(*options) error
}

type optionFunc func(*options) error

func (f optionFunc) apply(o *options) error { return f(o) }

// ContextDialer opens the TCP connection. *net.Dialer and
// golang.org/x/net/proxy dialers satisfy it.
type ContextDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

type options struct {
	user          string
	auth          []auth.Method
	verifier      hostkey.Verifier
	profile       algo.Profile
	dialer        ContextDialer
	jumps         []Jump
	keepalive     time.Duration
	keepaliveMax  int
	maxChannels   int
	observer      observe.Observer
	banner        func(ctx context.Context, banner string) error
	clientVersion string

	// DialConfig and agent forwarding.
	passphrase    func(ctx context.Context, path string) ([]byte, error)
	hostKeyPrompt hostkey.TOFUFunc
	forwardAgent  *agent.Agent
	ownsAgent     bool // forwardAgent was opened by DialConfig: close with the client
	// cleanup runs once the handshake is over (agent connections used
	// only for authentication). A pointer: option copies share it.
	cleanup *cleanups
}

type cleanups struct {
	mu sync.Mutex
	fs []func()
}

func (c *cleanups) add(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fs = append(c.fs, f)
}

func (c *cleanups) run() {
	if c == nil {
		return
	}
	c.mu.Lock()
	fs := c.fs
	c.fs = nil
	c.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

// WithUser sets the user name. Default: the current OS user.
func WithUser(name string) Option {
	return optionFunc(func(o *options) error {
		if name == "" {
			return errors.New("WithUser: empty user name")
		}
		o.user = name
		return nil
	})
}

// WithAuth sets the authentication methods, tried in order. Calling it
// again appends.
func WithAuth(methods ...auth.Method) Option {
	return optionFunc(func(o *options) error {
		for _, m := range methods {
			if m.IsZero() {
				return errors.New("WithAuth: zero auth.Method")
			}
		}
		o.auth = append(o.auth, methods...)
		return nil
	})
}

// WithHostKeys sets how host keys are verified. Default: the user's
// known_hosts files (hostkey.DefaultKnownHosts), strictly: unknown hosts are
// rejected. Host key checking cannot be disabled.
func WithHostKeys(v hostkey.Verifier) Option {
	return optionFunc(func(o *options) error {
		if v == nil {
			return errors.New("WithHostKeys: nil verifier")
		}
		o.verifier = v
		return nil
	})
}

// WithAlgorithms sets the algorithm profile. Default: algo.Modern().
func WithAlgorithms(p algo.Profile) Option {
	return optionFunc(func(o *options) error {
		o.profile = p
		return nil
	})
}

// WithDialer sets the dialer for the first TCP connection (to the server,
// or to the first jump host). Default: a net.Dialer.
func WithDialer(d ContextDialer) Option {
	return optionFunc(func(o *options) error {
		if d == nil {
			return errors.New("WithDialer: nil dialer")
		}
		o.dialer = d
		return nil
	})
}

// Jump is one hop of a jump host chain (ProxyJump).
type Jump struct {
	// Addr is "host" or "host:port".
	Addr string
	// Options for this hop. Unset values are inherited from the options of
	// the final destination (user, auth, host keys, algorithms, observer).
	Options []Option
}

// WithJump connects through jump hosts, in order: the first hop is dialled
// directly, every next hop and the destination through the previous one.
func WithJump(hops ...Jump) Option {
	return optionFunc(func(o *options) error {
		for _, h := range hops {
			if h.Addr == "" {
				return errors.New("WithJump: empty address")
			}
		}
		o.jumps = append(o.jumps, hops...)
		return nil
	})
}

// WithKeepalive sends keepalive@openssh.com every interval and closes the
// connection with ErrKeepaliveTimeout after maxMissed unanswered requests
// in a row. Default: off.
func WithKeepalive(interval time.Duration, maxMissed int) Option {
	return optionFunc(func(o *options) error {
		if interval <= 0 || maxMissed <= 0 {
			return errors.New("WithKeepalive: interval and maxMissed must be positive")
		}
		o.keepalive, o.keepaliveMax = interval, maxMissed
		return nil
	})
}

// Limits bound the resources one connection may use.
type Limits struct {
	// MaxChannels caps concurrently open sessions and forwarded connections
	// opened by this client. NewSession and DialContext wait for a free slot
	// until their context ends. Zero: no limit.
	MaxChannels int
}

// WithLimits sets resource limits.
func WithLimits(l Limits) Option {
	return optionFunc(func(o *options) error {
		if l.MaxChannels < 0 {
			return errors.New("WithLimits: negative MaxChannels")
		}
		o.maxChannels = l.MaxChannels
		return nil
	})
}

// WithLogger logs audit events (see ssh/observe) to l. It can be combined
// with WithObserver.
func WithLogger(l *slog.Logger) Option {
	return optionFunc(func(o *options) error {
		if l == nil {
			return errors.New("WithLogger: nil logger")
		}
		o.observer = observe.Multi(o.observer, observe.Slog(l))
		return nil
	})
}

// WithObserver receives audit events. Calling it again adds observers.
func WithObserver(obs observe.Observer) Option {
	return optionFunc(func(o *options) error {
		if obs == nil {
			return errors.New("WithObserver: nil observer")
		}
		o.observer = observe.Multi(o.observer, obs)
		return nil
	})
}

// WithBannerHandler receives the pre-authentication banner (/etc/issue.net
// and the like). Returning an error aborts the connection.
func WithBannerHandler(f func(ctx context.Context, banner string) error) Option {
	return optionFunc(func(o *options) error {
		o.banner = f
		return nil
	})
}

// WithClientVersion overrides the identification string, which must start
// with "SSH-2.0-".
func WithClientVersion(v string) Option {
	return optionFunc(func(o *options) error {
		if !strings.HasPrefix(v, "SSH-2.0-") {
			return fmt.Errorf("WithClientVersion: %q does not start with SSH-2.0-", v)
		}
		o.clientVersion = v
		return nil
	})
}

// WithAgentForwarding forwards a to the server: every session asks for
// agent forwarding (ssh -A). Only forward to servers you trust: their
// administrators can use your keys while you are connected.
func WithAgentForwarding(a *agent.Agent) Option {
	return optionFunc(func(o *options) error {
		if a == nil {
			return errors.New("WithAgentForwarding: nil agent")
		}
		o.forwardAgent = a
		return nil
	})
}

// WithPassphrasePrompt is called by DialConfig for encrypted identity files.
// Without it, encrypted keys that are not in the agent are skipped.
func WithPassphrasePrompt(f func(ctx context.Context, path string) ([]byte, error)) Option {
	return optionFunc(func(o *options) error {
		o.passphrase = f
		return nil
	})
}

// WithHostKeyPrompt is called by DialConfig for unknown hosts when the
// config says StrictHostKeyChecking ask (the OpenSSH default). Without it,
// unknown hosts are rejected.
func WithHostKeyPrompt(f hostkey.TOFUFunc) Option {
	return optionFunc(func(o *options) error {
		o.hostKeyPrompt = f
		return nil
	})
}

func buildOptions(opts []Option) (*options, error) {
	o := &options{}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt.apply(o); err != nil {
			return nil, fmt.Errorf("ssh: %w", err)
		}
	}
	return o, nil
}

// fill sets defaults for what the caller left unset.
func (o *options) fill() error {
	if o.user == "" {
		u, err := currentUser()
		if err != nil {
			return fmt.Errorf("ssh: no user given and the current user is unknown: %w", err)
		}
		o.user = u
	}
	if o.verifier == nil {
		kh, err := hostkey.DefaultKnownHosts()
		if err != nil {
			return fmt.Errorf("ssh: %w", err)
		}
		o.verifier = kh
	}
	if o.profile.IsZero() {
		o.profile = algo.Modern()
	}
	if o.dialer == nil {
		o.dialer = &net.Dialer{}
	}
	if o.observer == nil {
		o.observer = observe.Multi()
	}
	return nil
}

// inherit returns options for a jump hop: the hop's own options over the
// destination's, without the destination's jump chain.
func (o *options) inherit(hop []Option) (*options, error) {
	h := *o
	h.jumps = nil
	h.auth = nil
	for _, opt := range hop {
		if opt == nil {
			continue
		}
		if err := opt.apply(&h); err != nil {
			return nil, fmt.Errorf("ssh: jump: %w", err)
		}
	}
	if h.auth == nil {
		h.auth = o.auth
	}
	return &h, nil
}

func currentUser() (string, error) {
	if u, err := user.Current(); err == nil && u.Username != "" {
		name := u.Username
		// Windows: DOMAIN\user
		if i := strings.LastIndexByte(name, '\\'); i >= 0 {
			name = name[i+1:]
		}
		return name, nil
	}
	for _, env := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := os.Getenv(env); v != "" {
			return v, nil
		}
	}
	return "", errors.New("cannot determine user name")
}
