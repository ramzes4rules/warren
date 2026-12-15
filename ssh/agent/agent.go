package agent

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
	"time"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	xagent "github.com/ramzes4rules/warren/internal/xssh/agent"
	"github.com/ramzes4rules/warren/ssh/keys"
)

func init() {
	bridge.AgentToX = func(v any) xagent.Agent { return v.(*Agent).a }
}

// ErrNoAgent is returned by Dial when no agent is configured or running.
var ErrNoAgent = errors.New("agent: no SSH agent available")

// Agent is a connection to an SSH agent, or an in-memory keyring.
// It is safe for concurrent use.
type Agent struct {
	a xagent.Agent

	mu   sync.Mutex // serialises requests on conn and guards deadlines
	conn io.Closer
	dl   interface{ SetDeadline(time.Time) error }
}

// Key is a key held by an agent.
type Key struct {
	PublicKey keys.PublicKey
	Comment   string
}

// Dial connects to the user's agent: $SSH_AUTH_SOCK on every OS; on
// Windows without it, the Win32-OpenSSH agent pipe and then Pageant.
func Dial(ctx context.Context) (*Agent, error) {
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		return DialAddr(ctx, sock)
	}
	return dialDefault(ctx)
}

// DialAddr connects to an agent at a Unix socket path or, on Windows, a
// named pipe path (\\.\pipe\...).
func DialAddr(ctx context.Context, addr string) (*Agent, error) {
	conn, err := dialAddr(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("agent: %s: %w", addr, err)
	}
	return newClient(conn), nil
}

func newClient(conn io.ReadWriteCloser) *Agent {
	a := &Agent{a: xagent.NewClient(conn), conn: conn}
	if d, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		a.dl = d
	}
	return a
}

// NewKeyring returns an in-memory agent. Applications use it to forward
// keys they hold themselves, without a system agent.
func NewKeyring() *Agent {
	return &Agent{a: xagent.NewKeyring()}
}

// call runs f with the context deadline applied to the connection, when
// the connection supports deadlines. Cancellation interrupts a stuck agent.
func (a *Agent) call(ctx context.Context, f func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dl != nil {
		stop := context.AfterFunc(ctx, func() { _ = a.dl.SetDeadline(time.Unix(1, 0)) })
		defer func() {
			stop()
			_ = a.dl.SetDeadline(time.Time{})
		}()
	}
	err := f()
	if ctxErr := ctx.Err(); ctxErr != nil && err != nil {
		return ctxErr
	}
	return err
}

// Keys lists the keys the agent holds.
func (a *Agent) Keys(ctx context.Context) ([]Key, error) {
	var list []*xagent.Key
	err := a.call(ctx, func() (err error) { list, err = a.a.List(); return })
	if err != nil {
		return nil, fmt.Errorf("agent: list: %w", err)
	}
	out := make([]Key, 0, len(list))
	for _, k := range list {
		pk, err := xssh.ParsePublicKey(k.Marshal())
		if err != nil {
			continue // unknown key type (e.g. newer than this library)
		}
		out = append(out, Key{PublicKey: bridge.PublicKeyFromX(pk).(keys.PublicKey), Comment: k.Comment})
	}
	return out, nil
}

// Signers returns a signer for each agent key. Signing is done by the agent;
// private keys never leave it.
func (a *Agent) Signers(ctx context.Context) ([]keys.Signer, error) {
	var list []xssh.Signer
	err := a.call(ctx, func() (err error) { list, err = a.a.Signers(); return })
	if err != nil {
		return nil, fmt.Errorf("agent: signers: %w", err)
	}
	out := make([]keys.Signer, 0, len(list))
	for _, s := range list {
		out = append(out, bridge.SignerFromX(&lockedSigner{s: s, mu: &a.mu}).(keys.Signer))
	}
	return out, nil
}

// lockedSigner serialises signing with other requests on the connection.
type lockedSigner struct {
	s  xssh.Signer
	mu *sync.Mutex
}

func (l *lockedSigner) PublicKey() xssh.PublicKey { return l.s.PublicKey() }

func (l *lockedSigner) Sign(rand io.Reader, data []byte) (*xssh.Signature, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.s.Sign(rand, data)
}

func (l *lockedSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*xssh.Signature, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if as, ok := l.s.(xssh.AlgorithmSigner); ok {
		return as.SignWithAlgorithm(rand, data, algorithm)
	}
	return l.s.Sign(rand, data)
}

// Algorithms keeps the signature algorithm choice of the agent signer
// (rsa-sha2-256/512 for RSA keys).
func (l *lockedSigner) Algorithms() []string {
	if m, ok := l.s.(xssh.MultiAlgorithmSigner); ok {
		return m.Algorithms()
	}
	return []string{l.s.PublicKey().Type()}
}

// AddedKey is a private key to add to an agent.
type AddedKey struct {
	// PrivateKey: *rsa.PrivateKey, *ecdsa.PrivateKey or ed25519.PrivateKey.
	PrivateKey crypto.PrivateKey
	// Certificate, if set, is added together with the key.
	Certificate keys.PublicKey
	Comment     string
	// Lifetime > 0: the agent forgets the key after this long.
	Lifetime time.Duration
	// ConfirmBeforeUse: the agent asks the user before each signature.
	ConfirmBeforeUse bool
}

// lifetimeSecs converts a lifetime for the agent protocol, which carries
// seconds in a uint32; longer lifetimes are capped, negative ones mean none.
func lifetimeSecs(d time.Duration) uint32 {
	s := d / time.Second
	switch {
	case s <= 0:
		return 0
	case s > math.MaxUint32:
		return math.MaxUint32
	}
	return uint32(s) // #nosec G115 -- bounded above
}

// Add adds a key to the agent.
func (a *Agent) Add(ctx context.Context, k AddedKey) error {
	ak := xagent.AddedKey{
		PrivateKey:       k.PrivateKey,
		Comment:          k.Comment,
		LifetimeSecs:     lifetimeSecs(k.Lifetime),
		ConfirmBeforeUse: k.ConfirmBeforeUse,
	}
	if !k.Certificate.IsZero() {
		cert, ok := bridge.PublicKeyToX(k.Certificate).(*xssh.Certificate)
		if !ok {
			return errors.New("agent: Certificate is not a certificate")
		}
		ak.Certificate = cert
	}
	if err := a.call(ctx, func() error { return a.a.Add(ak) }); err != nil {
		return fmt.Errorf("agent: add: %w", err)
	}
	return nil
}

// Remove removes one key.
func (a *Agent) Remove(ctx context.Context, key keys.PublicKey) error {
	if err := a.call(ctx, func() error { return a.a.Remove(bridge.PublicKeyToX(key)) }); err != nil {
		return fmt.Errorf("agent: remove: %w", err)
	}
	return nil
}

// RemoveAll removes every key.
func (a *Agent) RemoveAll(ctx context.Context) error {
	if err := a.call(ctx, a.a.RemoveAll); err != nil {
		return fmt.Errorf("agent: remove all: %w", err)
	}
	return nil
}

// Close closes the connection to the agent. A keyring has nothing to close.
func (a *Agent) Close() error {
	if a.conn == nil {
		return nil
	}
	return a.conn.Close()
}
