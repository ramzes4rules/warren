package hostkey

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	"github.com/ramzes4rules/warren/internal/xssh/knownhosts"
	"github.com/ramzes4rules/warren/ssh/keys"
)

// TOFUFunc decides whether to trust a host seen for the first time. It is
// called only for hosts without any known key, never for a changed key.
// Returning true records the key in the first known_hosts file.
type TOFUFunc func(ctx context.Context, host string, key keys.PublicKey) (accept bool, err error)

// KnownHosts verifies host keys against OpenSSH known_hosts files: plain
// and hashed host names, wildcards, @cert-authority and @revoked markers.
// It is safe for concurrent use.
type KnownHosts struct {
	files []string
	tofu  TOFUFunc
	hash  bool

	mu sync.RWMutex
	cb xssh.HostKeyCallback
}

// NewKnownHosts loads the given files. Missing files are allowed (they may
// be created by TOFU); the first file is the one new keys are written to.
func NewKnownHosts(files ...string) (*KnownHosts, error) {
	if len(files) == 0 {
		return nil, errors.New("hostkey: no known_hosts files")
	}
	kh := &KnownHosts{files: slices.Clone(files)}
	if err := kh.reload(); err != nil {
		return nil, err
	}
	return kh, nil
}

// DefaultKnownHosts loads the files OpenSSH uses by default:
// ~/.ssh/known_hosts, ~/.ssh/known_hosts2 and the system-wide
// ssh_known_hosts.
func DefaultKnownHosts() (*KnownHosts, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("hostkey: %w", err)
	}
	return NewKnownHosts(
		filepath.Join(home, ".ssh", "known_hosts"),
		filepath.Join(home, ".ssh", "known_hosts2"),
		systemKnownHosts(),
	)
}

// WithTOFU returns kh with a trust-on-first-use callback.
func (kh *KnownHosts) WithTOFU(f TOFUFunc) *KnownHosts {
	kh.mu.Lock()
	defer kh.mu.Unlock()
	kh.tofu = f
	return kh
}

// WithHashedHosts makes keys accepted through TOFU be written with hashed
// host names, like OpenSSH's HashKnownHosts yes.
func (kh *KnownHosts) WithHashedHosts(on bool) *KnownHosts {
	kh.mu.Lock()
	defer kh.mu.Unlock()
	kh.hash = on
	return kh
}

func (kh *KnownHosts) reload() error {
	var existing []string
	for _, f := range kh.files {
		if _, err := os.Stat(f); err == nil {
			existing = append(existing, f)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("hostkey: %w", err)
		}
	}
	cb, err := knownhosts.New(existing...)
	if err != nil {
		return fmt.Errorf("hostkey: %w", err)
	}
	kh.mu.Lock()
	kh.cb = cb
	kh.mu.Unlock()
	return nil
}

// Verify implements Verifier.
func (kh *KnownHosts) Verify(ctx context.Context, host string, remote net.Addr, key keys.PublicKey) error {
	kh.mu.RLock()
	cb, tofu, hash := kh.cb, kh.tofu, kh.hash
	kh.mu.RUnlock()

	err := cb(host, remote, bridge.PublicKeyToX(key))
	if err == nil {
		return nil
	}

	var revoked *knownhosts.RevokedError
	if errors.As(err, &revoked) {
		return &HostKeyError{Host: host, Key: key, Revoked: true}
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) {
		// Certificate problems (expired, wrong principal, unknown CA).
		return &HostKeyError{Host: host, Key: key, Err: err}
	}
	if len(keyErr.Want) > 0 {
		return &HostKeyError{Host: host, Key: key, Want: wantKeys(keyErr.Want)}
	}

	// Unknown host.
	if tofu == nil {
		return &HostKeyError{Host: host, Key: key, Unknown: true}
	}
	accept, err := tofu(ctx, host, key)
	if err != nil {
		return &HostKeyError{Host: host, Key: key, Unknown: true, Err: err}
	}
	if !accept {
		return &HostKeyError{Host: host, Key: key, Unknown: true}
	}
	if err := kh.add(host, key, hash); err != nil {
		return &HostKeyError{Host: host, Key: key, Unknown: true, Err: err}
	}
	return nil
}

// Add records a key for host in the first known_hosts file.
func (kh *KnownHosts) Add(host string, key keys.PublicKey) error {
	kh.mu.RLock()
	hash := kh.hash
	kh.mu.RUnlock()
	return kh.add(host, key, hash)
}

func (kh *KnownHosts) add(host string, key keys.PublicKey, hash bool) error {
	addr := knownhosts.Normalize(host)
	if hash {
		addr = knownhosts.HashHostname(addr)
	}
	line := knownhosts.Line([]string{addr}, bridge.PublicKeyToX(key)) + "\n"

	path := kh.files[0]
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("hostkey: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the caller's known_hosts
	if err != nil {
		return fmt.Errorf("hostkey: %w", err)
	}
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		return fmt.Errorf("hostkey: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("hostkey: %w", err)
	}
	return kh.reload()
}

// probeKey is a fixed key that is never in a known_hosts file: checking it
// makes the knownhosts database list the keys it knows for a host.
var probeKey = func() xssh.PublicKey {
	k, err := xssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	if err != nil {
		panic(err)
	}
	return k
}()

// probeAddr stands in for the remote address. knownhosts also checks keys
// recorded for the remote IP; a reserved TEST-NET address matches nothing.
var probeAddr = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 22}

// HostKeyAlgorithms implements AlgorithmHinter: the algorithms of the keys
// recorded for host.
func (kh *KnownHosts) HostKeyAlgorithms(host string) []string {
	kh.mu.RLock()
	cb := kh.cb
	kh.mu.RUnlock()

	var keyErr *knownhosts.KeyError
	if err := cb(host, probeAddr, probeKey); !errors.As(err, &keyErr) {
		return nil
	}
	var algos []string
	for _, w := range keyErr.Want {
		for _, a := range algorithmsForKeyType(w.Key.Type()) {
			if !slices.Contains(algos, a) {
				algos = append(algos, a)
			}
		}
	}
	return algos
}

func algorithmsForKeyType(t string) []string {
	if t == xssh.KeyAlgoRSA {
		return []string{xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256, xssh.KeyAlgoRSA}
	}
	return []string{t}
}

func wantKeys(known []knownhosts.KnownKey) []keys.PublicKey {
	out := make([]keys.PublicKey, 0, len(known))
	for _, k := range known {
		out = append(out, bridge.PublicKeyFromX(k.Key).(keys.PublicKey))
	}
	return out
}
