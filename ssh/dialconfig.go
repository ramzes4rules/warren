package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/config"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/keys"
)

// ErrProxyCommand: the host's config sets ProxyCommand, which this library
// does not run. Use ProxyJump, or WithDialer for a custom transport.
var ErrProxyCommand = errors.New("ssh: ProxyCommand is not supported")

// maxJumpHops bounds ProxyJump chains (including jump hosts' own ProxyJump).
const maxJumpHops = 8

// DialConfig connects to alias as configured in cfg (see package config):
// HostName, Port, User, IdentityFile/CertificateFile, IdentityAgent,
// IdentitiesOnly, ProxyJump (each hop resolved through cfg too), known
// hosts files and StrictHostKeyChecking, algorithm lists, ServerAlive*,
// ConnectTimeout, ForwardAgent and PreferredAuthentications.
//
// opts take precedence over the config. Methods from WithAuth are tried
// after the config's public keys. Differences from OpenSSH:
//   - ProxyCommand is refused (ErrProxyCommand).
//   - StrictHostKeyChecking no/off still rejects a changed host key; it only
//     accepts unknown hosts.
//   - GSSAPIAuthentication is not applied automatically: pass
//     gssapi.Method() with WithAuth so Kerberos stays an optional dependency.
//   - Match exec never matches.
func DialConfig(ctx context.Context, alias string, cfg *config.Config, opts ...Option) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("ssh: DialConfig: nil config")
	}
	caller, err := buildOptions(opts)
	if err != nil {
		return nil, err
	}
	var ropts []config.ResolveOption
	if caller.user != "" {
		ropts = append(ropts, config.WithUser(caller.user))
	}
	h, err := cfg.Resolve(alias, ropts...)
	if err != nil {
		return nil, fmt.Errorf("ssh: %w", err)
	}
	o, err := configOptions(ctx, cfg, h, caller, true)
	if err != nil {
		return nil, err
	}
	if err := o.fill(); err != nil {
		return nil, err
	}
	return dial(ctx, hostAddr(h), o)
}

func hostAddr(h *config.Host) string {
	return net.JoinHostPort(h.Hostname, strconv.Itoa(h.Port))
}

// configOptions merges a resolved host with the caller's options; the
// caller wins. For jump hosts (destination false) only prompts, the base
// algorithm profile and observers are taken from the caller.
func configOptions(ctx context.Context, cfg *config.Config, h *config.Host, caller *options, destination bool) (*options, error) {
	if h.ProxyCommand != "" {
		return nil, fmt.Errorf("%w (host %s: %s)", ErrProxyCommand, h.Alias, h.ProxyCommand)
	}
	o := &options{}
	if destination {
		*o = *caller
		o.auth = nil
	} else {
		o.passphrase, o.hostKeyPrompt = caller.passphrase, caller.hostKeyPrompt
		o.observer, o.profile, o.clientVersion = caller.observer, caller.profile, caller.clientVersion
	}

	o.cleanup = &cleanups{}
	if o.user == "" {
		o.user = h.User
	}

	if o.verifier == nil {
		v, err := configVerifier(h, o.hostKeyPrompt)
		if err != nil {
			return nil, err
		}
		o.verifier = v
	}

	base := o.profile
	if base.IsZero() {
		base = algo.Modern()
	}
	p, err := h.Algorithms(base)
	if err != nil {
		return nil, fmt.Errorf("ssh: host %s: %w", h.Alias, err)
	}
	o.profile = p

	if o.dialer == nil && h.ConnectTimeout > 0 {
		o.dialer = &net.Dialer{Timeout: h.ConnectTimeout}
	}
	if o.keepalive == 0 && h.ServerAliveInterval > 0 && h.ServerAliveCountMax > 0 {
		o.keepalive, o.keepaliveMax = h.ServerAliveInterval, h.ServerAliveCountMax
	}

	// Public keys from the agent and identity files come first, then the
	// caller's methods.
	var methods []auth.Method
	if h.PubkeyAuthentication {
		methods = append(methods, configKeys(h, o))
	}
	methods = append(methods, caller.auth...)
	if !destination {
		methods = slices.DeleteFunc(methods, func(m auth.Method) bool { return m.Name() != "publickey" })
	}
	o.auth = sortByPreference(methods, h.PreferredAuthentications)

	if destination && h.ForwardAgent && o.forwardAgent == nil {
		if a, err := dialAgent(ctx, h); err == nil && a != nil {
			o.forwardAgent, o.ownsAgent = a, true
		}
	}

	if destination && len(o.jumps) == 0 && len(h.ProxyJump) > 0 {
		hops, err := jumpChain(ctx, cfg, h, caller, 0)
		if err != nil {
			return nil, err
		}
		o.jumps = hops
	}
	return o, nil
}

func configVerifier(h *config.Host, prompt hostkey.TOFUFunc) (hostkey.Verifier, error) {
	files := slices.Concat(h.UserKnownHostsFiles, h.GlobalKnownHostsFiles)
	if len(files) == 0 {
		return nil, fmt.Errorf("ssh: host %s: no known_hosts files configured", h.Alias)
	}
	kh, err := hostkey.NewKnownHosts(files...)
	if err != nil {
		return nil, err
	}
	kh.WithHashedHosts(h.HashKnownHosts)
	acceptAll := func(context.Context, string, keys.PublicKey) (bool, error) { return true, nil }
	switch h.StrictHostKeyChecking {
	case "accept-new", "no", "off":
		kh.WithTOFU(acceptAll)
	case "ask":
		if prompt != nil {
			kh.WithTOFU(prompt)
		}
	}
	return kh, nil
}

// configKeys authenticates with agent keys and identity files, loaded only
// when the server offers public key authentication.
func configKeys(h *config.Host, o *options) auth.Method {
	return auth.PublicKeysCallback(func(ctx context.Context) ([]keys.Signer, error) {
		var out []keys.Signer
		seen := func(k keys.PublicKey) bool {
			return slices.ContainsFunc(out, func(s keys.Signer) bool { return s.PublicKey().Equal(k) })
		}

		// Public halves of identity files, for IdentitiesOnly filtering.
		var wanted []keys.PublicKey
		for _, f := range slices.Concat(h.IdentityFiles, h.CertificateFiles) {
			for _, p := range []string{f, f + ".pub"} {
				if data, err := os.ReadFile(p); err == nil { // #nosec G304 -- paths come from the user's ssh_config
					if k, _, err := keys.ParseAuthorizedKey(data); err == nil {
						wanted = append(wanted, k)
					}
				}
			}
		}

		if a, err := dialAgent(ctx, h); err == nil && a != nil {
			o.cleanup.add(func() { _ = a.Close() })
			signers, err := a.Signers(ctx)
			if err == nil {
				for _, s := range signers {
					k := s.PublicKey()
					if c, ok := k.Certificate(); ok {
						k = c.Key
					}
					if h.IdentitiesOnly && !slices.ContainsFunc(wanted, func(w keys.PublicKey) bool {
						if c, ok := w.Certificate(); ok {
							w = c.Key
						}
						return w.Equal(k)
					}) {
						continue
					}
					out = append(out, s)
				}
			}
		}

		for _, path := range h.IdentityFiles {
			if _, err := os.Stat(path); err != nil {
				continue // defaults that do not exist, as in OpenSSH
			}
			var prompt func() ([]byte, error)
			if o.passphrase != nil {
				prompt = func() ([]byte, error) { return o.passphrase(ctx, path) }
			}
			s, err := keys.LoadIdentityFile(path, prompt)
			if errors.Is(err, keys.ErrPassphraseRequired) {
				continue // encrypted and no prompt: rely on the agent
			}
			if err != nil {
				return nil, err
			}
			if !seen(s.PublicKey()) {
				out = append(out, s)
			}
			// CertificateFile entries matching this key.
			for _, cf := range h.CertificateFiles {
				data, err := os.ReadFile(cf) // #nosec G304 -- paths come from the user's ssh_config
				if err != nil {
					continue
				}
				cert, _, err := keys.ParseAuthorizedKey(data)
				if err != nil {
					continue
				}
				if c, ok := cert.Certificate(); ok && c.Key.Equal(s.PublicKey()) {
					if cs, err := keys.NewCertSigner(cert, s); err == nil && !seen(cs.PublicKey()) {
						out = append(out, cs)
					}
				}
			}
		}
		return out, nil
	})
}

// dialAgent connects to the agent named by IdentityAgent; nil when there
// is none.
func dialAgent(ctx context.Context, h *config.Host) (*agent.Agent, error) {
	switch h.IdentityAgent {
	case "none":
		return nil, nil
	case "":
		a, err := agent.Dial(ctx)
		if errors.Is(err, agent.ErrNoAgent) {
			return nil, nil
		}
		return a, err
	default:
		return agent.DialAddr(ctx, h.IdentityAgent)
	}
}

func sortByPreference(methods []auth.Method, preferred []string) []auth.Method {
	if len(preferred) == 0 {
		return methods
	}
	rank := func(m auth.Method) int {
		if i := slices.Index(preferred, m.Name()); i >= 0 {
			return i
		}
		return len(preferred)
	}
	out := slices.Clone(methods)
	slices.SortStableFunc(out, func(a, b auth.Method) int { return rank(a) - rank(b) })
	return out
}

// jumpChain turns ProxyJump into hops, resolving each through cfg. A jump
// host's own ProxyJump is put before it, as OpenSSH does recursively.
func jumpChain(ctx context.Context, cfg *config.Config, h *config.Host, caller *options, depth int) ([]Jump, error) {
	var hops []Jump
	for _, spec := range h.ProxyJump {
		if depth+len(hops) >= maxJumpHops {
			return nil, fmt.Errorf("ssh: ProxyJump chain for %s is longer than %d hops", h.Alias, maxJumpHops)
		}
		user, hostPort := "", spec
		if i := strings.LastIndexByte(spec, '@'); i >= 0 {
			user, hostPort = spec[:i], spec[i+1:]
		}
		host, port := hostPort, ""
		if hh, pp, err := net.SplitHostPort(hostPort); err == nil {
			host, port = hh, pp
		}
		var ropts []config.ResolveOption
		if user != "" {
			ropts = append(ropts, config.WithUser(user))
		}
		hh, err := cfg.Resolve(host, ropts...)
		if err != nil {
			return nil, fmt.Errorf("ssh: jump host %s: %w", spec, err)
		}
		if port != "" {
			p, err := strconv.Atoi(port)
			if err != nil {
				return nil, fmt.Errorf("ssh: jump host %s: bad port", spec)
			}
			hh.Port = p
		}
		if len(hh.ProxyJump) > 0 && !slices.Contains(hh.ProxyJump, spec) {
			inner, err := jumpChain(ctx, cfg, hh, caller, depth+len(hops)+1)
			if err != nil {
				return nil, err
			}
			hops = append(hops, inner...)
		}
		ho, err := configOptions(ctx, cfg, hh, caller, false)
		if err != nil {
			return nil, fmt.Errorf("ssh: jump host %s: %w", spec, err)
		}
		hops = append(hops, Jump{Addr: hostAddr(hh), Options: []Option{optionsSnapshot(ho)}})
	}
	return hops, nil
}

// optionsSnapshot applies a fully built options value to a hop.
func optionsSnapshot(src *options) Option {
	return optionFunc(func(o *options) error {
		*o = *src
		o.jumps = nil
		return nil
	})
}
