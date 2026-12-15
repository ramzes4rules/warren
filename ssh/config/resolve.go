package config

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Host is the configuration resolved for one host, with OpenSSH defaults
// filled in and tokens (%h, %p, %r, %u, %d, %n, ~, ${VAR}) expanded.
type Host struct {
	// Alias is the name given to Resolve (OpenSSH's "original host").
	Alias    string
	Hostname string
	Port     int
	User     string

	IdentityFiles    []string
	CertificateFiles []string
	IdentitiesOnly   bool
	// IdentityAgent: "" (use $SSH_AUTH_SOCK), "none", or a socket/pipe path.
	IdentityAgent string

	// ProxyJump hops as written ("[user@]host[:port]"); nil when unset or "none".
	ProxyJump []string
	// ProxyCommand as written; "" when unset or "none". Not supported by the
	// ssh package: DialConfig refuses hosts that set it.
	ProxyCommand string

	UserKnownHostsFiles   []string
	GlobalKnownHostsFiles []string
	// StrictHostKeyChecking: "yes", "no", "ask" (default), "accept-new", "off".
	StrictHostKeyChecking string
	HashKnownHosts        bool

	// Raw algorithm lists with OpenSSH modifiers (+, -, ^); "" when unset.
	// See Algorithms.
	KexAlgorithms     string
	Ciphers           string
	MACs              string
	HostKeyAlgorithms string

	ServerAliveInterval time.Duration
	ServerAliveCountMax int
	ConnectTimeout      time.Duration

	ForwardAgent                 bool
	PreferredAuthentications     []string
	PubkeyAuthentication         bool
	PasswordAuthentication       bool
	KbdInteractiveAuthentication bool
	GSSAPIAuthentication         bool
	GSSAPIDelegateCredentials    bool
	BatchMode                    bool

	SendEnv []string
	SetEnv  map[string]string

	values map[string][]string
}

// Get returns the raw arguments of any keyword (lower or mixed case) as
// resolved for the host, before defaults and token expansion. For
// accumulating keywords (IdentityFile, ...) the values of all lines are
// concatenated.
func (h *Host) Get(keyword string) []string {
	return h.values[strings.ToLower(keyword)]
}

// accumulating keywords collect every value instead of the first.
var accumulating = map[string]bool{
	"identityfile": true, "certificatefile": true, "localforward": true,
	"remoteforward": true, "dynamicforward": true, "sendenv": true, "setenv": true,
}

// ResolveOption adjusts Resolve.
type ResolveOption func(*resolveState)

// WithUser sets the remote user as given on the command line (ssh -l),
// which overrides User lines and is visible to Match user.
func WithUser(u string) ResolveOption { return func(s *resolveState) { s.cmdUser = u } }

// WithLocalUser overrides the local user name (default: the current user).
func WithLocalUser(u string) ResolveOption { return func(s *resolveState) { s.localUser = u } }

// WithHome overrides the home directory used for ~ and %d (tests).
func WithHome(dir string) ResolveOption { return func(s *resolveState) { s.home = dir } }

type resolveState struct {
	alias, cmdUser, localUser, home string
	values                          map[string][]string
	evaluated                       map[*condition]bool
	setenvSeen                      map[string]bool
}

// Resolve returns the configuration for alias, the host name as typed by
// the user (it may be an alias that sets HostName).
func (c *Config) Resolve(alias string, opts ...ResolveOption) (*Host, error) {
	if alias == "" {
		return nil, errors.New("config: empty host")
	}
	st := &resolveState{
		alias: alias, values: map[string][]string{},
		evaluated: map[*condition]bool{}, setenvSeen: map[string]bool{},
	}
	for _, o := range opts {
		o(st)
	}
	if st.localUser == "" {
		st.localUser = localUserName()
	}
	if st.home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		st.home = h
	}

	for _, l := range c.lines {
		if !st.active(l.cond) {
			continue
		}
		if l.key == "setenv" {
			for _, kv := range l.args {
				name, _, _ := strings.Cut(kv, "=")
				if !st.setenvSeen[name] {
					st.setenvSeen[name] = true
					st.values["setenv"] = append(st.values["setenv"], kv)
				}
			}
			continue
		}
		if accumulating[l.key] {
			st.values[l.key] = append(st.values[l.key], l.args...)
			continue
		}
		if _, set := st.values[l.key]; !set {
			st.values[l.key] = l.args
		}
	}
	return st.host()
}

// active evaluates a condition once, when its first line is reached, as
// OpenSSH evaluates a Match line when it reads it.
func (st *resolveState) active(c *condition) bool {
	if c == nil {
		return true
	}
	if v, ok := st.evaluated[c]; ok {
		return v
	}
	v := st.active(c.parent) && st.eval(c)
	st.evaluated[c] = v
	return v
}

func (st *resolveState) eval(c *condition) bool {
	if !c.match {
		return matchList(c.patterns, st.alias)
	}
	for _, cr := range c.criteria {
		var ok bool
		switch cr.name {
		case "all", "final":
			// One pass is the final pass.
			ok = true
		case "canonical":
			ok = false // hostname canonicalisation is not implemented
		case "host":
			ok = matchList(cr.arg, st.currentHostname())
		case "originalhost":
			ok = matchList(cr.arg, st.alias)
		case "user":
			ok = matchList(cr.arg, st.currentUser())
		case "localuser":
			ok = matchList(cr.arg, st.localUser)
		default:
			ok = false // exec and network criteria never match
		}
		if cr.negate {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

func (st *resolveState) currentHostname() string {
	if v := st.values["hostname"]; len(v) > 0 {
		return expandHostname(v[0], st.alias)
	}
	return st.alias
}

func (st *resolveState) currentUser() string {
	if st.cmdUser != "" {
		return st.cmdUser
	}
	if v := st.values["user"]; len(v) > 0 {
		return v[0]
	}
	return st.localUser
}

func (st *resolveState) first(key, def string) string {
	if v := st.values[key]; len(v) > 0 {
		return v[0]
	}
	return def
}

func (st *resolveState) yesno(key string, def bool) (bool, error) {
	v := st.first(key, "")
	switch strings.ToLower(v) {
	case "":
		return def, nil
	case "yes", "true", "unbound", "host-bound": // PubkeyAuthentication modes
		return true, nil
	case "no", "false":
		return false, nil
	}
	return false, fmt.Errorf("config: %s: expected yes or no, got %q", key, v)
}

func (st *resolveState) host() (*Host, error) {
	h := &Host{Alias: st.alias, values: st.values}
	h.Hostname = st.currentHostname()
	h.User = st.currentUser()

	h.Port = 22
	if v := st.first("port", ""); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("config: bad Port %q", v)
		}
		h.Port = p
	}

	tok := st.tokens(h)
	expandAll := func(list []string) ([]string, error) {
		out := make([]string, 0, len(list))
		for _, v := range list {
			e, err := expandPath(v, tok, st.home)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		return out, nil
	}

	var err error
	idFiles := st.values["identityfile"]
	if len(idFiles) == 0 {
		idFiles = []string{"~/.ssh/id_rsa", "~/.ssh/id_ecdsa", "~/.ssh/id_ecdsa_sk", "~/.ssh/id_ed25519", "~/.ssh/id_ed25519_sk"}
	}
	if h.IdentityFiles, err = expandAll(idFiles); err != nil {
		return nil, err
	}
	if h.CertificateFiles, err = expandAll(st.values["certificatefile"]); err != nil {
		return nil, err
	}
	if v := st.first("identityagent", ""); v != "" && v != "SSH_AUTH_SOCK" {
		if v == "none" {
			h.IdentityAgent = "none"
		} else if h.IdentityAgent, err = expandPath(v, tok, st.home); err != nil {
			return nil, err
		}
	}

	if v := st.values["proxyjump"]; len(v) > 0 && !strings.EqualFold(v[0], "none") {
		for _, hop := range strings.Split(strings.Join(v, ","), ",") {
			if hop = strings.TrimSpace(hop); hop != "" {
				h.ProxyJump = append(h.ProxyJump, hop)
			}
		}
	}
	if v := st.values["proxycommand"]; len(v) > 0 && !strings.EqualFold(v[0], "none") {
		h.ProxyCommand = strings.Join(v, " ")
	}

	ukh := st.values["userknownhostsfile"]
	if len(ukh) == 0 {
		ukh = []string{"~/.ssh/known_hosts", "~/.ssh/known_hosts2"}
	}
	if !(len(ukh) == 1 && ukh[0] == "none") {
		if h.UserKnownHostsFiles, err = expandAll(ukh); err != nil {
			return nil, err
		}
	}
	gkh := st.values["globalknownhostsfile"]
	if len(gkh) == 0 {
		gkh = defaultGlobalKnownHosts()
	}
	if !(len(gkh) == 1 && gkh[0] == "none") {
		if h.GlobalKnownHostsFiles, err = expandAll(gkh); err != nil {
			return nil, err
		}
	}

	h.StrictHostKeyChecking = strings.ToLower(st.first("stricthostkeychecking", "ask"))
	switch h.StrictHostKeyChecking {
	case "yes", "no", "ask", "accept-new", "off":
	case "true":
		h.StrictHostKeyChecking = "yes"
	case "false":
		h.StrictHostKeyChecking = "no"
	default:
		return nil, fmt.Errorf("config: bad StrictHostKeyChecking %q", h.StrictHostKeyChecking)
	}

	h.KexAlgorithms = st.first("kexalgorithms", "")
	h.Ciphers = st.first("ciphers", "")
	h.MACs = st.first("macs", "")
	h.HostKeyAlgorithms = st.first("hostkeyalgorithms", "")

	if h.ServerAliveInterval, err = st.seconds("serveraliveinterval"); err != nil {
		return nil, err
	}
	if h.ConnectTimeout, err = st.seconds("connecttimeout"); err != nil {
		return nil, err
	}
	h.ServerAliveCountMax = 3
	if v := st.first("serveralivecountmax", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("config: bad ServerAliveCountMax %q", v)
		}
		h.ServerAliveCountMax = n
	}

	if v := st.values["preferredauthentications"]; len(v) > 0 {
		h.PreferredAuthentications = strings.Split(strings.Join(v, ","), ",")
	}
	if v := st.first("forwardagent", ""); v != "" {
		// "yes" or an agent socket path both enable forwarding.
		h.ForwardAgent = !strings.EqualFold(v, "no")
	}
	bools := []struct {
		key string
		def bool
		dst *bool
	}{
		{"hashknownhosts", false, &h.HashKnownHosts},
		{"identitiesonly", false, &h.IdentitiesOnly},
		{"pubkeyauthentication", true, &h.PubkeyAuthentication},
		{"passwordauthentication", true, &h.PasswordAuthentication},
		{"kbdinteractiveauthentication", true, &h.KbdInteractiveAuthentication},
		{"gssapiauthentication", false, &h.GSSAPIAuthentication},
		{"gssapidelegatecredentials", false, &h.GSSAPIDelegateCredentials},
		{"batchmode", false, &h.BatchMode},
	}
	for _, b := range bools {
		if *b.dst, err = st.yesno(b.key, b.def); err != nil {
			return nil, err
		}
	}
	// ChallengeResponseAuthentication is the old name of KbdInteractive.
	if _, set := st.values["kbdinteractiveauthentication"]; !set {
		if h.KbdInteractiveAuthentication, err = st.yesno("challengeresponseauthentication", true); err != nil {
			return nil, err
		}
	}

	h.SendEnv = st.values["sendenv"]
	for _, kv := range st.values["setenv"] {
		if h.SetEnv == nil {
			h.SetEnv = map[string]string{}
		}
		name, value, _ := strings.Cut(kv, "=")
		h.SetEnv[name] = value
	}
	return h, nil
}

func (st *resolveState) seconds(key string) (time.Duration, error) {
	v := st.first(key, "")
	if v == "" || v == "none" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("config: bad %s %q", key, v)
	}
	return time.Duration(n) * time.Second, nil
}

func (st *resolveState) tokens(h *Host) map[byte]string {
	local, _ := os.Hostname()
	short, _, _ := strings.Cut(local, ".")
	uid := ""
	if u, err := user.Current(); err == nil {
		uid = u.Uid
	}
	return map[byte]string{
		'%': "%",
		'd': st.home,
		'h': h.Hostname,
		'i': uid,
		'L': short,
		'l': local,
		'n': st.alias,
		'p': strconv.Itoa(h.Port),
		'r': h.User,
		'u': st.localUser,
	}
}

func expandHostname(v, alias string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '%' && i+1 < len(v) {
			switch v[i+1] {
			case 'h':
				b.WriteString(alias)
				i++
				continue
			case '%':
				b.WriteByte('%')
				i++
				continue
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expandPath(v string, tok map[byte]string, home string) (string, error) {
	var missing string
	v = envRef.ReplaceAllStringFunc(v, func(m string) string {
		name := m[2 : len(m)-1]
		val, ok := os.LookupEnv(name)
		if !ok {
			missing = name
		}
		return val
	})
	if missing != "" {
		return "", fmt.Errorf("config: environment variable ${%s} is not set", missing)
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] != '%' {
			b.WriteByte(v[i])
			continue
		}
		if i+1 >= len(v) {
			return "", fmt.Errorf("config: %q ends with %%", v)
		}
		val, ok := tok[v[i+1]]
		if !ok {
			return "", fmt.Errorf("config: unsupported token %%%c in %q", v[i+1], v)
		}
		b.WriteString(val)
		i++
	}
	return filepath.Clean(expandTilde(b.String(), home)), nil
}

func localUserName() string {
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndexByte(name, '\\'); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	return os.Getenv("USER")
}

// matchList implements OpenSSH's pattern lists: any positive pattern must
// match and no negated pattern ("!pat") may match. Case-insensitive.
func matchList(patterns []string, s string) bool {
	s = strings.ToLower(s)
	matched := false
	for _, p := range patterns {
		for _, p := range strings.Split(p, ",") {
			p = strings.ToLower(strings.TrimSpace(p))
			if p == "" {
				continue
			}
			if strings.HasPrefix(p, "!") {
				if wildcard(p[1:], s) {
					return false
				}
				continue
			}
			if wildcard(p, s) {
				matched = true
			}
		}
	}
	return matched
}

// wildcard matches s against a pattern with * and ?.
func wildcard(p, s string) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for len(p) > 0 && p[0] == '*' {
				p = p[1:]
			}
			if p == "" {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if wildcard(p, s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if s == "" {
				return false
			}
			p, s = p[1:], s[1:]
		default:
			if s == "" || p[0] != s[0] {
				return false
			}
			p, s = p[1:], s[1:]
		}
	}
	return s == ""
}
