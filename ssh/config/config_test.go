package config

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/ssh/algo"
)

func parse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := Parse(strings.NewReader(text), "test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func resolve(t *testing.T, c *Config, alias string, opts ...ResolveOption) *Host {
	t.Helper()
	h, err := c.Resolve(alias, append([]ResolveOption{WithHome("/home/u"), WithLocalUser("local")}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestFirstValueWinsAndAccumulate(t *testing.T) {
	c := parse(t, `
# comment
Host web
  HostName %h.example.com
  Port=2222
  User alice
  IdentityFile ~/.ssh/web_%r
Host *
  User bob
  Port 22
  IdentityFile "~/.ssh/with space"
  ServerAliveInterval 15
`)
	h := resolve(t, c, "web")
	if h.Hostname != "web.example.com" || h.Port != 2222 || h.User != "alice" {
		t.Fatalf("host = %s:%d user %s", h.Hostname, h.Port, h.User)
	}
	want := []string{filepath.FromSlash("/home/u/.ssh/web_alice"), filepath.FromSlash("/home/u/.ssh/with space")}
	if !slices.Equal(h.IdentityFiles, want) {
		t.Fatalf("IdentityFiles = %q, want %q", h.IdentityFiles, want)
	}
	if h.ServerAliveInterval != 15*time.Second || h.ServerAliveCountMax != 3 {
		t.Fatalf("keepalive = %v x %d", h.ServerAliveInterval, h.ServerAliveCountMax)
	}

	other := resolve(t, c, "db")
	if other.Hostname != "db" || other.Port != 22 || other.User != "bob" {
		t.Fatalf("db = %+v", other)
	}
	// Command-line user beats User lines.
	if u := resolve(t, c, "web", WithUser("root")); u.User != "root" || u.IdentityFiles[0] != filepath.FromSlash("/home/u/.ssh/web_root") {
		t.Fatalf("WithUser: %s %q", u.User, u.IdentityFiles)
	}
}

func TestDefaults(t *testing.T) {
	h := resolve(t, parse(t, ""), "example.org")
	if h.Port != 22 || h.User != "local" || h.StrictHostKeyChecking != "ask" || !h.PubkeyAuthentication || h.GSSAPIAuthentication {
		t.Fatalf("defaults = %+v", h)
	}
	if len(h.IdentityFiles) != 5 || h.IdentityFiles[0] != filepath.FromSlash("/home/u/.ssh/id_rsa") {
		t.Fatalf("default identities = %q", h.IdentityFiles)
	}
	if !slices.Equal(h.UserKnownHostsFiles, []string{filepath.FromSlash("/home/u/.ssh/known_hosts"), filepath.FromSlash("/home/u/.ssh/known_hosts2")}) {
		t.Fatalf("known hosts = %q", h.UserKnownHostsFiles)
	}
	if h.ProxyJump != nil || h.ProxyCommand != "" || h.IdentityAgent != "" {
		t.Fatal("proxy/agent must be unset")
	}
}

func TestHostPatterns(t *testing.T) {
	c := parse(t, `
Host *.corp !bastion.corp
  User corp
Host db? web*
  Port 2200
Host *
  User other
`)
	cases := []struct {
		alias, user string
		port        int
	}{
		{"x.corp", "corp", 22},
		{"bastion.corp", "other", 22}, // negation wins
		{"db1", "other", 2200},
		{"db12", "other", 22},     // ? is one character
		{"WEB-01", "other", 2200}, // case-insensitive
	}
	for _, tc := range cases {
		h := resolve(t, c, tc.alias)
		if h.User != tc.user || h.Port != tc.port {
			t.Errorf("%s: user %s port %d, want %s %d", tc.alias, h.User, h.Port, tc.user, tc.port)
		}
	}
}

func TestMatch(t *testing.T) {
	c := parse(t, `
Host short
  HostName real.example.com
Match host real.example.com
  Port 2201
Match originalhost short user admin
  IdentityFile ~/.ssh/admin
Match !localuser local
  ForwardAgent yes
Match exec "test -f /tmp/x"
  Port 9999
Match all
  ServerAliveInterval 5
`)
	h := resolve(t, c, "short")
	if h.Port != 2201 {
		t.Fatalf("Match host on HostName: port %d", h.Port)
	}
	if h.ForwardAgent {
		t.Fatal("!localuser local matched for local")
	}
	if h.ServerAliveInterval != 5*time.Second {
		t.Fatal("Match all ignored")
	}
	if slices.Contains(h.IdentityFiles, filepath.FromSlash("/home/u/.ssh/admin")) {
		t.Fatal("Match user admin matched for user local")
	}
	a := resolve(t, c, "short", WithUser("admin"))
	if !slices.Contains(a.IdentityFiles, filepath.FromSlash("/home/u/.ssh/admin")) {
		t.Fatalf("Match originalhost+user: %q", a.IdentityFiles)
	}
	if len(c.Unsupported) != 1 || !strings.Contains(c.Unsupported[0], "exec") {
		t.Fatalf("Unsupported = %q", c.Unsupported)
	}
}

func TestInclude(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("conf.d/10-a.conf", "Host a\n  Port 1001\n")
	write("conf.d/20-b.conf", "Host b\n  Port 1002\n")
	write("inner.conf", "User from-include\n")
	main := write("config", "Include "+filepath.Join(dir, "conf.d", "*.conf")+"\nHost scoped\n  Include "+filepath.Join(dir, "inner.conf")+"\n")

	c, err := LoadFiles(main, filepath.Join(dir, "missing"))
	if err != nil {
		t.Fatal(err)
	}
	if h := resolve(t, c, "a"); h.Port != 1001 {
		t.Errorf("a: %d", h.Port)
	}
	if h := resolve(t, c, "b"); h.Port != 1002 {
		t.Errorf("b: %d", h.Port)
	}
	// An Include inside a Host block applies only to that host.
	if h := resolve(t, c, "scoped"); h.User != "from-include" {
		t.Errorf("scoped user = %s", h.User)
	}
	if h := resolve(t, c, "other"); h.User != "local" {
		t.Errorf("include leaked to other hosts: %s", h.User)
	}

	// Include loops end with an error, not a stack overflow.
	loop := write("loop", "Include "+filepath.Join(dir, "loop")+"\n")
	if _, err := LoadFiles(loop); err == nil || !strings.Contains(err.Error(), "deeply") {
		t.Fatalf("loop: %v", err)
	}
}

func TestProxyAndAgent(t *testing.T) {
	c := parse(t, `
Host a
  ProxyJump bastion,admin@jump2:2200
  IdentityAgent ~/agent.sock
Host b
  ProxyJump none
  ProxyCommand nc %h %p
  IdentityAgent none
`)
	a := resolve(t, c, "a")
	if !slices.Equal(a.ProxyJump, []string{"bastion", "admin@jump2:2200"}) || a.IdentityAgent != filepath.FromSlash("/home/u/agent.sock") {
		t.Fatalf("a = %q %q", a.ProxyJump, a.IdentityAgent)
	}
	b := resolve(t, c, "b")
	if b.ProxyJump != nil || b.ProxyCommand != "nc %h %p" || b.IdentityAgent != "none" {
		t.Fatalf("b = %q %q %q", b.ProxyJump, b.ProxyCommand, b.IdentityAgent)
	}
}

func TestTokensAndEnv(t *testing.T) {
	t.Setenv("WARREN_KEYS", "/keys")
	c := parse(t, `
Host x
  HostName real
  Port 2022
  IdentityFile ${WARREN_KEYS}/%r@%h:%p-%n-%%
  CertificateFile %d/certs/%u
Host bad
  IdentityFile ${WARREN_UNSET_VAR}/k
Host badtok
  IdentityFile ~/%Z
`)
	h := resolve(t, c, "x", WithUser("r"))
	if h.IdentityFiles[0] != filepath.FromSlash("/keys/r@real:2022-x-%") || h.CertificateFiles[0] != filepath.FromSlash("/home/u/certs/local") {
		t.Fatalf("expanded = %q %q", h.IdentityFiles, h.CertificateFiles)
	}
	if _, err := c.Resolve("bad", WithHome("/h")); err == nil {
		t.Error("unset ${VAR} accepted")
	}
	if _, err := c.Resolve("badtok", WithHome("/h")); err == nil {
		t.Error("unknown token accepted")
	}
}

func TestParseErrors(t *testing.T) {
	for _, text := range []string{
		"Host\n",
		"Port\n",
		`User "unterminated` + "\n",
		"Match bogus x\n",
		"Match host\n",
	} {
		if _, err := Parse(strings.NewReader(text), "t"); err == nil {
			t.Errorf("%q: accepted", text)
		}
	}
	for _, text := range []string{"Port 0\n", "Port x\n", "StrictHostKeyChecking maybe\n", "PubkeyAuthentication sometimes\n", "ServerAliveCountMax -1\n"} {
		c := parse(t, text)
		if _, err := c.Resolve("h", WithHome("/h")); err == nil {
			t.Errorf("%q: resolved", text)
		}
	}
	// Valid modern values.
	h := resolve(t, parse(t, "PubkeyAuthentication host-bound\nStrictHostKeyChecking accept-new\n"), "h")
	if !h.PubkeyAuthentication || h.StrictHostKeyChecking != "accept-new" {
		t.Fatalf("%+v", h)
	}
}

func TestAlgorithms(t *testing.T) {
	c := parse(t, `
Host exact
  KexAlgorithms curve25519-sha256,sntrup761x25519-sha512,mlkem768x25519-sha256
  Ciphers aes*-ctr
Host plus
  HostKeyAlgorithms +ssh-rsa
Host minus
  Ciphers -chacha20*
Host caret
  MACs ^hmac-sha2-512
Host fipsbad
  KexAlgorithms +diffie-hellman-group1-sha1
`)
	p, err := resolve(t, c, "exact").Algorithms(algo.Modern())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.KeyExchanges(), []string{algo.KexCurve25519, algo.KexMLKEM768X25519}) {
		t.Errorf("exact kex = %v (unknown sntrup must be ignored, order kept)", p.KeyExchanges())
	}
	if !slices.Equal(p.Ciphers(), []string{algo.CipherAES256CTR, algo.CipherAES192CTR, algo.CipherAES128CTR}) {
		t.Errorf("wildcard ciphers = %v", p.Ciphers())
	}
	if p.Name() != algo.NameModern {
		t.Errorf("profile = %s", p.Name())
	}

	p, err = resolve(t, c, "plus").Algorithms(algo.Modern())
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != algo.NameCompat || p.HostKeys()[len(p.HostKeys())-1] != "ssh-rsa" {
		t.Errorf("plus: %s %v", p.Name(), p.HostKeys())
	}
	if slices.Contains(p.Ciphers(), algo.CipherAES128CBC) || slices.Contains(p.KeyExchanges(), algo.KexDH14SHA1) {
		t.Error("+ssh-rsa enabled unrelated legacy algorithms")
	}

	p, _ = resolve(t, c, "minus").Algorithms(algo.Modern())
	want := len(algo.Modern().Ciphers())
	if slices.Contains(algo.Modern().Ciphers(), algo.CipherChaCha20Poly1305) {
		want-- // absent in FIPS builds
	}
	if slices.Contains(p.Ciphers(), algo.CipherChaCha20Poly1305) || len(p.Ciphers()) != want {
		t.Errorf("minus: %v", p.Ciphers())
	}
	p, _ = resolve(t, c, "caret").Algorithms(algo.Modern())
	if p.MACs()[0] != algo.MACHMACSHA512 {
		t.Errorf("caret: %v", p.MACs())
	}

	if _, err := resolve(t, c, "fipsbad").Algorithms(algo.FIPS()); err == nil {
		t.Error("FIPS profile widened by config")
	}
	same, err := resolve(t, c, "nothing").Algorithms(algo.FIPS())
	if err != nil || same.Name() != algo.NameFIPS {
		t.Errorf("no lists: %v %v", same.Name(), err)
	}
}

// TestAgainstOpenSSH compares resolution with `ssh -G` for a set of configs.
func TestAgainstOpenSSH(t *testing.T) {
	bin, err := exec.LookPath("ssh")
	if runtime.GOOS == "windows" {
		// Prefer Win32-OpenSSH: Git for Windows puts an MSYS ssh first in
		// PATH, which prints paths as /c/Users/....
		if native := filepath.Join(os.Getenv("WINDIR"), "System32", "OpenSSH", "ssh.exe"); fileExists(native) {
			bin, err = native, nil
		}
	}
	if err != nil {
		t.Skip("ssh not installed")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	configs := []struct {
		text    string
		aliases []string
	}{
		{`
Host web
  HostName %h.example.com
  Port 2222
  ProxyJump bastion,jump2:2200
Host *.corp !bastion.corp
  User corp
  ServerAliveInterval 30
  ServerAliveCountMax 5
Host *
  User bob
  StrictHostKeyChecking accept-new
`, []string{"web", "x.corp", "bastion.corp", "other"}},
		{`
Host short
  HostName real.example.com
Match host real.example.com
  Port 2201
  UserKnownHostsFile ~/.ssh/kh_%h
Match originalhost short
  User admin
Match user admin
  ConnectTimeout 7
`, []string{"short", "real.example.com", "none"}},
		{`
Host a
  ProxyJump none
Host *
  ProxyJump j1
  IdentitiesOnly yes
  HashKnownHosts yes
`, []string{"a", "b"}},
	}
	for i, tc := range configs {
		path := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := LoadFiles(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, alias := range tc.aliases {
			out, err := exec.Command(bin, "-G", "-F", path, alias).Output()
			if err != nil {
				t.Fatalf("ssh -G: %v", err)
			}
			g := map[string]string{}
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				k, v, _ := strings.Cut(sc.Text(), " ")
				if _, dup := g[k]; !dup {
					g[k] = v
				}
			}
			h, err := c.Resolve(alias)
			if err != nil {
				t.Fatal(err)
			}
			ours := map[string]string{
				"hostname":              h.Hostname,
				"port":                  itoa(h.Port),
				"user":                  h.User,
				"proxyjump":             strings.Join(h.ProxyJump, ","),
				"serveraliveinterval":   itoa(int(h.ServerAliveInterval / time.Second)),
				"serveralivecountmax":   itoa(h.ServerAliveCountMax),
				"stricthostkeychecking": map[string]string{"accept-new": "accept-new", "ask": "ask", "yes": "true", "no": "false"}[h.StrictHostKeyChecking],
				"userknownhostsfile":    strings.Join(h.UserKnownHostsFiles, " "),
				"identitiesonly":        yes(h.IdentitiesOnly),
				"hashknownhosts":        yes(h.HashKnownHosts),
				"connecttimeout":        timeoutStr(h.ConnectTimeout),
			}
			for k, want := range ours {
				got, ok := g[k]
				if !ok && (want == "" || (k == "connecttimeout" && want == "none")) {
					continue // ssh -G omits unset values
				}
				if strings.HasPrefix(got, "~/") {
					got = filepath.Join(home, got[2:])
				}
				if k == "userknownhostsfile" {
					got, want = samePaths(got), samePaths(want)
				}
				if got != want {
					t.Errorf("config %d, %s: %s = %q, ssh -G says %q", i, alias, k, want, got)
				}
			}
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func timeoutStr(d time.Duration) string {
	if d == 0 {
		return "none"
	}
	return itoa(int(d / time.Second))
}

func TestLoadAndGet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir on Windows
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte("Host *\n  Compression yes\n  SendEnv LANG LC_*\n"), 0o600)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	h, err := c.Resolve("x")
	if err != nil {
		t.Fatal(err)
	}
	if got := h.Get("Compression"); len(got) != 1 || got[0] != "yes" {
		t.Fatalf("Get(Compression) = %q", got)
	}
	// User config first; the system ssh_config may append more.
	if len(h.SendEnv) < 2 || !slices.Equal(h.SendEnv[:2], []string{"LANG", "LC_*"}) {
		t.Fatalf("SendEnv = %q", h.SendEnv)
	}
	if _, err := c.Resolve(""); err == nil {
		t.Fatal("empty host accepted")
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// samePaths normalizes a space-separated path list for comparison across
// OpenSSH builds: separators, MSYS drive prefixes (/c/Users), drive case.
func samePaths(list string) string {
	fields := strings.Fields(list)
	for i, f := range fields {
		f = filepath.ToSlash(f)
		if len(f) >= 3 && f[0] == '/' && f[2] == '/' && runtime.GOOS == "windows" {
			f = f[1:2] + ":" + f[2:] // /c/Users -> c:/Users
		}
		if len(f) >= 2 && f[1] == ':' {
			f = strings.ToUpper(f[:1]) + f[1:]
		}
		fields[i] = f
	}
	return strings.Join(fields, " ")
}
