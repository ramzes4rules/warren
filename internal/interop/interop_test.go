package interop

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/keys"
)

// target is one server from testenv/targets.json.
type target struct {
	Name     string `json:"name"`
	Addr     string `json:"addr"`
	User     string `json:"user"`
	Password string `json:"password"`
	// Profile is "modern" (default algorithms must work) or "compat"
	// (default algorithms must be refused, legacy ones must work).
	Profile string `json:"profile"`
	// PQ: the server must negotiate mlkem768x25519-sha256.
	PQ bool `json:"pq"`
	// PQFIPS: in FIPS mode the server must negotiate mlkem768nistp256-sha256.
	PQFIPS bool `json:"pq_fips"`
	// Command to run; default "echo ok". The default shell runs it (cmd.exe on
	// Win32-OpenSSH, which itself wraps it in "cmd /c").
	Command string `json:"command"`
	// Forward: "openssh" (TCP and Unix socket forwarding), "tcp" (TCP
	// only) or empty (not tested).
	Forward string `json:"forward"`
	// SFTP: "openssh" (OpenSSH 9.x/10.x sftp-server: every extension the
	// client knows), "legacy" (OpenSSH 7.x: posix-rename, statvfs,
	// hardlink, fsync), "windows" (Win32-OpenSSH: no symlinks, drive
	// paths) or empty (not tested).
	SFTP string `json:"sftp"`
	// SCP: the server has an scp binary for scp -t / -f.
	SCP bool `json:"scp"`
}

func loadTargets(t *testing.T) []target {
	t.Helper()
	if os.Getenv("WARREN_INTEROP") != "1" {
		t.Skip("set WARREN_INTEROP=1 and start the servers: make interop-up")
	}
	path := os.Getenv("WARREN_INTEROP_TARGETS")
	if path == "" {
		path = filepath.Join("..", "..", "testenv", "targets.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read targets: %v", err)
	}
	var targets []target
	if err := json.Unmarshal(data, &targets); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return targets
}

// knownHosts trusts on first use into a per-test file: the test servers
// get new host keys on every image build.
func knownHosts(t *testing.T) *hostkey.KnownHosts {
	t.Helper()
	kh, err := hostkey.NewKnownHosts(filepath.Join(t.TempDir(), "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	return kh.WithTOFU(func(context.Context, string, keys.PublicKey) (bool, error) { return true, nil })
}

func fipsMode() bool { return fips140.Enabled() }

func TestInteropSmoke(t *testing.T) {
	for _, tg := range loadTargets(t) {
		t.Run(tg.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			kh := knownHosts(t)
			// Everything but authentication; each dial adds its own method.
			opts := []ssh.Option{ssh.WithUser(tg.User), ssh.WithHostKeys(kh)}
			if fips140.Enabled() {
				if tg.Profile == "compat" {
					t.Skip("legacy algorithms are not available in FIPS mode")
				}
				tg.PQ = false // mlkem768x25519 is not FIPS approved
				opts = append(opts, ssh.WithAlgorithms(algo.FIPS()))
			}

			if tg.Profile == "compat" {
				_, err := ssh.Dial(ctx, tg.Addr, append(opts, ssh.WithAuth(auth.Password(tg.Password)))...)
				if !errors.As(err, new(*ssh.AlgorithmError)) {
					t.Fatalf("modern profile on a legacy-only server: err = %v, want AlgorithmError", err)
				}
				opts = append(opts, ssh.WithAlgorithms(algo.Compat()))
			}

			client, err := ssh.Dial(ctx, tg.Addr, append(opts, ssh.WithAuth(auth.Password(tg.Password)))...)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer client.Close()

			info := client.Info()
			t.Logf("server %q, kex %s, host key %s (%s), cipher %s, legacy %v",
				info.ServerVersion, info.KeyExchange, info.HostKeyAlgo, info.HostKey.Fingerprint(),
				info.CipherOut, info.Legacy)
			if tg.PQ && info.KeyExchange != algo.KexMLKEM768X25519 {
				t.Errorf("kex = %s, want %s", info.KeyExchange, algo.KexMLKEM768X25519)
			}
			if fipsMode() && tg.PQFIPS && info.KeyExchange != algo.KexMLKEM768P256 {
				t.Errorf("FIPS kex = %s, want %s", info.KeyExchange, algo.KexMLKEM768P256)
			}
			if (tg.Profile == "compat") != (len(info.Legacy) > 0) {
				t.Errorf("legacy algorithms = %v for profile %s", info.Legacy, tg.Profile)
			}

			// Every FIPS-approved PQ hybrid must interoperate, not just the
			// preferred one.
			if tg.PQFIPS {
				for _, kex := range []string{algo.KexMLKEM768P256, algo.KexMLKEM1024P384} {
					p, err := algo.FIPS().Override([]string{kex}, nil, nil, nil)
					if err != nil {
						t.Fatal(err)
					}
					c, err := ssh.Dial(ctx, tg.Addr, append(opts[:len(opts):len(opts)],
						ssh.WithAlgorithms(p), ssh.WithAuth(auth.Password(tg.Password)))...)
					if err != nil {
						t.Errorf("%s: %v", kex, err)
						continue
					}
					if got := c.Info().KeyExchange; got != kex {
						t.Errorf("negotiated %s, want %s", got, kex)
					}
					c.Close()
				}
			}

			cmd := tg.Command
			if cmd == "" {
				cmd = "echo ok"
			}
			out, err := client.Run(ctx, cmd)
			if err != nil {
				t.Fatalf("run %q: %v", cmd, err)
			}
			if got := strings.TrimSpace(string(out)); got != "ok" {
				t.Fatalf("output = %q, want %q", got, "ok")
			}

			// Exit status, stderr and environment round trip (POSIX shells only).
			if tg.Command == "" {
				_, err := client.Run(ctx, "echo oops >&2; exit 7")
				var ee *ssh.ExitError
				if !errors.As(err, &ee) || ee.Status != 7 || strings.TrimSpace(string(ee.Stderr)) != "oops" {
					t.Errorf("exit status: err = %v", err)
				}
			}

			// Wrong password: typed AuthError, no hang.
			bad := append(opts[:len(opts):len(opts)], ssh.WithAuth(auth.Password("wrong-password")))
			if _, err := ssh.Dial(ctx, tg.Addr, bad...); !errors.As(err, new(*ssh.AuthError)) {
				t.Errorf("wrong password: err = %v, want AuthError", err)
			}
		})
	}
}
