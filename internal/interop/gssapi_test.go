package interop

import (
	"context"
	"crypto/fips140"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/auth/gssapi"
)

// The gssapi container runs an MIT KDC (realm WARREN.TEST, published on
// 127.0.0.1:8888) and sshd with gssapi-with-mic for host/gss.warren.test.
const (
	gssAddr = "127.0.0.1:2205"
	gssSPN  = "host/gss.warren.test"
)

func krb5Conf(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "krb5.conf")
	conf := `[libdefaults]
  default_realm = WARREN.TEST
  dns_lookup_kdc = false
  dns_lookup_realm = false
  udp_preference_limit = 1
[realms]
  WARREN.TEST = {
    kdc = 127.0.0.1:8888
  }
`
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInteropGSSAPI(t *testing.T) {
	if os.Getenv("WARREN_INTEROP") != "1" {
		t.Skip("set WARREN_INTEROP=1 and start the servers: make interop-up")
	}
	if os.Getenv("WARREN_INTEROP_TARGETS") != "" {
		t.Skip("the Kerberos servers belong to testenv, not to a custom target list")
	}
	conf := krb5Conf(t)
	dial := func(m auth.Method) (*ssh.Client, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		opts := []ssh.Option{ssh.WithUser("warren"), ssh.WithHostKeys(knownHosts(t)), ssh.WithAuth(m)}
		if fipsMode() {
			opts = append(opts, ssh.WithAlgorithms(algo.FIPS()))
		}
		return ssh.Dial(ctx, gssAddr, opts...)
	}

	c, err := dial(gssapi.Method(
		gssapi.WithKrb5Conf(conf), gssapi.WithSPN(gssSPN),
		gssapi.WithCredentials(gssapi.Password("warren", "WARREN.TEST", "warren")),
	))
	if fips140.Enforced() {
		// The test password is too short for FIPS 140-only string-to-key:
		// a clear error, not a panic.
		if err == nil || !strings.Contains(err.Error(), "14 bytes") {
			t.Fatalf("short password in FIPS-only mode: err = %v", err)
		}
		// A long password works: the client asks only for the RFC 8009
		// (SHA-2) encryption types, which MIT Kerberos issues.
		c, err := dial(gssapi.Method(
			gssapi.WithKrb5Conf(conf), gssapi.WithSPN(gssSPN),
			gssapi.WithCredentials(gssapi.Password("warrenfips", "WARREN.TEST", "Warren-Fips-Passw0rd")),
		))
		if err != nil {
			t.Fatalf("gssapi-with-mic in FIPS 140-only mode: %v", err)
		}
		c.Close()
		return
	}
	if err != nil {
		t.Fatalf("gssapi-with-mic: %v", err)
	}
	out, err := c.Run(context.Background(), "echo ok")
	c.Close()
	if err != nil || string(out) != "ok\n" {
		t.Fatalf("run: %q %v", out, err)
	}

	// Wrong password: the KDC refuses; reported as an authentication error.
	_, err = dial(gssapi.Method(
		gssapi.WithKrb5Conf(conf), gssapi.WithSPN(gssSPN),
		gssapi.WithCredentials(gssapi.Password("warren", "WARREN.TEST", "wrong")),
	))
	if !errors.As(err, new(*ssh.AuthError)) {
		t.Fatalf("wrong password: err = %v", err)
	}

	// Unknown service principal: no ticket.
	_, err = dial(gssapi.Method(
		gssapi.WithKrb5Conf(conf), gssapi.WithSPN("host/nonexistent.warren.test"),
		gssapi.WithCredentials(gssapi.Password("warren", "WARREN.TEST", "warren")),
	))
	if !errors.As(err, new(*ssh.AuthError)) {
		t.Fatalf("unknown SPN: err = %v", err)
	}
}
