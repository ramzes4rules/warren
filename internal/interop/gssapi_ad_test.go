package interop

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth/gssapi"
)

// The ad container is a Samba AD domain controller (realm AD.WARREN.TEST,
// KDC on 127.0.0.1:8889) with sshd keyed for host/sshd.ad.warren.test
// through a service account, as on a Linux host joined to AD.
const (
	adAddr     = "127.0.0.1:2207"
	adSPN      = "host/sshd.ad.warren.test"
	adRealm    = "AD.WARREN.TEST"
	adPassword = "Warren-AD-Passw0rd"
)

// TestInteropGSSAPIActiveDirectory: gssapi-with-mic with tickets from an
// Active Directory KDC (PAC in tickets, AD salts, case-insensitive names,
// AES-only service account). The password is long enough for FIPS
// 140-only mode, so this runs in make interop-fips too.
func TestInteropGSSAPIActiveDirectory(t *testing.T) {
	if os.Getenv("WARREN_INTEROP") != "1" {
		t.Skip("set WARREN_INTEROP=1 and start the servers: make interop-up")
	}
	if os.Getenv("WARREN_INTEROP_TARGETS") != "" {
		t.Skip("the Kerberos servers belong to testenv, not to a custom target list")
	}
	conf := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(conf, []byte(`[libdefaults]
  default_realm = AD.WARREN.TEST
  canonicalize = true
  dns_lookup_kdc = false
  dns_lookup_realm = false
  udp_preference_limit = 1
[realms]
  AD.WARREN.TEST = {
    kdc = 127.0.0.1:8889
  }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	dial := func(principal, password, spn string) (*ssh.Client, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		opts := []ssh.Option{
			ssh.WithUser("warren"), ssh.WithHostKeys(knownHosts(t)),
			ssh.WithAuth(gssapi.Method(gssapi.WithKrb5Conf(conf), gssapi.WithSPN(spn),
				gssapi.WithCredentials(gssapi.Password(principal, adRealm, password)))),
		}
		if fipsMode() {
			opts = append(opts, ssh.WithAlgorithms(algo.FIPS()))
		}
		return ssh.Dial(ctx, adAddr, opts...)
	}

	if fipsMode() {
		// AD has only aes*-cts-hmac-sha1-96; FIPS 140-only mode refuses
		// HMAC-SHA1. A clear error, naming the cause.
		_, err := dial("warren", adPassword, adSPN)
		if !errors.As(err, new(*ssh.AuthError)) || !strings.Contains(err.Error(), "RFC 8009") {
			t.Fatalf("AD in FIPS 140-only mode: err = %v", err)
		}
		return
	}
	c, err := dial("warren", adPassword, adSPN)
	if err != nil {
		t.Fatalf("gssapi-with-mic against AD: %v", err)
	}
	out, err := c.Run(context.Background(), "echo ok")
	c.Close()
	if err != nil || string(out) != "ok\n" {
		t.Fatalf("run: %q %v", out, err)
	}

	// AD matches names without case and, asked to canonicalize (as
	// kinit -C does), answers with the stored "warren". gokrb5 v8.4.4
	// rejects that answer (no RFC 6806 support), so the name must be given
	// as stored in AD, or come from a credential cache made by kinit.
	// Without canonicalization sshd refuses "WARREN" for user warren —
	// OpenSSH's own client too. Fails here once gokrb5 learns RFC 6806:
	// then update the gssapi package documentation.
	_, err = dial("WARREN", adPassword, adSPN)
	if err == nil || !strings.Contains(err.Error(), "CName in response does not match") {
		t.Errorf("uppercase principal: err = %v; gokrb5 may now canonicalize: update the docs", err)
	}
	if _, err := dial("warren", "Wrong-Passw0rd-123", adSPN); !errors.As(err, new(*ssh.AuthError)) {
		t.Errorf("wrong password: err = %v", err)
	}
	if _, err := dial("warren", adPassword, "host/nonexistent.ad.warren.test"); !errors.As(err, new(*ssh.AuthError)) {
		t.Errorf("unknown SPN: err = %v", err)
	}
}
