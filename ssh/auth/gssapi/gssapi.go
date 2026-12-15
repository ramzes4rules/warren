package gssapi

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	"github.com/ramzes4rules/warren/ssh/auth"
)

// Credentials select whose Kerberos identity is used.
type Credentials struct {
	kind                  credKind
	path                  string
	user, realm, password string
}

type credKind int

const (
	credDefault credKind = iota
	credCCache
	credPassword
	credKeytab
)

// CCache uses tickets from a credential cache file, as obtained by kinit.
// An empty path means $KRB5CCNAME, then /tmp/krb5cc_<uid>. Only FILE:
// caches are supported; for KCM or KEYRING caches (the default on some
// distributions) run kinit with KRB5CCNAME=FILE:/path.
func CCache(path string) Credentials { return Credentials{kind: credCCache, path: path} }

// Password logs in with a password (an AS exchange per connection).
func Password(user, realm, password string) Credentials {
	return Credentials{kind: credPassword, user: user, realm: realm, password: password}
}

// Keytab logs in with a key from a keytab file (services, automation).
func Keytab(path, user, realm string) Credentials {
	return Credentials{kind: credKeytab, path: path, user: user, realm: realm}
}

// CurrentUser uses the logged-in user's tickets: SSPI on Windows (domain
// logon), the default credential cache elsewhere.
func CurrentUser() Credentials { return Credentials{kind: credDefault} }

type options struct {
	creds      Credentials
	krb5conf   string
	spn        string
	delegation bool
}

// Option configures Method.
type Option func(*options)

// WithCredentials selects the identity. Default: CurrentUser().
func WithCredentials(c Credentials) Option { return func(o *options) { o.creds = c } }

// WithKrb5Conf sets the krb5.conf path for gokrb5-based credentials.
// Default: $KRB5_CONFIG, then the system location.
func WithKrb5Conf(path string) Option { return func(o *options) { o.krb5conf = path } }

// WithSPN sets the service principal, e.g. "host/server.example.com".
// Default: "host/" + the host name passed to ssh.Dial. Set it when dialling
// an IP address or an alias whose canonical name differs.
func WithSPN(spn string) Option { return func(o *options) { o.spn = spn } }

// WithDelegation asks to delegate (forward) credentials to the server.
// Not supported yet: authentication fails with an error when enabled.
func WithDelegation(on bool) Option { return func(o *options) { o.delegation = on } }

// Method returns gssapi-with-mic authentication (RFC 4462) with the
// Kerberos V5 mechanism, as OpenSSH implements it. Only AES encryption
// types (RFC 3962, RFC 8009) are supported with gokrb5-based credentials.
func Method(opts ...Option) auth.Method {
	o := options{}
	for _, f := range opts {
		f(&o)
	}
	m := bridge.NewMethod("gssapi-with-mic", func(env *bridge.AuthEnv) ([]xssh.AuthMethod, error) {
		if o.delegation {
			return nil, errors.New("gssapi: credential delegation is not supported yet")
		}
		spn := o.spn
		if spn == "" {
			spn = "host/" + env.Host
		}
		c, err := newContext(env.Ctx, o, spn)
		if err != nil {
			return nil, err
		}
		// xssh passes "host@" + target to InitSecContext; the SPN is ours.
		return []xssh.AuthMethod{xssh.GSSAPIWithMICAuthMethod(c, env.Host)}, nil
	})
	return m.(auth.Method)
}

// secContext is one GSS-API security context, per connection.
type secContext interface {
	xssh.GSSAPIClient
}

func newContext(ctx context.Context, o options, spn string) (secContext, error) {
	if !strings.Contains(spn, "/") {
		return nil, fmt.Errorf("gssapi: SPN %q must look like service/host", spn)
	}
	if o.creds.kind == credDefault {
		if c, ok, err := newPlatformContext(ctx, spn); ok {
			return c, err
		}
		o.creds = CCache("")
	}
	return newKrb5Context(ctx, o, spn)
}
