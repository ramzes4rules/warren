package gssapi

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	gss "github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// krb5Context implements the Kerberos V5 GSS-API mechanism (RFC 4121) for
// the initiator side, on top of gokrb5's Kerberos client.
type krb5Context struct {
	cl  *client.Client
	spn string

	sessionKey   types.EncryptionKey // from the service ticket
	initiatorSub types.EncryptionKey // subkey we sent in the authenticator
	acceptorSub  types.EncryptionKey // subkey from the AP-REP, if any
	seq          int64
	ctime        time.Time
	cusec        int
	established  bool
}

func newKrb5Context(_ context.Context, o options, spn string) (*krb5Context, error) {
	conf, err := loadKrb5Conf(o.krb5conf)
	if err != nil {
		return nil, err
	}
	settings := []func(*client.Settings){client.DisablePAFXFAST(true)}
	var cl *client.Client
	switch o.creds.kind {
	case credPassword:
		// RFC 3962 string-to-key is PBKDF2 keyed with the password; the FIPS
		// module refuses HMAC keys under 112 bits (and would panic).
		if fips140.Enforced() && len(o.creds.password) < 14 {
			return nil, errors.New("gssapi: in FIPS 140-only mode Kerberos passwords must be at least 14 bytes; use a keytab or a credential cache")
		}
		cl = client.NewWithPassword(o.creds.user, o.creds.realm, o.creds.password, conf, settings...)
	case credKeytab:
		kt, err := keytab.Load(o.creds.path)
		if err != nil {
			return nil, fmt.Errorf("gssapi: keytab: %w", err)
		}
		cl = client.NewWithKeytab(o.creds.user, o.creds.realm, kt, conf, settings...)
	default:
		path, err := ccachePath(o.creds.path)
		if err != nil {
			return nil, err
		}
		cc, err := credentials.LoadCCache(path)
		if err != nil {
			return nil, fmt.Errorf("gssapi: credential cache %s: %w (run kinit)", path, err)
		}
		cl, err = client.NewFromCCache(cc, conf, settings...)
		if err != nil {
			return nil, fmt.Errorf("gssapi: %w", err)
		}
	}
	return &krb5Context{cl: cl, spn: spn}, nil
}

func loadKrb5Conf(path string) (*config.Config, error) {
	if path == "" {
		path = os.Getenv("KRB5_CONFIG")
	}
	if path == "" {
		path = defaultKrb5Conf()
	}
	conf, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("gssapi: krb5.conf %s: %w", path, err)
	}
	if fips140.Enforced() {
		// aes*-cts-hmac-sha1-96 (RFC 3962) needs HMAC-SHA1, which the Go
		// FIPS 140-only mode refuses: ask only for the RFC 8009 types.
		names := []string{"aes256-cts-hmac-sha384-192", "aes128-cts-hmac-sha256-128"}
		ids := []int32{etypeID.AES256_CTS_HMAC_SHA384_192, etypeID.AES128_CTS_HMAC_SHA256_128}
		ld := &conf.LibDefaults
		ld.DefaultTktEnctypes, ld.DefaultTktEnctypeIDs = names, ids
		ld.DefaultTGSEnctypes, ld.DefaultTGSEnctypeIDs = names, ids
		ld.PermittedEnctypes, ld.PermittedEnctypeIDs = names, ids
	}
	return conf, nil
}

// fipsHint explains a KDC refusing the only encryption types FIPS 140-only
// mode can use.
func fipsHint(err error) error {
	if err != nil && fips140.Enforced() && strings.Contains(err.Error(), "KDC_ERR_ETYPE_NOSUPP") {
		return fmt.Errorf("%w (FIPS 140-only mode allows only the RFC 8009 types aes256-cts-hmac-sha384-192 and aes128-cts-hmac-sha256-128; Active Directory does not support them, MIT Kerberos and FreeIPA do)", err)
	}
	return err
}

func ccachePath(p string) (string, error) {
	if p == "" {
		p = os.Getenv("KRB5CCNAME")
	}
	if p == "" {
		p = defaultCCache()
	}
	if kind, rest, ok := strings.Cut(p, ":"); ok && len(kind) > 1 {
		if !strings.EqualFold(kind, "FILE") {
			return "", fmt.Errorf("gssapi: credential cache type %s is not supported; use KRB5CCNAME=FILE:/path", kind)
		}
		p = rest
	}
	return p, nil
}

// GSS-API flags (RFC 4121 §4.1.1.1).
const (
	flagMutual = 2
	flagInteg  = 32
)

// InitSecContext implements xssh.GSSAPIClient.
func (k *krb5Context) InitSecContext(_ string, token []byte, _ bool) (out []byte, more bool, err error) {
	defer recoverTo(&err)
	if token == nil {
		out, err := k.apReq()
		return out, true, err // wait for the AP-REP (mutual authentication)
	}
	return nil, false, k.apRep(token)
}

// recoverTo turns a panic inside gokrb5 (e.g. a FIPS 140-only refusal) into
// an authentication error instead of crashing the application.
func recoverTo(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("gssapi: %v", r)
	}
}

func (k *krb5Context) apReq() ([]byte, error) {
	if err := k.cl.AffirmLogin(); err != nil {
		return nil, fmt.Errorf("gssapi: login: %w", fipsHint(err))
	}
	tkt, key, err := k.cl.GetServiceTicket(k.spn)
	if err != nil {
		return nil, fmt.Errorf("gssapi: service ticket for %s: %w", k.spn, fipsHint(err))
	}
	et, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("gssapi: %w", err)
	}
	if !aesEtype(key.KeyType) {
		return nil, fmt.Errorf("gssapi: encryption type %d is not supported (only AES)", key.KeyType)
	}

	auth, err := types.NewAuthenticator(k.cl.Credentials.Domain(), k.cl.Credentials.CName())
	if err != nil {
		return nil, fmt.Errorf("gssapi: %w", err)
	}
	if err := auth.GenerateSeqNumberAndSubKey(key.KeyType, et.GetKeyByteSize()); err != nil {
		return nil, fmt.Errorf("gssapi: %w", err)
	}
	// Checksum per RFC 4121 §4.1.1: Lgth=16, Bnd (zero: no channel
	// bindings), Flags.
	cksum := make([]byte, 24)
	cksum[0] = 16
	cksum[20] = flagMutual | flagInteg
	auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: cksum}

	apreq, err := messages.NewAPReq(tkt, key, auth)
	if err != nil {
		return nil, fmt.Errorf("gssapi: %w", err)
	}
	types.SetFlag(&apreq.APOptions, flags.APOptionMutualRequired)
	body, err := apreq.Marshal()
	if err != nil {
		return nil, fmt.Errorf("gssapi: %w", err)
	}

	k.sessionKey, k.initiatorSub = key, auth.SubKey
	k.seq, k.ctime, k.cusec = auth.SeqNumber, auth.CTime, auth.Cusec
	return frameToken([]byte{0x01, 0x00}, body)
}

// krb5OID is the Kerberos V5 mechanism, 1.2.840.113554.1.2.2. gokrb5 uses
// its own asn1 fork; convert so that encoding/asn1 marshals it as an OID.
var krb5OID = asn1.ObjectIdentifier(gss.OIDKRB5.OID())

// frameToken wraps a Kerberos message in the GSS-API initial context token
// format: [APPLICATION 0] { mech OID, TOK_ID, message } (RFC 2743 §3.1).
func frameToken(tokID, msg []byte) ([]byte, error) {
	oid, err := asn1.Marshal(krb5OID)
	if err != nil {
		return nil, err
	}
	b := append(oid, tokID...)
	b = append(b, msg...)
	return asn1tools.AddASNAppTag(b, 0), nil
}

func (k *krb5Context) apRep(token []byte) error {
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(token, &raw); err != nil || raw.Class != asn1.ClassApplication || raw.Tag != 0 {
		return errors.New("gssapi: malformed token from server")
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw.Bytes, &oid)
	if err != nil || !oid.Equal(krb5OID) || len(rest) < 2 {
		return errors.New("gssapi: server token is not Kerberos V5")
	}
	tokID, msg := rest[:2], rest[2:]
	switch {
	case bytes.Equal(tokID, []byte{0x03, 0x00}):
		var kerr messages.KRBError
		if err := kerr.Unmarshal(msg); err == nil {
			return fmt.Errorf("gssapi: server rejected the ticket: %s", kerr.Error())
		}
		return errors.New("gssapi: server rejected the ticket")
	case !bytes.Equal(tokID, []byte{0x02, 0x00}):
		return fmt.Errorf("gssapi: unexpected token type %x", tokID)
	}

	var rep messages.APRep
	if err := rep.Unmarshal(msg); err != nil {
		return fmt.Errorf("gssapi: AP-REP: %w", err)
	}
	plain, err := crypto.DecryptEncPart(rep.EncPart, k.sessionKey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return fmt.Errorf("gssapi: AP-REP does not decrypt with the session key: %w", err)
	}
	var part messages.EncAPRepPart
	if err := part.Unmarshal(plain); err != nil {
		return fmt.Errorf("gssapi: AP-REP: %w", err)
	}
	// Mutual authentication: the server proves it could read our
	// authenticator by echoing its timestamp.
	// KerberosTime has whole seconds; microseconds travel in cusec.
	if !part.CTime.Truncate(time.Second).Equal(k.ctime.Truncate(time.Second)) || part.Cusec != k.cusec {
		return errors.New("gssapi: mutual authentication failed (timestamp mismatch)")
	}
	if len(part.Subkey.KeyValue) > 0 {
		k.acceptorSub = part.Subkey
	}
	k.established = true
	return nil
}

// MIC token flags (RFC 4121 §4.2.2).
const micFlagAcceptorSubkey = 0x04

// GetMIC implements xssh.GSSAPIClient.
func (k *krb5Context) GetMIC(data []byte) (_ []byte, err error) {
	defer recoverTo(&err)
	if !k.established {
		return nil, errors.New("gssapi: context not established")
	}
	key, fl := k.initiatorSub, byte(0)
	if len(k.acceptorSub.KeyValue) > 0 {
		key, fl = k.acceptorSub, micFlagAcceptorSubkey
	}
	// #nosec G115 -- the sequence number is generated in [0, 2^30)
	mic := gss.MICToken{Flags: fl, SndSeqNum: uint64(k.seq), Payload: data}
	if err := mic.SetChecksum(key, keyusage.GSSAPI_INITIATOR_SIGN); err != nil {
		return nil, fmt.Errorf("gssapi: MIC: %w", err)
	}
	return mic.Marshal()
}

// DeleteSecContext implements xssh.GSSAPIClient.
func (k *krb5Context) DeleteSecContext() error {
	for _, key := range []*types.EncryptionKey{&k.sessionKey, &k.initiatorSub, &k.acceptorSub} {
		clear(key.KeyValue)
	}
	k.cl.Destroy()
	return nil
}

func aesEtype(t int32) bool {
	switch t {
	case 17, 18, 19, 20: // aes128/256-cts-hmac-sha1-96, aes128-cts-hmac-sha256-128, aes256-cts-hmac-sha384-192
		return true
	}
	return false
}
