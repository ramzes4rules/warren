package algo

import (
	"fmt"
	"slices"
	"strings"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

// Profile is an ordered set of algorithms a connection may negotiate.
// Profiles are values: methods return modified copies.
type Profile struct {
	name         string
	keyExchanges []string
	ciphers      []string
	macs         []string
	hostKeys     []string
}

// Algorithm names, for use with Without and in tests.
const (
	KexMLKEM768X25519 = xssh.KeyExchangeMLKEM768X25519
	KexMLKEM768P256   = xssh.KeyExchangeMLKEM768P256
	KexMLKEM1024P384  = xssh.KeyExchangeMLKEM1024P384
	KexCurve25519     = xssh.KeyExchangeCurve25519
	KexECDHP256       = xssh.KeyExchangeECDHP256
	KexECDHP384       = xssh.KeyExchangeECDHP384
	KexECDHP521       = xssh.KeyExchangeECDHP521
	KexDH14SHA256     = xssh.KeyExchangeDH14SHA256
	KexDH16SHA512     = xssh.KeyExchangeDH16SHA512
	KexDH14SHA1       = xssh.InsecureKeyExchangeDH14SHA1
	KexDH1SHA1        = xssh.InsecureKeyExchangeDH1SHA1
	KexDHGEXSHA1      = xssh.InsecureKeyExchangeDHGEXSHA1
	KexDHGEXSHA256    = xssh.KeyExchangeDHGEXSHA256

	CipherChaCha20Poly1305 = xssh.CipherChaCha20Poly1305
	CipherAES128GCM        = xssh.CipherAES128GCM
	CipherAES256GCM        = xssh.CipherAES256GCM
	CipherAES128CTR        = xssh.CipherAES128CTR
	CipherAES192CTR        = xssh.CipherAES192CTR
	CipherAES256CTR        = xssh.CipherAES256CTR
	CipherAES128CBC        = xssh.InsecureCipherAES128CBC
	Cipher3DESCBC          = xssh.InsecureCipherTripleDESCBC

	MACHMACSHA256ETM = xssh.HMACSHA256ETM
	MACHMACSHA512ETM = xssh.HMACSHA512ETM
	MACHMACSHA256    = xssh.HMACSHA256
	MACHMACSHA512    = xssh.HMACSHA512
	MACHMACSHA1      = xssh.HMACSHA1
	MACHMACSHA196    = xssh.InsecureHMACSHA196
)

// Names of the predefined profiles.
const (
	NameModern = "modern"
	NameCompat = "compat"
	NameFIPS   = "fips"
)

// Modern is the default profile: post-quantum hybrid key exchange first,
// AEAD ciphers, ETM MACs, no SHA-1 anywhere.
func Modern() Profile {
	return available(Profile{
		name: NameModern,
		keyExchanges: []string{
			KexMLKEM768X25519, KexMLKEM768P256, KexMLKEM1024P384, KexCurve25519,
			KexECDHP256, KexECDHP384, KexECDHP521,
			KexDH16SHA512, KexDH14SHA256, KexDHGEXSHA256,
		},
		ciphers: []string{
			CipherChaCha20Poly1305, CipherAES256GCM, CipherAES128GCM,
			CipherAES256CTR, CipherAES192CTR, CipherAES128CTR,
		},
		macs: []string{MACHMACSHA256ETM, MACHMACSHA512ETM, MACHMACSHA256, MACHMACSHA512},
		hostKeys: withMLDSA([]string{
			xssh.CertAlgoED25519v01,
			xssh.CertAlgoECDSA256v01, xssh.CertAlgoECDSA384v01, xssh.CertAlgoECDSA521v01,
			xssh.CertAlgoRSASHA512v01, xssh.CertAlgoRSASHA256v01,
			xssh.KeyAlgoED25519,
			xssh.KeyAlgoECDSA256, xssh.KeyAlgoECDSA384, xssh.KeyAlgoECDSA521,
			xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256,
		}),
	})
}

// Compat extends Modern with legacy algorithms for old servers and network
// equipment: SHA-1 key exchange and host keys, CBC ciphers, HMAC-SHA1.
// Modern algorithms keep priority, so a modern server still negotiates them.
// Connections that end up using a legacy algorithm are reported in audit
// events.
func Compat() Profile {
	p := Modern()
	p.name = NameCompat
	p.keyExchanges = append(p.keyExchanges, KexDH14SHA1, KexDHGEXSHA1, KexDH1SHA1)
	p.ciphers = append(p.ciphers, CipherAES128CBC, Cipher3DESCBC)
	p.macs = append(p.macs, MACHMACSHA1, MACHMACSHA196)
	p.hostKeys = append(p.hostKeys, xssh.CertAlgoRSAv01, xssh.KeyAlgoRSA)
	return available(p)
}

// FIPS allows only algorithms approved for FIPS 140-3: post-quantum hybrid
// key exchange with ML-KEM and NIST curves (mlkem768nistp256-sha256,
// mlkem1024nistp384-sha384; RFC 10042), NIST-curve and finite-field
// Diffie-Hellman with SHA-2, AES-CTR with HMAC-SHA2, and RSA, ECDSA,
// Ed25519 and ML-DSA signatures.
//
// Not included:
//   - AES-GCM: SSH uses GCM with a counter nonce (RFC 5647), which the Go
//     FIPS module does not offer as an approved service; with
//     GODEBUG=fips140=only it fails outright.
//   - mlkem768x25519: it combines ML-KEM with the non-approved X25519.
//
// Use it in binaries built with GOFIPS140 and run with GODEBUG=fips140=on
// or only. The ssh package refuses any other profile in FIPS mode.
func FIPS() Profile {
	return available(Profile{
		name:         NameFIPS,
		keyExchanges: []string{KexMLKEM768P256, KexMLKEM1024P384, KexECDHP256, KexECDHP384, KexECDHP521, KexDH16SHA512, KexDH14SHA256},
		ciphers:      []string{CipherAES256CTR, CipherAES192CTR, CipherAES128CTR},
		macs:         []string{MACHMACSHA256ETM, MACHMACSHA512ETM, MACHMACSHA256, MACHMACSHA512},
		hostKeys: withMLDSA([]string{
			xssh.CertAlgoECDSA256v01, xssh.CertAlgoECDSA384v01, xssh.CertAlgoECDSA521v01,
			xssh.CertAlgoRSASHA512v01, xssh.CertAlgoRSASHA256v01, xssh.CertAlgoED25519v01,
			xssh.KeyAlgoECDSA256, xssh.KeyAlgoECDSA384, xssh.KeyAlgoECDSA521,
			xssh.KeyAlgoRSASHA512, xssh.KeyAlgoRSASHA256, xssh.KeyAlgoED25519,
		}),
	})
}

// available drops algorithms this build cannot use. In FIPS 140 mode
// (GODEBUG=fips140=on, the default with GOFIPS140) the fork disables
// non-approved algorithms such as chacha20-poly1305; ML-DSA needs Go 1.27.
func available(p Profile) Profile {
	sup, ins := xssh.SupportedAlgorithms(), xssh.InsecureAlgorithms()
	keep := func(list []string, a, b []string) []string {
		return slices.DeleteFunc(list, func(x string) bool { return !slices.Contains(a, x) && !slices.Contains(b, x) })
	}
	p.keyExchanges = keep(p.keyExchanges, sup.KeyExchanges, ins.KeyExchanges)
	p.ciphers = keep(p.ciphers, sup.Ciphers, ins.Ciphers)
	p.macs = keep(p.macs, sup.MACs, ins.MACs)
	p.hostKeys = keep(p.hostKeys, sup.HostKeys, ins.HostKeys)
	return p
}

// withMLDSA appends the ML-DSA host key algorithms this build supports
// (they need Go 1.27 and are absent with GOFIPS140=v1.0.0).
func withMLDSA(hostKeys []string) []string {
	for _, a := range xssh.SupportedAlgorithms().HostKeys {
		if strings.Contains(a, "mldsa") && !slices.Contains(hostKeys, a) {
			hostKeys = append(hostKeys, a)
		}
	}
	return hostKeys
}

// Name returns the profile name: "modern", "compat", "fips", or the base
// name of a derived profile.
func (p Profile) Name() string {
	if p.name == "" {
		return NameModern
	}
	return p.name
}

// IsZero reports whether p is the zero Profile, which the ssh package
// treats as Modern.
func (p Profile) IsZero() bool { return p.name == "" }

func (p Profile) orDefault() Profile {
	if p.IsZero() {
		return Modern()
	}
	return p
}

// KeyExchanges returns the key exchange algorithms in preference order.
func (p Profile) KeyExchanges() []string { return slices.Clone(p.orDefault().keyExchanges) }

// Ciphers returns the ciphers in preference order.
func (p Profile) Ciphers() []string { return slices.Clone(p.orDefault().ciphers) }

// MACs returns the MAC algorithms in preference order.
func (p Profile) MACs() []string { return slices.Clone(p.orDefault().macs) }

// HostKeys returns the host key algorithms in preference order.
func (p Profile) HostKeys() []string { return slices.Clone(p.orDefault().hostKeys) }

// Without returns a copy of p without the named algorithms, whatever their
// kind. Removing every algorithm of a kind makes connections fail with an
// algorithm negotiation error.
func (p Profile) Without(algos ...string) Profile {
	p = p.orDefault()
	drop := func(list []string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(a string) bool { return slices.Contains(algos, a) })
	}
	p.keyExchanges = drop(p.keyExchanges)
	p.ciphers = drop(p.ciphers)
	p.macs = drop(p.macs)
	p.hostKeys = drop(p.hostKeys)
	return p
}

// Override returns p with the given lists replacing its own, in the given
// order; a nil list keeps p's. Every algorithm must belong to p's base
// profile (Modern, Compat or FIPS as constructed), so an override can
// reorder and drop but never widen a profile: a FIPS profile stays FIPS.
// Used to apply ssh_config algorithm lists.
func (p Profile) Override(kex, ciphers, macs, hostKeys []string) (Profile, error) {
	p = p.orDefault()
	base := byName(p.name)
	check := func(kind string, list, allowed []string) ([]string, error) {
		if list == nil {
			return nil, nil
		}
		out := make([]string, 0, len(list))
		for _, a := range list {
			if !slices.Contains(allowed, a) {
				return nil, &NotInProfileError{Profile: p.name, Kind: kind, Algorithm: a}
			}
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("algo: empty %s list", kind)
		}
		return out, nil
	}
	lists := []struct {
		kind    string
		in      []string
		allowed []string
		dst     *[]string
	}{
		{"key exchange", kex, base.keyExchanges, &p.keyExchanges},
		{"cipher", ciphers, base.ciphers, &p.ciphers},
		{"MAC", macs, base.macs, &p.macs},
		{"host key", hostKeys, base.hostKeys, &p.hostKeys},
	}
	for _, l := range lists {
		out, err := check(l.kind, l.in, l.allowed)
		if err != nil {
			return Profile{}, err
		}
		if out != nil {
			*l.dst = out
		}
	}
	return p, nil
}

// NotInProfileError: an override names an algorithm outside the profile.
type NotInProfileError struct {
	Profile, Kind, Algorithm string
}

func (e *NotInProfileError) Error() string {
	return fmt.Sprintf("algo: %s algorithm %q is not allowed by the %s profile", e.Kind, e.Algorithm, e.Profile)
}

func byName(name string) Profile {
	switch name {
	case NameCompat:
		return Compat()
	case NameFIPS:
		return FIPS()
	}
	return Modern()
}

// PreferHostKeys moves the given host key algorithms to the front, keeping
// their relative order. OpenSSH does the same for algorithms of keys already
// in known_hosts, so that a host with several keys is verified with the
// known one instead of failing with a key mismatch.
func (p Profile) PreferHostKeys(algos ...string) Profile {
	p = p.orDefault()
	var front, rest []string
	for _, a := range algos {
		if slices.Contains(p.hostKeys, a) && !slices.Contains(front, a) {
			front = append(front, a)
		}
	}
	for _, a := range p.hostKeys {
		if !slices.Contains(front, a) {
			rest = append(rest, a)
		}
	}
	p.hostKeys = append(front, rest...)
	return p
}

var legacy = []string{
	KexDH14SHA1, KexDHGEXSHA1, KexDH1SHA1,
	CipherAES128CBC, Cipher3DESCBC,
	MACHMACSHA1, MACHMACSHA196,
	xssh.CertAlgoRSAv01, xssh.KeyAlgoRSA,
}

// IsLegacy reports whether an algorithm is one that only Compat allows.
// The ssh package uses it to flag connections in audit events.
func IsLegacy(algorithm string) bool { return slices.Contains(legacy, algorithm) }
