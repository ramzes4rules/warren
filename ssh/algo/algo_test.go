package algo

import (
	"crypto/fips140"
	"errors"
	"slices"
	"strings"
	"testing"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

func all(p Profile) []string {
	return slices.Concat(p.KeyExchanges(), p.Ciphers(), p.MACs(), p.HostKeys())
}

// Every algorithm in every profile must be implemented by this build,
// and every kind must keep at least one algorithm.
func TestProfilesUseSupportedAlgorithms(t *testing.T) {
	sup, ins := xssh.SupportedAlgorithms(), xssh.InsecureAlgorithms()
	known := slices.Concat(sup.KeyExchanges, sup.Ciphers, sup.MACs, sup.HostKeys,
		ins.KeyExchanges, ins.Ciphers, ins.MACs, ins.HostKeys)
	for _, p := range []Profile{Modern(), Compat(), FIPS()} {
		for _, a := range all(p) {
			if !slices.Contains(known, a) {
				t.Errorf("%s: %s is not implemented", p.Name(), a)
			}
		}
		if len(p.KeyExchanges()) == 0 || len(p.Ciphers()) == 0 || len(p.MACs()) == 0 || len(p.HostKeys()) == 0 {
			t.Errorf("%s: an algorithm kind is empty", p.Name())
		}
	}
}

// Outside FIPS mode, Modern must offer its full list: chacha20 and the
// post-quantum key exchange must not be filtered away by accident.
func TestModernFullOutsideFIPS(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("FIPS mode")
	}
	if !slices.Contains(Modern().Ciphers(), CipherChaCha20Poly1305) {
		t.Error("modern lacks chacha20-poly1305")
	}
}

func TestModernHasNoLegacy(t *testing.T) {
	for _, a := range all(Modern()) {
		if IsLegacy(a) {
			t.Errorf("modern contains legacy %s", a)
		}
		if strings.Contains(a, "sha1") || strings.Contains(a, "cbc") {
			t.Errorf("modern contains %s", a)
		}
	}
	if !fips140.Enabled() && Modern().KeyExchanges()[0] != KexMLKEM768X25519 {
		t.Error("post-quantum key exchange must be preferred")
	}
	if FIPS().KeyExchanges()[0] != KexMLKEM768P256 {
		t.Error("FIPS profile must prefer the FIPS-approved post-quantum hybrid")
	}
}

func TestCompatKeepsModernFirst(t *testing.T) {
	m, c := Modern(), Compat()
	if !slices.Equal(c.KeyExchanges()[:len(m.KeyExchanges())], m.KeyExchanges()) {
		t.Error("compat must keep modern key exchanges first")
	}
	for _, a := range []string{KexDH14SHA1, CipherAES128CBC, MACHMACSHA1, xssh.KeyAlgoRSA} {
		if !slices.Contains(all(c), a) {
			t.Errorf("compat lacks %s", a)
		}
	}
}

func TestFIPSExcludesNonApproved(t *testing.T) {
	for _, a := range all(FIPS()) {
		for _, bad := range []string{"chacha", "25519-sha256", "mlkem768x25519", "sha1", "cbc", "gcm"} {
			if strings.Contains(a, bad) {
				t.Errorf("fips contains %s", a)
			}
		}
	}
}

func TestZeroIsModern(t *testing.T) {
	var p Profile
	if !p.IsZero() || p.Name() != NameModern || !slices.Equal(p.Ciphers(), Modern().Ciphers()) {
		t.Fatal("zero profile must behave as Modern")
	}
}

func TestWithoutRestrictPrefer(t *testing.T) {
	p := Modern().Without(KexMLKEM768X25519, CipherChaCha20Poly1305)
	if slices.Contains(p.KeyExchanges(), KexMLKEM768X25519) || slices.Contains(p.Ciphers(), CipherChaCha20Poly1305) {
		t.Fatal("Without did not remove")
	}
	if !slices.Contains(Modern().KeyExchanges(), KexMLKEM768X25519) {
		t.Fatal("Without modified the original")
	}

	r, err := Modern().Override([]string{KexCurve25519, KexMLKEM768X25519}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.KeyExchanges(), []string{KexCurve25519, KexMLKEM768X25519}) {
		t.Fatalf("Override = %v; must keep the given order", r.KeyExchanges())
	}
	if !slices.Equal(r.Ciphers(), Modern().Ciphers()) {
		t.Fatal("nil override must keep the list")
	}
	// An override cannot widen a profile.
	var nip *NotInProfileError
	if _, err := Modern().Override([]string{KexDH14SHA1}, nil, nil, nil); !errors.As(err, &nip) || nip.Algorithm != KexDH14SHA1 {
		t.Fatalf("legacy in modern: err = %v", err)
	}
	if _, err := FIPS().Override(nil, []string{CipherChaCha20Poly1305}, nil, nil); err == nil {
		t.Fatal("chacha20 accepted into the FIPS profile")
	}
	if _, err := Compat().Override([]string{KexDH14SHA1}, nil, nil, nil); err != nil {
		t.Fatalf("legacy in compat: %v", err)
	}
	if _, err := Modern().Override([]string{}, nil, nil, nil); err == nil {
		t.Fatal("empty list accepted")
	}

	h := Modern().PreferHostKeys(xssh.KeyAlgoRSASHA256, "unknown")
	if h.HostKeys()[0] != xssh.KeyAlgoRSASHA256 || len(h.HostKeys()) != len(Modern().HostKeys()) {
		t.Fatalf("PreferHostKeys = %v", h.HostKeys())
	}
	if h.Name() != NameModern {
		t.Fatal("derived profile must keep the name")
	}
}
