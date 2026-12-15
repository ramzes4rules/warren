package gssapi

import (
	"context"
	"strings"
	"testing"

	"github.com/ramzes4rules/warren/internal/bridge"
)

func TestCCachePath(t *testing.T) {
	t.Setenv("KRB5CCNAME", "")
	cases := map[string]string{
		"/tmp/cc":      "/tmp/cc",
		"FILE:/tmp/cc": "/tmp/cc",
		"file:/tmp/cc": "/tmp/cc",
	}
	for in, want := range cases {
		if got, err := ccachePath(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"KCM:", "KEYRING:persistent:1000", "DIR:/run/user/1000/krb5cc"} {
		if _, err := ccachePath(bad); err == nil || !strings.Contains(err.Error(), "FILE:") {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
	t.Setenv("KRB5CCNAME", "FILE:/env/cc")
	if got, _ := ccachePath(""); got != "/env/cc" {
		t.Errorf("env: %q", got)
	}
}

func TestMethodValidation(t *testing.T) {
	build := func(opts ...Option) error {
		_, b := bridge.MethodBuild(Method(opts...))
		_, err := b(&bridge.AuthEnv{Ctx: context.Background(), User: "u", Host: "h"})
		return err
	}
	if m := Method(); m.Name() != "gssapi-with-mic" {
		t.Fatalf("name = %q", m.Name())
	}
	if err := build(WithDelegation(true)); err == nil {
		t.Error("delegation accepted")
	}
	if err := build(WithSPN("no-slash")); err == nil {
		t.Error("bad SPN accepted")
	}
	if err := build(WithKrb5Conf("/nonexistent/krb5.conf"), WithCredentials(Password("u", "R", "p"))); err == nil {
		t.Error("missing krb5.conf accepted")
	}
}

func TestTokenParsing(t *testing.T) {
	k := &krb5Context{}
	for name, tok := range map[string][]byte{
		"garbage":    []byte("not asn1"),
		"wrong mech": mustFrame(t, []byte{0x02, 0x00}, nil, true),
		"bad type":   mustFrame(t, []byte{0x09, 0x09}, []byte{0x30, 0x00}, false),
		"bad AP-REP": mustFrame(t, []byte{0x02, 0x00}, []byte{0x30, 0x00}, false),
		"KRB-ERROR":  mustFrame(t, []byte{0x03, 0x00}, []byte{0x30, 0x00}, false),
	} {
		if err := k.apRep(tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := k.GetMIC([]byte("x")); err == nil {
		t.Error("MIC before the context is established")
	}
}

func mustFrame(t *testing.T, tokID, msg []byte, otherMech bool) []byte {
	t.Helper()
	b, err := frameToken(tokID, msg)
	if err != nil {
		t.Fatal(err)
	}
	if otherMech {
		// Corrupt the OID's last arc.
		i := strings.Index(string(b), "\x06\x09")
		b[i+10] ^= 0xff
	}
	return b
}

func TestAESOnly(t *testing.T) {
	for _, et := range []int32{17, 18, 19, 20} {
		if !aesEtype(et) {
			t.Errorf("%d rejected", et)
		}
	}
	for _, et := range []int32{1, 3, 16, 23} { // DES, 3DES, RC4
		if aesEtype(et) {
			t.Errorf("%d accepted", et)
		}
	}
}
