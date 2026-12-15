package gssapi

import (
	"crypto/rand"
	"testing"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/types"
)

// FuzzAPRep: the server's reply token is the only Kerberos input that
// comes from the SSH peer. Parsing must fail cleanly, never panic, and
// never establish the context without the session key.
func FuzzAPRep(f *testing.F) {
	for _, tok := range [][]byte{
		[]byte("not asn1"),
		{0x60, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x02, 0x00, 0x30, 0x00},
		{0x60, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x03, 0x00, 0x30, 0x00},
	} {
		f.Add(tok)
	}
	key := make([]byte, 32)
	rand.Read(key)
	f.Fuzz(func(t *testing.T, tok []byte) {
		k := &krb5Context{sessionKey: types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: key}}
		if _, _, err := k.InitSecContext("", tok, false); err == nil || k.established {
			t.Fatalf("token accepted: %x", tok)
		}
	})
}
