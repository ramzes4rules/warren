package keys

import "testing"

// FuzzParse: key parsers must reject garbage without panicking.
func FuzzParse(f *testing.F) {
	f.Add([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl u@h"))
	f.Add([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"))
	f.Add([]byte{0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9'})
	f.Fuzz(func(t *testing.T, data []byte) {
		if k, _, err := ParseAuthorizedKey(data); err == nil {
			_ = k.Fingerprint()
			_, _ = k.Certificate()
		}
		if k, err := ParsePublicKey(data); err == nil {
			_ = k.String()
		}
		_, _ = ParsePrivateKey(data, nil)
	})
}
