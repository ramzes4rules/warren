package keys_test

import (
	"fmt"
	"log"

	"github.com/ramzes4rules/warren/ssh/keys"
)

func ExampleParseAuthorizedKey() {
	line := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@host")
	k, comment, err := keys.ParseAuthorizedKey(line)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(k.Type(), comment)
	fmt.Println(k.Fingerprint())
	// Output:
	// ssh-ed25519 user@host
	// SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
}

func ExampleLoadIdentityFile() {
	// The passphrase is asked for only if the key is encrypted.
	signer, err := keys.LoadIdentityFile("/home/me/.ssh/id_ed25519", func() ([]byte, error) {
		return []byte("passphrase from a prompt"), nil
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(signer.PublicKey().Fingerprint())
}
