package hostkey_test

import (
	"context"
	"fmt"
	"log"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/keys"
)

// known_hosts with trust on first use: new hosts are confirmed by the
// user and remembered; a changed key is always an error.
func ExampleKnownHosts_WithTOFU() {
	kh, err := hostkey.DefaultKnownHosts()
	if err != nil {
		log.Fatal(err)
	}
	kh = kh.WithHashedHosts(true).WithTOFU(func(ctx context.Context, host string, key keys.PublicKey) (bool, error) {
		fmt.Printf("%s presents %s. Trust it? ", host, key.Fingerprint())
		var answer string
		fmt.Scanln(&answer)
		return answer == "yes", nil
	})
	c, err := ssh.Dial(context.Background(), "new-host.example", ssh.WithHostKeys(kh))
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
}

// Pinning for automation: no known_hosts file, only the expected key.
func ExamplePinned() {
	v := hostkey.Pinned("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")
	_, err := ssh.Dial(context.Background(), "build.example:22", ssh.WithHostKeys(v))
	if err != nil {
		log.Fatal(err)
	}
}
