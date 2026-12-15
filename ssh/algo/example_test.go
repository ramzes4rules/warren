package algo_test

import (
	"fmt"

	"github.com/ramzes4rules/warren/ssh/algo"
)

// Profiles are values: derive one for a server that needs an exception,
// without touching the default.
func Example() {
	p := algo.Modern().Without(algo.CipherChaCha20Poly1305)
	fmt.Println(p.Name(), p.Ciphers()[0])
	fmt.Println(algo.IsLegacy(algo.KexDH14SHA1), algo.IsLegacy(algo.KexCurve25519))
	// Output:
	// modern aes256-gcm@openssh.com
	// true false
}
