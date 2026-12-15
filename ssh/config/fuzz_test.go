package config

import (
	"strings"
	"testing"

	"github.com/ramzes4rules/warren/ssh/algo"
)

// FuzzParseResolve: arbitrary config text must never panic or hang, and
// whatever parses must resolve without panicking.
func FuzzParseResolve(f *testing.F) {
	for _, seed := range []string{
		"Host *\n  User u\n",
		"Host a !b *.c\n  HostName %h.x\n  Port 22\n  IdentityFile ~/.ssh/%r@%h:%p\n",
		"Match host x,!y user z originalhost q\n  ProxyJump a,b@c:1\n",
		"Match all\nKexAlgorithms +ssh-rsa,-*cbc,^aes*\nCiphers \"a b\"\n",
		"Host x\nSetEnv A=1 B=\"2 3\"\nSendEnv LC_*\n",
		"Include none\n",
		"Host =\n",
		"\"unterminated",
	} {
		f.Add(seed, "x")
	}
	f.Fuzz(func(t *testing.T, text, alias string) {
		if strings.Contains(strings.ToLower(text), "include") {
			return // file system access is tested elsewhere
		}
		c, err := Parse(strings.NewReader(text), "fuzz")
		if err != nil || alias == "" {
			return
		}
		h, err := c.Resolve(alias, WithHome("/h"), WithLocalUser("l"))
		if err != nil {
			return
		}
		_, _ = h.Algorithms(algo.Modern())
		_, _ = h.Algorithms(algo.FIPS())
	})
}
