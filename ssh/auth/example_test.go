package auth_test

import (
	"context"
	"fmt"
	"log"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/keys"
)

// Methods are tried in order, as with OpenSSH: the agent, a key file, then
// keyboard-interactive (one-time codes).
func Example() {
	ctx := context.Background()
	var methods []auth.Method
	if a, err := agent.Dial(ctx); err == nil {
		methods = append(methods, auth.Agent(a))
	}
	if k, err := keys.LoadIdentityFile("/home/me/.ssh/id_ed25519", nil); err == nil {
		methods = append(methods, auth.PublicKeys(k))
	}
	methods = append(methods, auth.KeyboardInteractive(
		func(ctx context.Context, user, instruction string, qs []auth.Question) ([]string, error) {
			answers := make([]string, len(qs))
			for i, q := range qs {
				fmt.Print(q.Text)
				fmt.Scanln(&answers[i])
			}
			return answers, nil
		}))
	c, err := ssh.Dial(ctx, "host.example", ssh.WithUser("me"), ssh.WithAuth(methods...))
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
}
