package agent_test

import (
	"context"
	"fmt"
	"log"

	"github.com/ramzes4rules/warren/ssh/agent"
)

// Dial finds the agent like OpenSSH: $SSH_AUTH_SOCK on Unix; on Windows
// the Win32-OpenSSH pipe, then Pageant.
func ExampleDial() {
	a, err := agent.Dial(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	list, err := a.Keys(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	for _, k := range list {
		fmt.Println(k.PublicKey.Fingerprint(), k.Comment)
	}
}
