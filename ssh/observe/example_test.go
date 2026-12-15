package observe_test

import (
	"context"
	"log"
	"log/slog"
	"os"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/observe"
)

// Audit events to slog: host key decisions, authentication, legacy
// algorithms, disconnects.
func ExampleSlog() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	c, err := ssh.Dial(context.Background(), "host.example", ssh.WithObserver(observe.Slog(logger)))
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
}
