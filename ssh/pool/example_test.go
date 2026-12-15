package pool_test

import (
	"context"
	"log"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/forward"
	"github.com/ramzes4rules/warren/ssh/pool"
)

// One shared connection that reconnects: commands and tunnels keep
// working across network drops.
func Example() {
	ctx := context.Background()
	conn := pool.New(func(ctx context.Context) (*ssh.Client, error) {
		return ssh.Dial(ctx, "host.example", ssh.WithKeepalive(15*time.Second, 3))
	}, pool.WithBackoff(time.Second, time.Minute))
	defer conn.Close()

	// -L through whichever connection is current.
	listen, target, _ := forward.ParseLocal("5432:db.internal:5432")
	tunnel, err := forward.Local(ctx, conn, listen, target)
	if err != nil {
		log.Fatal(err)
	}
	defer tunnel.Close()

	sess, err := conn.NewSession(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer sess.Close()
	if err := sess.Run(ctx, "uptime"); err != nil {
		log.Fatal(err)
	}
}
