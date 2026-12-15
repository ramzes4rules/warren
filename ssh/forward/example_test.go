package forward_test

import (
	"context"
	"log"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/forward"
	"github.com/ramzes4rules/warren/ssh/pool"
)

// ssh -L 5432:db.internal:5432 bastion
func ExampleLocal() {
	ctx := context.Background()
	c, err := ssh.Dial(ctx, "bastion.example.com" /* options */)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	listen, target, err := forward.ParseLocal("5432:db.internal:5432")
	if err != nil {
		log.Fatal(err)
	}
	f, err := forward.Local(ctx, c, listen, target, forward.WithIdleTimeout(time.Hour))
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("forwarding %s", f.Addr())
	log.Print(f.Wait()) // until Close or until the SSH connection ends
}

// A SOCKS proxy and a reverse tunnel that survive reconnections.
func ExampleRemote_pool() {
	ctx := context.Background()
	p := pool.New(func(ctx context.Context) (*ssh.Client, error) {
		return ssh.Dial(ctx, "gateway.example.com" /* options */)
	}, pool.WithEagerReconnect())
	defer p.Close()

	socks, err := forward.Dynamic(ctx, p, forward.TCP("localhost:1080"))
	if err != nil {
		log.Fatal(err)
	}
	defer socks.Close()

	// The gateway's port 8080 reaches the local web server.
	r, err := forward.Remote(ctx, p, forward.TCP("localhost:8080"), forward.TCP("127.0.0.1:3000"))
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()
	log.Print(r.Wait())
}
