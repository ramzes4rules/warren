package ssh_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/config"
	"github.com/ramzes4rules/warren/ssh/pool"
)

// Connect the way the ssh command would: ~/.ssh/config, known_hosts, the
// agent and identity files.
func ExampleDialConfig() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	client, err := ssh.DialConfig(ctx, "myhost", cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	out, err := client.Run(ctx, "uname -a")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s", out)
}

// Connect with explicit settings and the user's agent.
func ExampleDial() {
	ctx := context.Background()
	a, err := agent.Dial(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	client, err := ssh.Dial(ctx, "server.example.com:22",
		ssh.WithUser("deploy"),
		ssh.WithAuth(auth.Agent(a)),
		ssh.WithKeepalive(15*time.Second, 3),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	fmt.Println(client.Info().KeyExchange)
}

// Keep one connection alive for a long-running service.
func ExampleClient_pool() {
	cfg, _ := config.Load()
	conn := pool.New(func(ctx context.Context) (*ssh.Client, error) {
		return ssh.DialConfig(ctx, "myhost", cfg)
	}, pool.WithEagerReconnect())
	defer conn.Close()

	client, err := conn.Client(context.Background()) // reconnects if dropped
	if err != nil {
		log.Fatal(err)
	}
	_, _ = client.Run(context.Background(), "true")
}
