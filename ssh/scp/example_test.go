package scp_test

import (
	"context"
	"log"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/scp"
)

// A router without SFTP: fetch its configuration directory.
func ExampleDownload() {
	ctx := context.Background()
	c, err := ssh.Dial(ctx, "router.example")
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	res, err := scp.Download(ctx, c, "/etc/config", "backup/router", scp.WithRecursive(), scp.WithPreserve())
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("%d files, %d bytes", res.Files, res.Bytes)
}
