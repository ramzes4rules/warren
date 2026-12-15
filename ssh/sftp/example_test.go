package sftp_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/sftp"
)

func Example() {
	ctx := context.Background()
	conn, err := ssh.Dial(ctx, "files.example.com") // options omitted
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	c, err := sftp.NewClient(ctx, conn)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	// Continue an interrupted upload, then compare SHA-256 sums.
	res, err := c.Upload(ctx, "backup.tar", "incoming/backup.tar",
		sftp.WithResume(), sftp.WithVerify(sftp.VerifyAuto),
		sftp.WithProgress(func(p sftp.Progress) {
			fmt.Printf("\r%s %d/%d", p.Path, p.Bytes, p.Total)
		}))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("\nsent %d bytes, %d already there, verified by %s\n", res.Bytes, res.Resumed, res.Verified)

	if _, err := c.Stat(ctx, "incoming/old.tar"); errors.Is(err, fs.ErrNotExist) {
		fmt.Println("no old backup")
	}
}

func ExampleFromWindows() {
	fmt.Println(sftp.FromWindows(`C:\Users\me\file.txt`))
	fmt.Println(sftp.Join("/C:/Users", "..", "..", "x"))
	// Output:
	// /C:/Users/me/file.txt
	// /C:/x
}

func ExampleClient_FS() {
	var c *sftp.Client // from sftp.NewClient
	ctx := context.Background()
	// Every .log file under /var/log/app, with the standard library.
	matches, err := fs.Glob(c.FS(ctx, "/var/log/app"), "*.log")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(matches)
}
