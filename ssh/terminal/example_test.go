package terminal_test

import (
	"context"
	"io"
	"os"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/observe"
	"github.com/ramzes4rules/warren/ssh/terminal"
)

// An interactive shell on the local console, recorded for asciinema.
func ExampleRun() {
	ctx := context.Background()
	client, err := ssh.Dial(ctx, "example.com")
	if err != nil {
		return
	}
	defer client.Close()

	f, err := os.Create("session.cast")
	if err != nil {
		return
	}
	defer f.Close()
	rec := observe.NewAsciicast(f, observe.AsciicastOptions{Title: "example.com"})
	defer rec.Close()

	_ = terminal.Run(ctx, client, terminal.WithRecorder(rec))
}

// A GUI terminal: the application renders Stdout and reports key presses
// and window size changes.
func ExampleOpen() {
	ctx := context.Background()
	client, err := ssh.Dial(ctx, "example.com")
	if err != nil {
		return
	}
	defer client.Close()

	t, err := terminal.Open(ctx, client, terminal.WithSize(terminal.Size{Cols: 120, Rows: 40}))
	if err != nil {
		return
	}
	defer t.Close()

	go io.Copy(os.Stdout, t.Stdout()) // the GUI's renderer
	_, _ = t.Stdin().Write([]byte("htop\r"))
	_ = t.Resize(terminal.Size{Cols: 160, Rows: 50})
	_ = t.Wait()
}
