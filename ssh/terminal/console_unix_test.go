//go:build linux || darwin

package terminal

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ramzes4rules/warren/internal/testserver"
)

func setSize(t *testing.T, f *os.File, cols, rows int) {
	t.Helper()
	ws := &unix.Winsize{Col: uint16(cols), Row: uint16(rows)}
	if err := unix.IoctlSetWinsize(fdOf(f), unix.TIOCSWINSZ, ws); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunConsole(t *testing.T) {
	s, c := dial(t, testserver.Config{})
	master, slave := openPTY(t)
	setSize(t, slave, 100, 30)
	before, err := getTermios(slave)
	if err != nil {
		t.Fatal(err)
	}

	screen := make(chan string, 16)
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				screen <- string(buf[:n])
			}
			if err != nil {
				close(screen)
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(ctxT(t))
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c, WithConsole(slave, slave), fixedEnv("TERM=screen")) }()

	waitFor(t, "pty-req", func() bool { _, ok := s.PTY(); return ok })
	p, _ := s.PTY()
	if p.Term != "screen" || p.Cols != 100 || p.Rows != 30 {
		t.Errorf("pty = %+v", p)
	}
	raw, _ := getTermios(slave)
	if raw.Lflag&(unix.ICANON|unix.ECHO|unix.ISIG) != 0 {
		t.Error("console not in raw mode")
	}

	// Ctrl-C and an arrow key go to the server as bytes, unprocessed.
	if _, err := master.Write([]byte("ab\x03\x1b[A")); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	timeout := time.After(10 * time.Second)
	for got.String() != "ab\x03\x1b[A" {
		select {
		case s := <-screen:
			got.WriteString(s)
		case <-timeout:
			t.Fatalf("echo = %q", got.String())
		}
	}

	setSize(t, slave, 120, 40)
	syscall.Kill(os.Getpid(), syscall.SIGWINCH)
	waitFor(t, "window-change", func() bool {
		wc := s.WindowChanges()
		return len(wc) > 0 && wc[len(wc)-1] == testserver.WindowChange{Cols: 120, Rows: 40}
	})

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run does not return after cancel")
	}
	after, _ := getTermios(slave)
	if *after != *before {
		t.Error("console mode not restored")
	}
	slave.Close() // the master reader gets EIO
	for range screen {
	}
}

func TestRunInterruptedBySIGTERM(t *testing.T) {
	s, c := dial(t, testserver.Config{})
	master, slave := openPTY(t)
	setSize(t, slave, 80, 24)
	go io.Copy(io.Discard, master)
	before, _ := getTermios(slave)

	done := make(chan error, 1)
	go func() { done <- Run(ctxT(t), c, WithConsole(slave, slave), fixedEnv()) }()
	waitFor(t, "pty-req", func() bool { _, ok := s.PTY(); return ok })
	// The handler is installed before the pty-req is sent.
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case err := <-done:
		if !errors.Is(err, ErrInterrupted) {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run does not return after SIGTERM")
	}
	after, _ := getTermios(slave)
	if *after != *before {
		t.Error("console mode not restored")
	}
}

func TestRunNotTerminal(t *testing.T) {
	_, c := dial(t, testserver.Config{})
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := Run(ctxT(t), c, WithConsole(f, f)); !errors.Is(err, ErrNotTerminal) {
		t.Errorf("Run = %v", err)
	}
}
