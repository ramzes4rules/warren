package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"golang.org/x/term"

	"github.com/ramzes4rules/warren/ssh"
)

// ErrNotTerminal is returned by Run when the console is not a terminal.
var ErrNotTerminal = errors.New("terminal: not a terminal")

// Run connects an interactive session to the local console, like the ssh
// command: the console is switched to raw mode for the session's
// duration, key presses go to the server unchanged, the output goes to
// the console, and size changes (SIGWINCH on Unix, console buffer events
// on Windows) are forwarded. TERM defaults to the local TERM.
//
// The console mode is restored when Run returns, including when the
// session fails or a panic unwinds through Run. On Unix SIGHUP and
// SIGTERM end the session and Run returns an error wrapping
// ErrInterrupted instead of the process dying with the console in raw
// mode.
func Run(ctx context.Context, c *ssh.Client, opts ...Option) (err error) {
	o := buildOptions(opts)
	if o.term == "" {
		o.term = o.getenv("TERM")
	}
	in, out := o.in, o.out
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	if !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) { // #nosec G115 -- file descriptors fit in int
		return ErrNotTerminal
	}
	if !o.sizeSet {
		if s, err := consoleSize(out); err == nil {
			o.size = s
		}
	}

	restore, err := makeRaw(in, out)
	if err != nil {
		return fmt.Errorf("terminal: raw mode: %w", err)
	}
	defer func() {
		if rerr := restore(); rerr != nil && err == nil {
			err = fmt.Errorf("terminal: restore console: %w", rerr)
		}
	}()

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stopSignals := onTerminate(func(sig os.Signal) {
		cancel(fmt.Errorf("%w: %v", ErrInterrupted, sig))
	})
	defer stopSignals()

	input, err := newConsoleReader(in)
	if err != nil {
		return fmt.Errorf("terminal: console input: %w", err)
	}
	defer input.cancel()

	o.stdin, o.stdout = input, out
	t, err := open(ctx, c, o)
	if err != nil {
		return causeOf(ctx, err)
	}
	defer t.Close()

	var wg sync.WaitGroup
	defer wg.Wait()
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	wg.Add(1)
	go func() {
		defer wg.Done()
		watchSize(watchCtx, input.resized(), func() {
			if s, err := consoleSize(out); err == nil {
				_ = t.Resize(s)
			}
		})
	}()

	err = t.Wait()
	input.cancel()
	return causeOf(ctx, err)
}

// ErrInterrupted is wrapped by Run's error when a termination signal
// ended the session.
var ErrInterrupted = errors.New("terminal: interrupted")

func causeOf(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil && errors.Is(cause, ErrInterrupted) {
		return cause
	}
	return err
}

// consoleReader reads console input and can be cancelled: Read returns
// io.EOF after cancel, even when no key was pressed.
type consoleReader interface {
	io.Reader
	cancel()
	// resized delivers console size change notifications where the input
	// stream carries them (Windows); nil elsewhere.
	resized() <-chan struct{}
}
