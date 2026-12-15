package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
	xagent "github.com/ramzes4rules/warren/internal/xssh/agent"
)

// Signal is a POSIX signal name without the "SIG" prefix (RFC 4254 §6.10).
type Signal string

// Signals that RFC 4254 §6.10 names; servers may accept others.
const (
	SIGABRT Signal = "ABRT"
	SIGALRM Signal = "ALRM"
	SIGFPE  Signal = "FPE"
	SIGHUP  Signal = "HUP"
	SIGILL  Signal = "ILL"
	SIGINT  Signal = "INT"
	SIGKILL Signal = "KILL"
	SIGPIPE Signal = "PIPE"
	SIGQUIT Signal = "QUIT"
	SIGSEGV Signal = "SEGV"
	SIGTERM Signal = "TERM"
	SIGUSR1 Signal = "USR1"
	SIGUSR2 Signal = "USR2"
)

// stderrTail is how much standard error an ExitError keeps.
const stderrTail = 64 << 10

// Session runs one command, shell or subsystem. Set the standard streams
// before starting it. A Session is not safe for concurrent use, like
// exec.Cmd; Signal may be called from another goroutine.
type Session struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	s       *xssh.Session
	c       *Client
	release func()

	mu      sync.Mutex
	started bool
	tail    *tailBuffer
	stop    func() bool
	ctx     context.Context
}

// NewSession opens a session channel.
func (c *Client) NewSession(ctx context.Context) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	type result struct {
		s   *xssh.Session
		err error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := c.x.NewSession()
		ch <- result{s, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			release()
			if c.lost(r.err) {
				return nil, ErrClosed
			}
			return nil, fmt.Errorf("ssh: new session: %w", r.err)
		}
		sess := &Session{s: r.s, c: c, release: release}
		if c.o.forwardAgent != nil {
			// Servers may refuse (AllowAgentForwarding no); the session
			// is still usable, as with OpenSSH.
			_ = sess.RequestAgentForwarding()
		}
		return sess, nil
	case <-ctx.Done():
		// The open may still complete; close the late session.
		go func() {
			if r := <-ch; r.err == nil {
				_ = r.s.Close()
			}
			release()
		}()
		return nil, ctx.Err()
	}
}

// Setenv sets an environment variable before the command starts. Servers
// accept only variables allowed by their configuration (OpenSSH AcceptEnv).
func (s *Session) Setenv(name, value string) error {
	if err := s.s.Setenv(name, value); err != nil {
		return fmt.Errorf("ssh: setenv %s: %w", name, err)
	}
	return nil
}

// SendRequest sends a channel request (RFC 4254 §5.4) on the session, for
// requests this package has no method for. ssh/terminal uses it for
// pty-req and window-change. With wantReply it returns the server's answer.
func (s *Session) SendRequest(name string, wantReply bool, payload []byte) (bool, error) {
	ok, err := s.s.SendRequest(name, wantReply, payload)
	if err != nil {
		return false, fmt.Errorf("ssh: request %s: %w", name, err)
	}
	return ok, nil
}

// RequestAgentForwarding asks the server to forward its agent socket to
// the agent passed to Client.ForwardAgent.
func (s *Session) RequestAgentForwarding() error {
	if err := xagent.RequestAgentForwarding(s.s); err != nil {
		return fmt.Errorf("ssh: agent forwarding: %w", err)
	}
	return nil
}

// StdinPipe returns a pipe to the command's standard input, instead of
// Stdin. Closing it sends EOF. Call it before the command starts.
func (s *Session) StdinPipe() (io.WriteCloser, error) {
	if s.Stdin != nil {
		return nil, errors.New("ssh: Stdin already set")
	}
	w, err := s.s.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("ssh: stdin pipe: %w", err)
	}
	return w, nil
}

// StdoutPipe returns the command's standard output as a stream, instead
// of Stdout. It reads the channel directly, without a copying goroutine:
// read it continuously, or the server stops sending (the channel window
// fills) and Wait does not return. Call it before the command starts.
func (s *Session) StdoutPipe() (io.Reader, error) {
	if s.Stdout != nil {
		return nil, errors.New("ssh: Stdout already set")
	}
	r, err := s.s.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("ssh: stdout pipe: %w", err)
	}
	return r, nil
}

func (s *Session) prepare(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("ssh: session already started")
	}
	s.started = true
	s.ctx = ctx
	s.s.Stdin, s.s.Stdout = s.Stdin, s.Stdout
	if s.Stderr != nil {
		s.s.Stderr = s.Stderr
	} else {
		s.tail = &tailBuffer{max: stderrTail}
		s.s.Stderr = s.tail
	}
	// Like exec.CommandContext: cancelling ctx kills the remote command.
	s.stop = context.AfterFunc(ctx, func() {
		_ = s.s.Signal(xssh.SIGKILL)
		_ = s.s.Close()
	})
	return nil
}

func (s *Session) startErr(op string, err error) error {
	if err == nil {
		return nil
	}
	s.stop()
	if ctxErr := s.ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return fmt.Errorf("ssh: %s: %w", op, err)
}

// Start starts cmd. ctx covers the command's whole run: cancelling it sends
// SIGKILL and closes the session.
func (s *Session) Start(ctx context.Context, cmd string) error {
	if err := s.prepare(ctx); err != nil {
		return err
	}
	return s.startErr("start", s.s.Start(cmd))
}

// Shell starts the user's login shell.
func (s *Session) Shell(ctx context.Context) error {
	if err := s.prepare(ctx); err != nil {
		return err
	}
	return s.startErr("shell", s.s.Shell())
}

// Subsystem starts a subsystem such as "sftp".
func (s *Session) Subsystem(ctx context.Context, name string) error {
	if err := s.prepare(ctx); err != nil {
		return err
	}
	return s.startErr("subsystem "+name, s.s.RequestSubsystem(name))
}

// Signal sends a signal to the remote process. Many servers, including
// OpenSSH before 9.8 for non-PTY sessions, ignore signals.
func (s *Session) Signal(sig Signal) error {
	if err := s.s.Signal(xssh.Signal(sig)); err != nil {
		return fmt.Errorf("ssh: signal %s: %w", sig, err)
	}
	return nil
}

// Wait waits for the command to exit and for its output to be copied.
// It returns nil, an *ExitError, ErrExitMissing, or the context's error if
// the command was cancelled.
func (s *Session) Wait() error {
	err := s.s.Wait()
	cancelled := !s.stop()
	if cancelled && s.ctx.Err() != nil {
		return s.ctx.Err()
	}
	var xe *xssh.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &xe):
		ee := &ExitError{Status: xe.ExitStatus(), Signal: xe.Signal(), Msg: xe.Msg()}
		if ee.Signal != "" {
			ee.Status = -1
		}
		if s.tail != nil {
			ee.Stderr = s.tail.Bytes()
		}
		return ee
	case errors.As(err, new(*xssh.ExitMissingError)):
		return ErrExitMissing
	}
	if s.c.isClosed() {
		return ErrClosed
	}
	return fmt.Errorf("ssh: wait: %w", err)
}

// Run starts cmd and waits for it.
func (s *Session) Run(ctx context.Context, cmd string) error {
	if err := s.Start(ctx, cmd); err != nil {
		return err
	}
	return s.Wait()
}

// Output runs cmd and returns its standard output.
func (s *Session) Output(ctx context.Context, cmd string) ([]byte, error) {
	if s.Stdout != nil {
		return nil, errors.New("ssh: Stdout already set")
	}
	var out bytes.Buffer
	s.Stdout = &out
	err := s.Run(ctx, cmd)
	return out.Bytes(), err
}

// Close closes the session. It is safe to call after Wait.
func (s *Session) Close() error {
	err := s.s.Close()
	s.release()
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("ssh: close session: %w", err)
	}
	return nil
}

// tailBuffer keeps the last max bytes written.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return bytes.Clone(t.buf)
}
