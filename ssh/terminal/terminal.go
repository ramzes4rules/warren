// Package terminal runs interactive sessions with a pseudo-terminal:
// shells and full-screen programs such as htop, mc, vim and tmux.
//
// Open is for applications that draw the screen themselves (a GUI
// terminal emulator): they write key presses to Stdin, render Stdout
// and call Resize. Run connects a session to the local console instead,
// like the ssh command.
//
// The byte stream is passed through untouched in both directions:
// alternate screen, mouse reporting, bracketed paste and OSC sequences
// are the emulator's business.
package terminal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/ramzes4rules/warren/ssh"
)

// DefaultTerm is the TERM value sent when none is set.
const DefaultTerm = "xterm-256color"

// ErrClosed is returned for writes and resizes after the session ended.
var ErrClosed = errors.New("terminal: session closed")

// Size is the terminal size in characters and, optionally, pixels.
type Size struct {
	Cols, Rows        int
	WidthPx, HeightPx int // 0 if unknown
}

func (s Size) valid() bool {
	return s.Cols > 0 && s.Rows > 0 && s.WidthPx >= 0 && s.HeightPx >= 0 &&
		uint64(s.Cols) <= 1<<32-1 && uint64(s.Rows) <= 1<<32-1 &&
		uint64(s.WidthPx) <= 1<<32-1 && uint64(s.HeightPx) <= 1<<32-1
}

func (s Size) append(b []byte) []byte {
	for _, v := range [...]int{s.Cols, s.Rows, s.WidthPx, s.HeightPx} {
		b = binary.BigEndian.AppendUint32(b, uint32(v)) // #nosec G115 -- checked by valid
	}
	return b
}

// Recorder receives a copy of the session's traffic as it passes, for
// example an observe.Asciicast. Calls come from several goroutines but
// never concurrently.
type Recorder interface {
	Output(p []byte)
	Input(p []byte)
	Resize(cols, rows int)
}

// Option configures Open and Run.
type Option func(*options)

type options struct {
	term    string
	size    Size
	sizeSet bool
	modes   Modes
	env     map[string]string
	command string
	rec     Recorder
	stdin   io.Reader
	stdout  io.Writer
	in, out *os.File
	getenv  func(string) string
	environ func() []string
}

// WithTerm sets TERM (default DefaultTerm; Run uses the local TERM if set).
func WithTerm(term string) Option { return func(o *options) { o.term = term } }

// WithSize sets the initial size (default 80x24; Run uses the console's).
func WithSize(s Size) Option { return func(o *options) { o.size, o.sizeSet = s, true } }

// WithModes replaces DefaultModes.
func WithModes(m Modes) Option { return func(o *options) { o.modes = m.Clone() } }

// WithEnv adds environment variables to the defaults (LANG, LC_* and
// COLORTERM, see DefaultEnv) or overrides them; an empty value removes a
// default. The server accepts only what its configuration allows
// (OpenSSH AcceptEnv); Terminal.RejectedEnv lists what it refused.
func WithEnv(env map[string]string) Option {
	return func(o *options) {
		if o.env == nil {
			o.env = map[string]string{}
		}
		for k, v := range env {
			o.env[k] = v
		}
	}
}

// WithCommand runs cmd with the terminal instead of the login shell.
func WithCommand(cmd string) Option { return func(o *options) { o.command = cmd } }

// WithRecorder records the session, see observe.NewAsciicast.
func WithRecorder(r Recorder) Option { return func(o *options) { o.rec = r } }

// WithStdio makes Open read key presses from stdin and write the output
// to stdout instead of creating pipes. Terminal.Stdin and Terminal.Stdout
// then return nil.
func WithStdio(stdin io.Reader, stdout io.Writer) Option {
	return func(o *options) { o.stdin, o.stdout = stdin, stdout }
}

// WithConsole makes Run use these console files instead of os.Stdin and
// os.Stdout.
func WithConsole(in, out *os.File) Option { return func(o *options) { o.in, o.out = in, out } }

func buildOptions(opts []Option) *options {
	o := &options{getenv: os.Getenv, environ: os.Environ}
	for _, opt := range opts {
		opt(o)
	}
	if !o.sizeSet {
		o.size = Size{Cols: 80, Rows: 24}
	}
	if o.modes == nil {
		o.modes = DefaultModes()
	}
	return o
}

// DefaultEnv returns the environment Open sends unless overridden:
//   - LANG and LC_* from the local environment if they name a UTF-8
//     locale, otherwise LANG=C.UTF-8: without a UTF-8 locale mc and htop
//     draw multibyte characters wrongly;
//   - COLORTERM from the local environment, otherwise "truecolor".
func DefaultEnv() map[string]string { return defaultEnv(os.Getenv, os.Environ) }

func defaultEnv(getenv func(string) string, environ func() []string) map[string]string {
	env := map[string]string{}
	for _, kv := range environ() {
		k, v, _ := strings.Cut(kv, "=")
		if (k == "LANG" || strings.HasPrefix(k, "LC_")) && isUTF8Locale(v) {
			env[k] = v
		}
	}
	if env["LANG"] == "" && env["LC_ALL"] == "" {
		env["LANG"] = "C.UTF-8"
	}
	env["COLORTERM"] = "truecolor"
	if c := getenv("COLORTERM"); c != "" {
		env["COLORTERM"] = c
	}
	return env
}

func isUTF8Locale(v string) bool {
	v = strings.ToLower(v)
	return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
}

// Terminal is a running session with a pseudo-terminal.
type Terminal struct {
	sess     *ssh.Session
	rejected []string
	stdinW   *io.PipeWriter // nil with WithStdio
	stdinR   *io.PipeReader
	stdoutR  *io.PipeReader // nil with WithStdio
	stdoutW  *io.PipeWriter
	rs       *resizer
	rec      *syncRecorder

	done chan struct{}
	err  error
}

// Open opens a session, requests a pseudo-terminal and starts the login
// shell (or the WithCommand command). ctx covers the whole session:
// cancelling it kills the remote process. The caller must read Stdout
// (or drain the WithStdio writer) or the session stalls, and must call
// Close.
func Open(ctx context.Context, c *ssh.Client, opts ...Option) (*Terminal, error) {
	return open(ctx, c, buildOptions(opts))
}

func open(ctx context.Context, c *ssh.Client, o *options) (*Terminal, error) {
	if o.term == "" {
		o.term = DefaultTerm
	}
	if !o.size.valid() {
		return nil, fmt.Errorf("terminal: invalid size %dx%d", o.size.Cols, o.size.Rows)
	}
	sess, err := c.NewSession(ctx)
	if err != nil {
		return nil, err
	}
	t := &Terminal{sess: sess, done: make(chan struct{})}
	if o.rec != nil {
		t.rec = &syncRecorder{r: o.rec}
	}
	fail := func(err error) (*Terminal, error) {
		_ = sess.Close()
		return nil, err
	}

	env := defaultEnv(o.getenv, o.environ)
	for k, v := range o.env {
		if v == "" {
			delete(env, k)
		} else {
			env[k] = v
		}
	}
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		ok, err := sess.SendRequest("env", true, appendString(appendString(nil, k), env[k]))
		if err != nil {
			return fail(err)
		}
		if !ok {
			t.rejected = append(t.rejected, k)
		}
	}

	req := appendString(nil, o.term)
	req = o.size.append(req)
	req = appendString(req, string(o.modes.encode()))
	ok, err := sess.SendRequest("pty-req", true, req)
	if err != nil {
		return fail(err)
	}
	if !ok {
		return fail(errors.New("terminal: server refused the pseudo-terminal"))
	}

	if o.stdin != nil {
		sess.Stdin = t.recordInput(o.stdin)
	} else {
		t.stdinR, t.stdinW = io.Pipe()
		sess.Stdin = t.recordInput(t.stdinR)
	}
	out := o.stdout
	if out == nil {
		t.stdoutR, t.stdoutW = io.Pipe()
		out = t.stdoutW
	}
	if t.rec != nil {
		out = io.MultiWriter(out, outputRecorder{t.rec})
	}
	// A pseudo-terminal merges stderr into stdout on the server; stderr
	// only carries extended data from servers that send it anyway. Both
	// are copied by their own goroutines, hence the lock.
	lw := &lockedWriter{w: out}
	sess.Stdout, sess.Stderr = lw, lw

	if t.rec != nil {
		t.rec.Resize(o.size.Cols, o.size.Rows)
	}
	if o.command != "" {
		err = sess.Start(ctx, o.command)
	} else {
		err = sess.Shell(ctx)
	}
	if err != nil {
		return fail(err)
	}
	t.rs = newResizer(o.size, func(s Size) {
		if _, err := sess.SendRequest("window-change", false, s.append(nil)); err == nil && t.rec != nil {
			t.rec.Resize(s.Cols, s.Rows)
		}
	})
	go t.wait()
	return t, nil
}

func (t *Terminal) wait() {
	t.err = t.sess.Wait()
	t.rs.stop()
	if t.stdoutW != nil {
		_ = t.stdoutW.Close()
	}
	if t.stdinR != nil {
		_ = t.stdinR.CloseWithError(ErrClosed)
	}
	close(t.done)
}

func (t *Terminal) recordInput(r io.Reader) io.Reader {
	if t.rec == nil {
		return r
	}
	return inputRecorder{r, t.rec}
}

// Stdin returns the writer for key presses and pasted text, nil with
// WithStdio. Close it to send EOF. Writes fail with ErrClosed after the
// session ended.
func (t *Terminal) Stdin() io.WriteCloser {
	if t.stdinW == nil {
		return nil
	}
	return stdinWriter{t.stdinW}
}

type stdinWriter struct{ w *io.PipeWriter }

func (s stdinWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if errors.Is(err, io.ErrClosedPipe) {
		err = ErrClosed
	}
	return n, err
}

func (s stdinWriter) Close() error { return s.w.Close() }

// Stdout returns the terminal output, nil with WithStdio. It reaches
// EOF when the session ends.
func (t *Terminal) Stdout() io.Reader {
	if t.stdoutR == nil {
		return nil
	}
	return t.stdoutR
}

// RejectedEnv lists the environment variables the server refused.
func (t *Terminal) RejectedEnv() []string { return slices.Clone(t.rejected) }

// Resize reports a new terminal size to the server. Calls are coalesced:
// at most one window-change is sent per 50 ms, the latest size wins.
func (t *Terminal) Resize(s Size) error {
	if !s.valid() {
		return fmt.Errorf("terminal: invalid size %dx%d", s.Cols, s.Rows)
	}
	select {
	case <-t.done:
		return ErrClosed
	default:
	}
	t.rs.set(s)
	return nil
}

// Signal sends a signal to the remote process. With a pseudo-terminal it
// is usually simpler to write the control character (Ctrl-C is 0x03).
func (t *Terminal) Signal(sig ssh.Signal) error { return t.sess.Signal(sig) }

// Done is closed when the session has ended.
func (t *Terminal) Done() <-chan struct{} { return t.done }

// Wait waits for the session to end and returns its result like
// ssh.Session.Wait: nil, an *ssh.ExitError, ssh.ErrExitMissing or the
// context's error.
func (t *Terminal) Wait() error {
	<-t.done
	return t.err
}

// Close ends the session and frees its channel. It is safe to call more
// than once and after Wait.
func (t *Terminal) Close() error {
	if t.stdoutR != nil {
		// Nobody reads any more: let the output copy finish.
		_ = t.stdoutR.CloseWithError(ErrClosed)
	}
	err := t.sess.Close()
	<-t.done
	return err
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) // #nosec G115 -- strings here are small
	return append(b, s...)
}

// syncRecorder serialises recorder calls from the copy goroutines.
type syncRecorder struct {
	mu sync.Mutex
	r  Recorder
}

func (s *syncRecorder) Output(p []byte) { s.mu.Lock(); s.r.Output(p); s.mu.Unlock() }
func (s *syncRecorder) Input(p []byte)  { s.mu.Lock(); s.r.Input(p); s.mu.Unlock() }
func (s *syncRecorder) Resize(c, r int) { s.mu.Lock(); s.r.Resize(c, r); s.mu.Unlock() }

type outputRecorder struct{ r *syncRecorder }

func (o outputRecorder) Write(p []byte) (int, error) {
	o.r.Output(p)
	return len(p), nil
}

type inputRecorder struct {
	in io.Reader
	r  *syncRecorder
}

func (i inputRecorder) Read(p []byte) (int, error) {
	n, err := i.in.Read(p)
	if n > 0 {
		i.r.Input(p[:n])
	}
	return n, err
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
