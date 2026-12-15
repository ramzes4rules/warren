//go:build unix

package terminal

import (
	"context"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func fdOf(f *os.File) int { return int(f.Fd()) } // #nosec G115 -- file descriptors fit in int

func makeRaw(in, _ *os.File) (func() error, error) {
	st, err := term.MakeRaw(fdOf(in))
	if err != nil {
		return nil, err
	}
	var once sync.Once
	return func() (err error) {
		once.Do(func() { err = term.Restore(fdOf(in), st) })
		return err
	}, nil
}

func consoleSize(out *os.File) (Size, error) {
	ws, err := unix.IoctlGetWinsize(fdOf(out), unix.TIOCGWINSZ)
	if err != nil {
		return Size{}, err
	}
	s := Size{Cols: int(ws.Col), Rows: int(ws.Row), WidthPx: int(ws.Xpixel), HeightPx: int(ws.Ypixel)}
	if !s.valid() {
		return Size{}, unix.EINVAL
	}
	return s, nil
}

// watchSize calls f on every SIGWINCH until ctx is done.
func watchSize(ctx context.Context, _ <-chan struct{}, f func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGWINCH)
	defer signal.Stop(c)
	for {
		select {
		case <-ctx.Done():
			return
		case <-c:
			f()
		}
	}
}

func onTerminate(f func(os.Signal)) (stop func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case sig := <-c:
			f(sig)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(c)
		close(done)
	}
}

// unixReader reads the console without O_NONBLOCK (which would leak into
// the parent shell through the shared file description): it waits for
// input or for a byte on a cancel pipe, then reads.
type unixReader struct {
	fd     int
	cr, cw int // cancel pipe
	once   sync.Once
	closed bool // the read end is closed; guarded by being in Read
}

func newConsoleReader(in *os.File) (consoleReader, error) {
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		return nil, err
	}
	unix.CloseOnExec(p[0])
	unix.CloseOnExec(p[1])
	return &unixReader{fd: fdOf(in), cr: p[0], cw: p[1]}, nil
}

func (r *unixReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.EOF
	}
	for {
		ready, cancelled, err := waitReadable(r.fd, r.cr)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if cancelled {
			r.closed = true
			_ = unix.Close(r.cr)
			return 0, io.EOF
		}
		if !ready {
			continue
		}
		n, err := unix.Read(r.fd, p)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}

func (r *unixReader) cancel() {
	r.once.Do(func() { _ = unix.Close(r.cw) })
}

func (r *unixReader) resized() <-chan struct{} { return nil }
