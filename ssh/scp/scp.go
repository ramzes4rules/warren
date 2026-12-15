package scp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ramzes4rules/warren/ssh"
)

// SessionOpener opens SSH sessions: *ssh.Client and *pool.Conn.
type SessionOpener interface {
	NewSession(ctx context.Context) (*ssh.Session, error)
}

// Option configures Upload and Download.
type Option func(*options)

type options struct {
	recursive bool
	preserve  bool
	progress  func(Progress)
	command   string
	quote     func(string) (string, error)
}

// WithRecursive copies directories (scp -r).
func WithRecursive() Option { return func(o *options) { o.recursive = true } }

// WithPreserve copies permission bits and times (scp -p).
func WithPreserve() Option { return func(o *options) { o.preserve = true } }

// WithProgress calls fn as each file is copied (at most every 100 ms,
// and when it ends).
func WithProgress(fn func(Progress)) Option { return func(o *options) { o.progress = fn } }

// WithCommand sets the remote scp program (default "scp").
func WithCommand(cmd string) Option { return func(o *options) { o.command = cmd } }

// WithWindowsServer quotes the remote path for cmd.exe, the default shell
// of Win32-OpenSSH, instead of a POSIX shell.
func WithWindowsServer() Option { return func(o *options) { o.quote = quoteWindows } }

// Progress reports one file.
type Progress struct {
	Path  string // local path
	Bytes int64
	Total int64
	Done  bool
}

// Result summarizes a copy.
type Result struct {
	Files int
	Bytes int64
}

// RemoteError is an error the remote scp reported in the protocol (for
// example "No such file or directory").
type RemoteError struct {
	Msg string
}

func (e *RemoteError) Error() string { return "scp: remote: " + e.Msg }

// ProtocolError: the server sent something the protocol does not allow,
// or a name that would write outside the destination. The copy stops.
type ProtocolError struct {
	Msg string
}

func (e *ProtocolError) Error() string { return "scp: protocol: " + e.Msg }

func protoErr(format string, a ...any) error {
	return &ProtocolError{Msg: fmt.Sprintf(format, a...)}
}

// maxLine bounds a protocol line: mode, size and a file name.
const maxLine = 8 << 10

func newOptions(opts []Option) *options {
	o := &options{command: "scp", quote: quotePOSIX}
	for _, f := range opts {
		f(o)
	}
	return o
}

// quotePOSIX quotes for sh: everything literal inside single quotes.
func quotePOSIX(s string) (string, error) {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", nil
}

// quoteWindows quotes for cmd.exe. Double quotes and % cannot be made
// literal reliably there.
func quoteWindows(s string) (string, error) {
	if strings.ContainsAny(s, "\"%\r\n") {
		return "", fmt.Errorf("scp: path %q cannot be quoted for cmd.exe", s)
	}
	return `"` + s + `"`, nil
}

func (o *options) commandLine(mode, remote string) (string, error) {
	if remote == "" {
		return "", errors.New("scp: empty remote path")
	}
	q, err := o.quote(remote)
	if err != nil {
		return "", err
	}
	cmd := o.command + " " + mode
	if o.recursive {
		cmd += " -r"
	}
	if o.preserve {
		cmd += " -p"
	}
	return cmd + " -- " + q, nil
}

// run starts the remote scp and gives the copy function its streams.
func run(ctx context.Context, s SessionOpener, cmdline string, copyFn func(r *bufio.Reader, w io.Writer) error) error {
	sess, err := s.NewSession(ctx)
	if err != nil {
		return err
	}
	defer sess.Close()
	w, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	r, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sess.Start(ctx, cmdline); err != nil {
		return err
	}
	cerr := copyFn(bufio.NewReaderSize(r, 64<<10), w)
	_ = w.Close()
	if cerr != nil {
		_ = sess.Close()
		_ = sess.Wait()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return cerr
	}
	if err := sess.Wait(); err != nil {
		return fmt.Errorf("scp: remote command: %w", err)
	}
	return nil
}

// ack reads the server's answer: 0 ok, 1 error, 2 fatal error.
func ack(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return eof(err)
	}
	switch b {
	case 0:
		return nil
	case 1, 2:
		line, err := readLine(r)
		if err != nil {
			return err
		}
		return &RemoteError{Msg: line}
	}
	return protoErr("unexpected response byte %#x", b)
}

func eof(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return protoErr("remote scp ended unexpectedly")
	}
	return err
}

func readLine(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		frag, err := r.ReadSlice('\n')
		sb.Write(frag)
		if sb.Len() > maxLine {
			return "", protoErr("line longer than %d bytes", maxLine)
		}
		if err == nil {
			return strings.TrimSuffix(sb.String(), "\n"), nil
		}
		if err != bufio.ErrBufferFull {
			return "", eof(err)
		}
	}
}

// tracker throttles progress reports.
type tracker struct {
	fn   func(Progress)
	p    Progress
	last time.Time
}

func (t *tracker) Write(b []byte) (int, error) {
	t.p.Bytes += int64(len(b))
	if t.fn != nil && time.Since(t.last) >= 100*time.Millisecond {
		t.last = time.Now()
		t.fn(t.p)
	}
	return len(b), nil
}

func (t *tracker) done() {
	if t.fn != nil {
		t.p.Done = true
		t.fn(t.p)
	}
}

// Upload copies local (a file, or with WithRecursive a directory) to
// remote. As with scp, if remote is an existing directory the copy goes
// inside it.
func Upload(ctx context.Context, s SessionOpener, local, remote string, opts ...Option) (*Result, error) {
	o := newOptions(opts)
	fi, err := os.Stat(local)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() && !o.recursive {
		return nil, fmt.Errorf("scp: %s is a directory (use WithRecursive)", local)
	}
	cmd, err := o.commandLine("-t", remote)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	err = run(ctx, s, cmd, func(r *bufio.Reader, w io.Writer) error {
		if err := ack(r); err != nil {
			return err
		}
		up := &uploader{ctx: ctx, o: o, r: r, w: w, res: res}
		return up.send(local, fi)
	})
	return res, err
}

type uploader struct {
	ctx context.Context
	o   *options
	r   *bufio.Reader
	w   io.Writer
	res *Result
}

func (u *uploader) line(format string, a ...any) error {
	if _, err := fmt.Fprintf(u.w, format, a...); err != nil {
		return u.writeErr(err)
	}
	return ack(u.r)
}

// remoteWriter marks write errors, which io.CopyN would otherwise mix up
// with the local file ending early (both can be io.EOF).
type remoteWriter struct{ w io.Writer }

type writeError struct{ err error }

func (e writeError) Error() string { return e.err.Error() }

func (r remoteWriter) Write(p []byte) (int, error) {
	n, err := r.w.Write(p)
	if err != nil {
		err = writeError{err}
	}
	return n, err
}

// writeErr prefers the remote's own explanation of why it stopped
// reading.
func (u *uploader) writeErr(err error) error {
	var re *RemoteError
	if aerr := ack(u.r); errors.As(aerr, &re) {
		return re
	}
	return eof(err)
}

func (u *uploader) send(p string, fi fs.FileInfo) error {
	if err := u.ctx.Err(); err != nil {
		return err
	}
	name := fi.Name()
	if strings.ContainsAny(name, "\n\r") {
		return fmt.Errorf("scp: %q: file names with line breaks cannot be sent", p)
	}
	if u.o.preserve {
		mt := fi.ModTime().Unix()
		// The access time is sent as the modification time: Go has no
		// portable access time, and scp -p users care about mtime.
		if err := u.line("T%d 0 %d 0\n", max(mt, 0), max(mt, 0)); err != nil {
			return err
		}
	}
	if fi.IsDir() {
		if err := u.line("D%04o 0 %s\n", fi.Mode().Perm(), name); err != nil {
			return err
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return err
		}
		for _, e := range entries {
			cp := filepath.Join(p, e.Name())
			cfi, err := os.Stat(cp) // follows links, like scp
			if err != nil {
				return err
			}
			if !cfi.IsDir() && !cfi.Mode().IsRegular() {
				continue
			}
			if e.Type()&fs.ModeSymlink != 0 && cfi.IsDir() {
				continue // linked directories can form cycles
			}
			if err := u.send(cp, cfi); err != nil {
				return err
			}
		}
		return u.line("E\n")
	}
	f, err := os.Open(p) // #nosec G304 -- the caller names what to upload
	if err != nil {
		return err
	}
	defer f.Close()
	size := fi.Size()
	if err := u.line("C%04o %d %s\n", fi.Mode().Perm(), size, name); err != nil {
		return err
	}
	tr := &tracker{fn: u.o.progress, p: Progress{Path: p, Total: size}}
	n, err := io.CopyN(io.MultiWriter(remoteWriter{u.w}, tr), f, size)
	u.res.Bytes += n
	if err != nil {
		var we writeError
		if errors.As(err, &we) {
			return u.writeErr(we.err)
		}
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("scp: %s shrank while being sent", p)
		}
		return err
	}
	if _, err := u.w.Write([]byte{0}); err != nil {
		return u.writeErr(err)
	}
	if err := ack(u.r); err != nil {
		return err
	}
	tr.done()
	u.res.Files++
	return nil
}

// Download copies remote (a file, or with WithRecursive a directory) to
// local. If local is an existing directory the copy goes inside it under
// the remote name, otherwise it is created as local.
//
// The server is not trusted with names: each must be a single safe path
// element (no "..", separators, or on Windows reserved names), all writes
// go through os.Root so they cannot leave the destination even through
// existing symbolic links, and the server may send only the one file or
// directory that was asked for.
func Download(ctx context.Context, s SessionOpener, remote, local string, opts ...Option) (*Result, error) {
	o := newOptions(opts)
	cmd, err := o.commandLine("-f", remote)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	err = run(ctx, s, cmd, func(r *bufio.Reader, w io.Writer) error {
		d := &downloader{ctx: ctx, o: o, r: r, w: w, res: res, local: local}
		defer d.close()
		return d.receive()
	})
	return res, err
}

type downloader struct {
	ctx   context.Context
	o     *options
	r     *bufio.Reader
	w     io.Writer
	res   *Result
	local string

	root  *os.Root
	stack []string      // relative paths of open directories
	top   bool          // the one top-level entry was received
	times *[2]time.Time // from the last T record: mtime, atime
	dirs  map[string]dirMode
	warn  error
}

func (d *downloader) close() {
	if d.root != nil {
		_ = d.root.Close()
	}
}

// ok acknowledges a record. A failed write means the remote side is gone;
// what it sent before leaving is still to be read, and reading decides
// the outcome (its error message, or a cut-off copy).
func (d *downloader) ok() error {
	_, _ = d.w.Write([]byte{0})
	return nil
}

func safeName(name string) bool {
	return name != "" && name != "." && filepath.Base(name) == name &&
		filepath.IsLocal(name) && !strings.ContainsAny(name, "/\x00")
}

// target opens the root for the top-level entry and returns its path in
// the root.
func (d *downloader) target(name string) (string, error) {
	if d.top {
		return "", protoErr("server sent more than the requested entry (%q)", name)
	}
	d.top = true
	dir, rel := d.local, name
	if fi, err := os.Stat(d.local); err != nil || !fi.IsDir() {
		dir, rel = filepath.Dir(d.local), filepath.Base(d.local)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	d.root = root
	return rel, nil
}

func (d *downloader) path(name string) (string, error) {
	if !safeName(name) {
		return "", protoErr("unsafe file name %q", name)
	}
	if len(d.stack) == 0 {
		return d.target(name)
	}
	return filepath.Join(d.stack[len(d.stack)-1], name), nil
}

func parseHeader(line string) (fs.FileMode, int64, string, error) {
	modeS, rest, ok1 := strings.Cut(line, " ")
	sizeS, name, ok2 := strings.Cut(rest, " ")
	if !ok1 || !ok2 || len(modeS) != 4 {
		return 0, 0, "", protoErr("malformed header %q", line)
	}
	mode, err := strconv.ParseUint(modeS, 8, 32)
	if err != nil || mode > 0o7777 {
		return 0, 0, "", protoErr("bad mode in %q", line)
	}
	size, err := strconv.ParseInt(sizeS, 10, 64)
	if err != nil || size < 0 {
		return 0, 0, "", protoErr("bad size in %q", line)
	}
	return fs.FileMode(mode).Perm(), size, name, nil
}

func parseTimes(line string) (*[2]time.Time, error) {
	f := strings.Fields(line)
	if len(f) != 4 {
		return nil, protoErr("malformed times %q", line)
	}
	var v [4]int64
	for i, s := range f {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 || (i%2 == 1 && n > 999999) {
			return nil, protoErr("malformed times %q", line)
		}
		v[i] = n
	}
	return &[2]time.Time{time.Unix(v[0], v[1]*1000), time.Unix(v[2], v[3]*1000)}, nil
}

func (d *downloader) receive() error {
	if err := d.ok(); err != nil {
		return err
	}
	for {
		if err := d.ctx.Err(); err != nil {
			return err
		}
		typ, err := d.r.ReadByte()
		if err == io.EOF {
			if len(d.stack) != 0 {
				return protoErr("directory not closed")
			}
			if !d.top && d.warn == nil {
				return protoErr("server sent nothing")
			}
			return d.warn
		}
		if err != nil {
			return err
		}
		line, err := readLine(d.r)
		if err != nil {
			return err
		}
		switch typ {
		case 1:
			// Per-file error; scp goes on with the rest.
			d.warn = errors.Join(d.warn, &RemoteError{Msg: line})
			if !d.top && len(d.stack) == 0 {
				d.top = true // the requested entry failed
			}
		case 2:
			return &RemoteError{Msg: line}
		case 'T':
			if d.times, err = parseTimes(line); err != nil {
				return err
			}
			if err := d.ok(); err != nil {
				return err
			}
		case 'C':
			if err := d.file(line); err != nil {
				return err
			}
		case 'D':
			if !d.o.recursive {
				return protoErr("directory sent without WithRecursive")
			}
			mode, _, name, err := parseHeader(line)
			if err != nil {
				return err
			}
			p, err := d.path(name)
			if err != nil {
				return err
			}
			if err := d.root.Mkdir(p, 0o777); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if fi, err := d.root.Lstat(p); err != nil || !fi.IsDir() {
				return fmt.Errorf("scp: %s exists and is not a directory", filepath.Join(d.local, p))
			}
			d.stack = append(d.stack, p)
			d.pending(p, mode)
			if err := d.ok(); err != nil {
				return err
			}
		case 'E':
			if len(d.stack) == 0 {
				return protoErr("end of directory outside a directory")
			}
			p := d.stack[len(d.stack)-1]
			d.stack = d.stack[:len(d.stack)-1]
			if err := d.finishDir(p); err != nil {
				return err
			}
			if err := d.ok(); err != nil {
				return err
			}
		default:
			return protoErr("unknown record %q", string(typ))
		}
	}
}

// dirMode holds a directory's attributes until it is complete: it must
// stay writable while it is filled.
type dirMode struct {
	mode  fs.FileMode
	times *[2]time.Time
}

func (d *downloader) pending(p string, mode fs.FileMode) {
	if d.dirs == nil {
		d.dirs = map[string]dirMode{}
	}
	d.dirs[p] = dirMode{mode: mode, times: d.times}
	d.times = nil
}

func (d *downloader) finishDir(p string) error {
	dm := d.dirs[p]
	delete(d.dirs, p)
	if !d.o.preserve {
		return nil
	}
	if err := d.root.Chmod(p, dm.mode); err != nil {
		return err
	}
	if dm.times != nil {
		return d.root.Chtimes(p, dm.times[1], dm.times[0])
	}
	return nil
}

func (d *downloader) file(line string) error {
	mode, size, name, err := parseHeader(line)
	if err != nil {
		return err
	}
	p, err := d.path(name)
	if err != nil {
		return err
	}
	times := d.times
	d.times = nil
	perm := fs.FileMode(0o666)
	if d.o.preserve {
		perm = mode
	}
	f, err := d.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if err := d.ok(); err != nil {
		_ = f.Close()
		return err
	}
	tr := &tracker{fn: d.o.progress, p: Progress{Path: filepath.Join(d.local, p), Total: size}}
	n, err := io.CopyN(io.MultiWriter(f, tr), d.r, size)
	d.res.Bytes += n
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return eof(err)
	}
	if err := ack(d.r); err != nil {
		return err
	}
	if d.o.preserve {
		if err := d.root.Chmod(p, mode); err != nil {
			return err
		}
		if times != nil {
			if err := d.root.Chtimes(p, times[1], times[0]); err != nil {
				return err
			}
		}
	}
	if err := d.ok(); err != nil {
		return err
	}
	tr.done()
	d.res.Files++
	return nil
}
