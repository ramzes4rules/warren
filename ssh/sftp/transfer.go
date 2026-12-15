package sftp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TransferOption configures Upload, Download, UploadDir and DownloadDir.
type TransferOption func(*transfer)

type transfer struct {
	resume   bool
	verify   Verify
	preserve bool
	follow   bool
	progress func(Progress)
	interval time.Duration
}

// Verify selects how a transfer checks its result with SHA-256.
type Verify int

const (
	// VerifyNone: no check (default). SSH already protects data in
	// transit; a check catches what happens around it — a file changed
	// between a partial transfer and its resume, a faulty disk.
	VerifyNone Verify = iota
	// VerifyAuto hashes the remote file with sha256sum (or shasum -a 256)
	// over an exec session when the server has it, else reads the file back. A
	// mismatch reported by the command is confirmed by reading back, so
	// a chrooted SFTP view different from the shell's cannot fail a
	// good transfer.
	VerifyAuto
	// VerifyReadBack always reads the remote file back over SFTP.
	VerifyReadBack
)

// WithResume continues an interrupted transfer: if the destination is
// shorter than the source, only the rest is sent (like OpenSSH reput and
// reget). It assumes the existing part is a prefix of the source; combine
// with WithVerify to check. A destination longer than the source is an
// error.
func WithResume() TransferOption { return func(t *transfer) { t.resume = true } }

// WithVerify checks the destination's SHA-256 after the transfer; a
// mismatch is a *ChecksumError.
func WithVerify(v Verify) TransferOption { return func(t *transfer) { t.verify = v } }

// WithPreserve copies permission bits and the modification time, like
// scp -p.
func WithPreserve() TransferOption { return func(t *transfer) { t.preserve = true } }

// WithFollowSymlinks makes UploadDir and DownloadDir copy the files that
// symbolic links point to. Links to directories are never followed (they
// can form cycles); without this option all links are skipped.
func WithFollowSymlinks() TransferOption { return func(t *transfer) { t.follow = true } }

// WithProgress calls fn as data is confirmed, at most every 100 ms per
// file plus once when each file ends. fn runs on the transferring
// goroutine: keep it short.
func WithProgress(fn func(Progress)) TransferOption {
	return func(t *transfer) { t.progress = fn }
}

// Progress reports one file's transfer.
type Progress struct {
	Path  string // remote path
	Bytes int64  // bytes now in the destination, including a resumed part
	Total int64  // the source size when the transfer started
	Done  bool   // last report for this file
}

// Result summarizes a transfer.
type Result struct {
	Files   int   // files transferred
	Bytes   int64 // bytes sent in this call
	Resumed int64 // bytes already present and not sent again
	// Skipped lists what directory transfers did not copy: symbolic links
	// (without WithFollowSymlinks), special files, and names that are not
	// safe as local file names (".." or a separator; on Windows also
	// reserved names and ":").
	Skipped []string
	// Verified is how the checksum was confirmed ("" without WithVerify).
	Verified string
}

// Verification methods reported in Result.Verified.
const (
	VerifiedCommand  = "sha256sum"
	VerifiedReadBack = "read-back"
)

// ChecksumError: source and destination differ after the transfer.
type ChecksumError struct {
	Path          string // remote path
	Local, Remote []byte // SHA-256
}

func (e *ChecksumError) Error() string {
	return fmt.Sprintf("sftp: %s: checksum mismatch: local %x, remote %x", e.Path, e.Local, e.Remote)
}

// ErrResumeMismatch: WithResume found a destination longer than the
// source, so it cannot be a partial copy.
var ErrResumeMismatch = errors.New("sftp: destination is longer than the source; cannot resume")

func newTransfer(opts []TransferOption) *transfer {
	t := &transfer{interval: 100 * time.Millisecond}
	for _, o := range opts {
		o(t)
	}
	return t
}

// tracker throttles progress reports for one file.
type tracker struct {
	t    *transfer
	p    Progress
	last time.Time
}

func (t *transfer) track(remote string, start, total int64) *tracker {
	return &tracker{t: t, p: Progress{Path: remote, Bytes: start, Total: total}}
}

func (tr *tracker) add(n int) {
	tr.p.Bytes += int64(n)
	if tr.t.progress == nil {
		return
	}
	if now := time.Now(); now.Sub(tr.last) >= tr.t.interval {
		tr.last = now
		tr.t.progress(tr.p)
	}
}

func (tr *tracker) done() {
	if tr.t.progress != nil {
		tr.p.Done = true
		tr.t.progress(tr.p)
	}
}

// Upload copies the local file to remote, creating or replacing it.
func (c *Client) Upload(ctx context.Context, local, remote string, opts ...TransferOption) (*Result, error) {
	t := newTransfer(opts)
	res := &Result{}
	lf, err := os.Open(local) // #nosec G304 -- the caller names what to upload
	if err != nil {
		return nil, err
	}
	defer lf.Close()
	fi, err := lf.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("sftp: upload %s: not a regular file", local)
	}
	if err := c.upload(ctx, t, lf, fi, remote, res); err != nil {
		return res, err
	}
	return res, nil
}

func (c *Client) upload(ctx context.Context, t *transfer, lf *os.File, fi fs.FileInfo, remote string, res *Result) error {
	size := fi.Size()
	var start int64
	flags := os.O_WRONLY | os.O_CREATE
	if t.resume {
		rfi, err := c.Stat(ctx, remote)
		switch {
		case err == nil && rfi.Size() > size:
			return pathErr("upload", remote, ErrResumeMismatch)
		case err == nil:
			start = rfi.Size()
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
	} else {
		flags |= os.O_TRUNC
	}
	f, err := c.OpenFile(ctx, remote, flags, fi.Mode().Perm())
	if err != nil {
		return err
	}
	tr := t.track(remote, start, size)
	n, err := f.pipeWrite(ctx, start, io.NewSectionReader(lf, start, size-start), tr.add)
	res.Bytes += n
	if err != nil {
		f.abandon()
		return f.err("write", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	tr.done()
	res.Files++
	res.Resumed += start
	if t.preserve {
		if err := c.SetStat(ctx, remote, &Attrs{
			Flags: AttrPermissions | AttrTimes,
			Mode:  fi.Mode(), Atime: fi.ModTime(), Mtime: fi.ModTime(),
		}); err != nil {
			return err
		}
	}
	if t.verify != VerifyNone {
		sum, err := hashLocal(lf)
		if err != nil {
			return err
		}
		return c.verify(ctx, t, remote, sum, res)
	}
	return nil
}

// abandon closes the handle without waiting: used after a failed or
// cancelled transfer, when waiting could block again.
func (f *File) abandon() {
	if !f.closed.Swap(true) {
		f.c.closeHandle(f.handle)
	}
}

// localTarget is where Download writes: a plain path, or a path inside an
// os.Root for directory downloads.
type localTarget interface {
	OpenFile(name string, flag int, perm fs.FileMode) (*os.File, error)
	Stat(name string) (fs.FileInfo, error)
	Chmod(name string, mode fs.FileMode) error
	Chtimes(name string, atime, mtime time.Time) error
}

type osTarget struct{}

func (osTarget) OpenFile(n string, fl int, p fs.FileMode) (*os.File, error) {
	return os.OpenFile(n, fl, p) // #nosec G304 -- the caller names the destination
}
func (osTarget) Stat(n string) (fs.FileInfo, error)     { return os.Stat(n) }
func (osTarget) Chmod(n string, m fs.FileMode) error    { return os.Chmod(n, m) }
func (osTarget) Chtimes(n string, a, m time.Time) error { return os.Chtimes(n, a, m) }

// Download copies the remote file to local, creating or replacing it.
func (c *Client) Download(ctx context.Context, remote, local string, opts ...TransferOption) (*Result, error) {
	t := newTransfer(opts)
	res := &Result{}
	if err := c.download(ctx, t, remote, osTarget{}, local, res); err != nil {
		return res, err
	}
	return res, nil
}

func (c *Client) download(ctx context.Context, t *transfer, remote string, dst localTarget, local string, res *Result) error {
	rf, err := c.Open(ctx, remote)
	if err != nil {
		return err
	}
	defer rf.abandon()
	rfi, err := rf.Stat()
	if err != nil {
		return err
	}
	if !rfi.Mode().IsRegular() {
		return pathErr("download", remote, errors.New("not a regular file"))
	}
	size := rfi.Size()
	var start int64
	flags := os.O_WRONLY | os.O_CREATE
	if t.resume {
		lfi, err := dst.Stat(local)
		switch {
		case err == nil && lfi.Size() > size:
			return pathErr("download", remote, ErrResumeMismatch)
		case err == nil:
			start = lfi.Size()
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
	} else {
		flags |= os.O_TRUNC
	}
	perm := fs.FileMode(0o666)
	if t.preserve {
		perm = rfi.Mode().Perm()
	}
	lf, err := dst.OpenFile(local, flags, perm)
	if err != nil {
		return err
	}
	tr := t.track(remote, start, size)
	h := sha256.New()
	hashing := t.verify != VerifyNone && start == 0
	n, _, err := rf.pipeRead(ctx, start, -1, func(off int64, data []byte) error {
		if _, err := lf.WriteAt(data, off); err != nil {
			return err
		}
		if hashing {
			h.Write(data)
		}
		tr.add(len(data))
		return nil
	})
	res.Bytes += n
	if cerr := lf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return rf.err("read", err)
	}
	tr.done()
	res.Files++
	res.Resumed += start
	if t.preserve {
		if err := dst.Chmod(local, rfi.Mode().Perm()); err != nil {
			return err
		}
		if err := dst.Chtimes(local, rfi.ModTime(), rfi.ModTime()); err != nil {
			return err
		}
	}
	if t.verify == VerifyNone {
		return nil
	}
	var sum []byte
	if hashing {
		sum = h.Sum(nil)
	} else {
		lf, err := dst.OpenFile(local, os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		sum, err = hashLocal(lf)
		_ = lf.Close()
		if err != nil {
			return err
		}
	}
	return c.verify(ctx, t, remote, sum, res)
}

func hashLocal(f *os.File) ([]byte, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, 1<<62)); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// verify compares the remote file's SHA-256 with sum.
func (c *Client) verify(ctx context.Context, t *transfer, remote string, sum []byte, res *Result) error {
	if t.verify == VerifyAuto && c.opener != nil {
		if rsum, ok := c.commandSum(ctx, remote); ok && bytes.Equal(rsum, sum) {
			res.Verified = VerifiedCommand
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	rsum, err := c.readBackSum(ctx, remote)
	if err != nil {
		return err
	}
	res.Verified = VerifiedReadBack
	if !bytes.Equal(rsum, sum) {
		return &ChecksumError{Path: remote, Local: sum, Remote: rsum}
	}
	return nil
}

// commandSum runs sha256sum (or shasum) on the server. Any failure — no shell, a
// Windows server, ForceCommand internal-sftp — means "unknown".
func (c *Client) commandSum(ctx context.Context, remote string) ([]byte, bool) {
	s, err := c.opener.NewSession(ctx)
	if err != nil {
		return nil, false
	}
	defer s.Close()
	// sha256sum: GNU and BusyBox; shasum: macOS and the BSDs.
	q := shellQuote(remote)
	out, err := s.Output(ctx, "sha256sum -b -- "+q+" 2>/dev/null || shasum -a 256 -b -- "+q)
	if err != nil {
		return nil, false
	}
	field, _, _ := strings.Cut(string(out), " ")
	sum, err := hex.DecodeString(strings.TrimPrefix(field, `\`))
	if err != nil || len(sum) != sha256.Size {
		return nil, false
	}
	return sum, true
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (c *Client) readBackSum(ctx context.Context, remote string) ([]byte, error) {
	f, err := c.Open(ctx, remote)
	if err != nil {
		return nil, err
	}
	defer f.abandon()
	h := sha256.New()
	if _, _, err := f.pipeRead(ctx, 0, -1, func(_ int64, data []byte) error {
		h.Write(data)
		return nil
	}); err != nil {
		return nil, f.err("read", err)
	}
	return h.Sum(nil), nil
}

// safeLocalName reports whether a name from the server can be used as
// one element of a local path: not empty, ".", "..", no separator, and
// on Windows no drive, reserved device name or ":".
func safeLocalName(name string) bool {
	return name != "" && name != "." && filepath.Base(name) == name && filepath.IsLocal(name) &&
		!strings.ContainsAny(name, "/\x00")
}

// DownloadDir copies the remote directory tree into local (created if
// missing). Writes go through os.Root: names from the server cannot
// escape local, even through symbolic links already there.
func (c *Client) DownloadDir(ctx context.Context, remote, local string, opts ...TransferOption) (*Result, error) {
	t := newTransfer(opts)
	res := &Result{}
	// #nosec G301 -- like mkdir -p: the umask decides; the caller owns local
	if err := os.MkdirAll(local, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(local)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	err = c.downloadDir(ctx, t, remote, root, ".", res)
	return res, err
}

func (c *Client) downloadDir(ctx context.Context, t *transfer, remote string, root *os.Root, rel string, res *Result) error {
	list, err := c.ReadDir(ctx, remote)
	if err != nil {
		return err
	}
	for _, e := range list {
		if err := ctx.Err(); err != nil {
			return err
		}
		rpath := Join(remote, e.Name())
		if !safeLocalName(e.Name()) {
			res.Skipped = append(res.Skipped, rpath)
			continue
		}
		lpath := filepath.Join(rel, e.Name())
		mode := e.Mode()
		if mode&fs.ModeSymlink != 0 {
			if !t.follow {
				res.Skipped = append(res.Skipped, rpath)
				continue
			}
			fi, err := c.Stat(ctx, rpath)
			if err != nil || !fi.Mode().IsRegular() {
				res.Skipped = append(res.Skipped, rpath)
				continue
			}
			mode = fi.Mode()
		}
		switch {
		case mode.IsDir():
			if err := root.Mkdir(lpath, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if err := c.downloadDir(ctx, t, rpath, root, lpath, res); err != nil {
				return err
			}
			if t.preserve {
				_ = root.Chmod(lpath, mode.Perm())
				_ = root.Chtimes(lpath, e.ModTime(), e.ModTime())
			}
		case mode.IsRegular():
			if err := c.download(ctx, t, rpath, root, lpath, res); err != nil {
				return err
			}
		default:
			res.Skipped = append(res.Skipped, rpath)
		}
	}
	return nil
}

// UploadDir copies the local directory tree into remote (created if
// missing).
func (c *Client) UploadDir(ctx context.Context, local, remote string, opts ...TransferOption) (*Result, error) {
	t := newTransfer(opts)
	res := &Result{}
	fi, err := os.Stat(local)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("sftp: upload %s: not a directory", local)
	}
	if err := c.MkdirAll(ctx, remote, 0o755); err != nil {
		return nil, err
	}
	err = c.uploadDir(ctx, t, local, remote, res)
	return res, err
}

func (c *Client) uploadDir(ctx context.Context, t *transfer, local, remote string, res *Result) error {
	entries, err := os.ReadDir(local)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		lpath := filepath.Join(local, e.Name())
		rpath := Join(remote, e.Name())
		fi, err := e.Info()
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if !t.follow {
				res.Skipped = append(res.Skipped, lpath)
				continue
			}
			if fi, err = os.Stat(lpath); err != nil || !fi.Mode().IsRegular() {
				res.Skipped = append(res.Skipped, lpath)
				continue
			}
		}
		switch {
		case fi.IsDir():
			if err := c.Mkdir(ctx, rpath, fi.Mode().Perm()); err != nil {
				if st, serr := c.Stat(ctx, rpath); serr != nil || !st.IsDir() {
					return err
				}
			}
			if err := c.uploadDir(ctx, t, lpath, rpath, res); err != nil {
				return err
			}
			if t.preserve {
				_ = c.SetStat(ctx, rpath, &Attrs{Flags: AttrPermissions | AttrTimes,
					Mode: fi.Mode(), Atime: fi.ModTime(), Mtime: fi.ModTime()})
			}
		case fi.Mode().IsRegular():
			lf, err := os.Open(lpath) // #nosec G304 -- inside the directory the caller named
			if err != nil {
				return err
			}
			err = c.upload(ctx, t, lf, fi, rpath, res)
			_ = lf.Close()
			if err != nil {
				return err
			}
		default:
			res.Skipped = append(res.Skipped, lpath)
		}
	}
	return nil
}
