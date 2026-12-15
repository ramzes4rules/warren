package sftp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/ramzes4rules/warren/ssh"
)

// SessionOpener opens SSH sessions: *ssh.Client and *pool.Conn.
type SessionOpener interface {
	NewSession(ctx context.Context) (*ssh.Session, error)
}

// Client is an SFTP v3 client over one "sftp" subsystem channel. It is
// safe for concurrent use; requests from all goroutines are pipelined on
// the channel.
type Client struct {
	c       *conn
	exts    map[string]string
	limits  Limits
	rchunk  int
	wchunk  int
	conc    int
	opener  SessionOpener // runs checksum commands; nil for NewClientPipe
	closer  func() error
	closeMu sync.Once
	errOnce error
}

// Limits are the server's limits (limits@openssh.com); zero means
// unknown or unlimited.
type Limits struct {
	MaxPacket      uint64
	MaxRead        uint64
	MaxWrite       uint64
	MaxOpenHandles uint64
}

// Option configures a Client.
type Option func(*options)

type options struct {
	conc  int
	chunk int
}

// WithConcurrency sets how many read or write requests one transfer keeps
// in flight (default 64, as OpenSSH's sftp). More helps on links with a
// large delay, up to the channel window (2 MiB).
func WithConcurrency(n int) Option {
	return func(o *options) { o.conc = max(n, 1) }
}

// WithChunkSize caps the size of one read or write request. By default
// the client uses the server's limits@openssh.com values (OpenSSH: 255
// KiB), or 32 KiB, the size every server accepts.
func WithChunkSize(n int) Option {
	return func(o *options) { o.chunk = min(max(n, 512), maxChunk) }
}

// NewClient starts the "sftp" subsystem on a new session. ctx bounds the
// setup only.
func NewClient(ctx context.Context, s SessionOpener, opts ...Option) (*Client, error) {
	sess, err := s.NewSession(ctx)
	if err != nil {
		return nil, err
	}
	w, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	r, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	// The session lives as long as the client, not as long as ctx.
	if err := sess.Subsystem(context.WithoutCancel(ctx), "sftp"); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("sftp: start subsystem: %w", err)
	}
	c, err := newClient(ctx, r, w, sess.Close, opts)
	if err != nil {
		return nil, err
	}
	c.opener = s
	return c, nil
}

// NewClientPipe runs the protocol over r and w, for a subsystem started
// some other way (sftp-server over a pipe, a jump host). Close closes w.
func NewClientPipe(ctx context.Context, r io.Reader, w io.WriteCloser, opts ...Option) (*Client, error) {
	return newClient(ctx, r, w, nil, opts)
}

func newClient(ctx context.Context, r io.Reader, w io.WriteCloser, closer func() error, opts []Option) (*Client, error) {
	o := options{conc: 64}
	for _, opt := range opts {
		opt(&o)
	}
	cn := newConn(r, w)
	shutdown := func() {
		_ = w.Close()
		if closer != nil {
			_ = closer()
		}
	}
	stop := context.AfterFunc(ctx, shutdown)
	exts, err := cn.handshake()
	if !stop() {
		if err == nil {
			err = ctx.Err()
		}
	}
	if err != nil {
		shutdown()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("sftp: init: %w", err)
	}
	cn.start()
	c := &Client{c: cn, exts: map[string]string{}, conc: o.conc, rchunk: minChunk, wchunk: minChunk}
	c.closer = func() error {
		cn.fail(ErrClosed)
		if closer != nil {
			_ = closer()
		}
		<-cn.readEnd
		return nil
	}
	for _, e := range exts {
		c.exts[e.Name] = e.Data
	}
	if c.HasExtension(extLimits) {
		if err := c.readLimits(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	if o.chunk > 0 {
		c.rchunk = min(c.rchunk, o.chunk)
		c.wchunk = min(c.wchunk, o.chunk)
		if c.limits.MaxRead == 0 {
			c.rchunk = o.chunk
		}
		if c.limits.MaxWrite == 0 {
			c.wchunk = o.chunk
		}
	}
	return c, nil
}

func (c *Client) readLimits(ctx context.Context) error {
	r, err := c.extended(ctx, extLimits, 0, nil)
	if err != nil {
		return fmt.Errorf("sftp: %s: %w", extLimits, err)
	}
	p, err := expect(r, fxpExtendedReply)
	if err != nil {
		return fmt.Errorf("sftp: %s: %w", extLimits, err)
	}
	c.limits = Limits{MaxPacket: p.u64(), MaxRead: p.u64(), MaxWrite: p.u64(), MaxOpenHandles: p.u64()}
	if p.err != nil {
		return fmt.Errorf("sftp: %s: %w", extLimits, p.err)
	}
	fit := func(limit uint64) int {
		if limit == 0 {
			return minChunk
		}
		return int(min(limit, maxChunk))
	}
	c.rchunk = fit(c.limits.MaxRead)
	c.wchunk = fit(c.limits.MaxWrite)
	if pk := c.limits.MaxPacket; pk > 0 && pk < uint64(maxChunk)+1024 {
		// A WRITE carries the handle and offsets next to the data.
		c.wchunk = min(c.wchunk, int(max(pk, 2048)-1024)) // #nosec G115 -- pk < maxChunk+1024
	}
	return nil
}

// Close ends the session. Open files become unusable.
func (c *Client) Close() error {
	c.closeMu.Do(func() { c.errOnce = c.closer() })
	return c.errOnce
}

// Done is closed when the client stops working: Close, or the channel or
// connection ended.
func (c *Client) Done() <-chan struct{} { return c.c.done }

// Extensions returns the extensions the server announced, by name.
func (c *Client) Extensions() map[string]string { return maps.Clone(c.exts) }

// HasExtension reports whether the server announced the extension.
func (c *Client) HasExtension(name string) bool {
	_, ok := c.exts[name]
	return ok
}

// Limits returns the server's limits, if it announced limits@openssh.com.
func (c *Client) Limits() Limits { return c.limits }

// OpenSSH extensions (OpenSSH PROTOCOL, section 4).
const (
	extPosixRename = "posix-rename@openssh.com"
	extStatVFS     = "statvfs@openssh.com"
	extFstatVFS    = "fstatvfs@openssh.com"
	extHardlink    = "hardlink@openssh.com"
	extFsync       = "fsync@openssh.com"
	extLsetstat    = "lsetstat@openssh.com"
	extLimits      = "limits@openssh.com"
	extExpandPath  = "expand-path@openssh.com"
	extCopyData    = "copy-data"
	extHomeDir     = "home-directory"
	extUsersGroups = "users-groups-by-id@openssh.com"
)

func (c *Client) extended(ctx context.Context, name string, size int, body func(builder) builder) (reply, error) {
	return c.c.request(ctx, fxpExtended, len(name)+4+size, func(b builder) builder {
		b = b.str(name)
		if body != nil {
			b = body(b)
		}
		return b
	})
}

// ok runs a request answered by STATUS.
func (c *Client) ok(ctx context.Context, typ byte, size int, body func(builder) builder) error {
	r, err := c.c.request(ctx, typ, size, body)
	if err != nil {
		return err
	}
	return status(r)
}

func (c *Client) okExt(ctx context.Context, name string, size int, body func(builder) builder) error {
	if !c.HasExtension(name) {
		return unsupported(name)
	}
	r, err := c.extended(ctx, name, size, body)
	if err != nil {
		return err
	}
	return status(r)
}

func pathBody(p string) func(builder) builder {
	return func(b builder) builder { return b.str(p) }
}

func (c *Client) stat(ctx context.Context, typ byte, op, p string) (fs.FileInfo, error) {
	r, err := c.c.request(ctx, typ, len(p)+4, pathBody(p))
	if err != nil {
		return nil, pathErr(op, p, err)
	}
	pr, err := expect(r, fxpAttrs)
	if err != nil {
		return nil, pathErr(op, p, err)
	}
	a := pr.attrs()
	if pr.err != nil {
		return nil, pathErr(op, p, pr.err)
	}
	return newFileInfo(p, a), nil
}

// Stat returns a file's attributes, following symbolic links. Sys
// returns *Attrs.
func (c *Client) Stat(ctx context.Context, p string) (fs.FileInfo, error) {
	return c.stat(ctx, fxpStat, "stat", p)
}

// Lstat is Stat without following a final symbolic link.
func (c *Client) Lstat(ctx context.Context, p string) (fs.FileInfo, error) {
	return c.stat(ctx, fxpLstat, "lstat", p)
}

// SetStat changes the attributes named in a.Flags.
func (c *Client) SetStat(ctx context.Context, p string, a *Attrs) error {
	return pathErr("setstat", p, c.ok(ctx, fxpSetstat, len(p)+64, func(b builder) builder {
		return b.str(p).attrs(a)
	}))
}

// LSetStat is SetStat without following a final symbolic link
// (lsetstat@openssh.com, OpenSSH 8.0+). Size is not accepted.
func (c *Client) LSetStat(ctx context.Context, p string, a *Attrs) error {
	return pathErr("lsetstat", p, c.okExt(ctx, extLsetstat, len(p)+64, func(b builder) builder {
		return b.str(p).attrs(a)
	}))
}

// Chmod changes permission bits (including setuid, setgid and sticky).
func (c *Client) Chmod(ctx context.Context, p string, mode fs.FileMode) error {
	return c.SetStat(ctx, p, &Attrs{Flags: AttrPermissions, Mode: mode})
}

// Chown changes the owner and group by numeric id.
func (c *Client) Chown(ctx context.Context, p string, uid, gid uint32) error {
	return c.SetStat(ctx, p, &Attrs{Flags: AttrUIDGID, UID: uid, GID: gid})
}

// Chtimes changes access and modification times (one-second resolution).
func (c *Client) Chtimes(ctx context.Context, p string, atime, mtime time.Time) error {
	return c.SetStat(ctx, p, &Attrs{Flags: AttrTimes, Atime: atime, Mtime: mtime})
}

// Truncate changes a file's size.
func (c *Client) Truncate(ctx context.Context, p string, size int64) error {
	return c.SetStat(ctx, p, &Attrs{Flags: AttrSize, Size: size})
}

// Remove removes a file or symbolic link (not a directory).
func (c *Client) Remove(ctx context.Context, p string) error {
	return pathErr("remove", p, c.ok(ctx, fxpRemove, len(p)+4, pathBody(p)))
}

// RemoveDir removes an empty directory.
func (c *Client) RemoveDir(ctx context.Context, p string) error {
	return pathErr("rmdir", p, c.ok(ctx, fxpRmdir, len(p)+4, pathBody(p)))
}

// Mkdir creates a directory. The server applies its umask to perm.
func (c *Client) Mkdir(ctx context.Context, p string, perm fs.FileMode) error {
	return pathErr("mkdir", p, c.ok(ctx, fxpMkdir, len(p)+16, func(b builder) builder {
		return b.str(p).attrs(&Attrs{Flags: AttrPermissions, Mode: perm})
	}))
}

// MkdirAll creates a directory and any missing parents, like os.MkdirAll.
func (c *Client) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	if fi, err := c.Stat(ctx, p); err == nil {
		if fi.IsDir() {
			return nil
		}
		return pathErr("mkdir", p, errNotDir)
	}
	if parent := Dir(p); parent != p {
		if err := c.MkdirAll(ctx, parent, perm); err != nil {
			return err
		}
	}
	if err := c.Mkdir(ctx, p, perm); err != nil {
		// Lost a race, or a server that refuses mkdir of what exists.
		if fi, serr := c.Lstat(ctx, p); serr == nil && fi.IsDir() {
			return nil
		}
		return err
	}
	return nil
}

var errNotDir = errors.New("not a directory")

// RemoveAll removes p and everything below it, like os.RemoveAll. It does
// not follow symbolic links. A missing p is not an error.
func (c *Client) RemoveAll(ctx context.Context, p string) error {
	fi, err := c.Lstat(ctx, p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.IsDir() {
		return c.Remove(ctx, p)
	}
	list, err := c.ReadDir(ctx, p)
	if err != nil {
		return err
	}
	for _, e := range list {
		if err := c.RemoveAll(ctx, Join(p, e.Name())); err != nil {
			return err
		}
	}
	return c.RemoveDir(ctx, p)
}

// Rename renames with SSH_FXP_RENAME. OpenSSH refuses it when newpath
// exists; PosixRename replaces it.
func (c *Client) Rename(ctx context.Context, oldpath, newpath string) error {
	return pathErr("rename", oldpath, c.ok(ctx, fxpRename, len(oldpath)+len(newpath)+8, func(b builder) builder {
		return b.str(oldpath).str(newpath)
	}))
}

// PosixRename renames like rename(2): an existing newpath is replaced
// atomically (posix-rename@openssh.com).
func (c *Client) PosixRename(ctx context.Context, oldpath, newpath string) error {
	return pathErr("rename", oldpath, c.okExt(ctx, extPosixRename, len(oldpath)+len(newpath)+8, func(b builder) builder {
		return b.str(oldpath).str(newpath)
	}))
}

// Link creates a hard link newpath to oldpath (hardlink@openssh.com).
func (c *Client) Link(ctx context.Context, oldpath, newpath string) error {
	return pathErr("link", newpath, c.okExt(ctx, extHardlink, len(oldpath)+len(newpath)+8, func(b builder) builder {
		return b.str(oldpath).str(newpath)
	}))
}

// Symlink creates a symbolic link at linkpath pointing to target.
func (c *Client) Symlink(ctx context.Context, target, linkpath string) error {
	// OpenSSH sends the arguments in the opposite order to the draft,
	// and every server follows OpenSSH (OpenSSH PROTOCOL, section 3.1).
	return pathErr("symlink", linkpath, c.ok(ctx, fxpSymlink, len(target)+len(linkpath)+8, func(b builder) builder {
		return b.str(target).str(linkpath)
	}))
}

// name runs a request answered by NAME with one entry.
func (c *Client) name(ctx context.Context, op, p string, r reply, err error) (string, error) {
	if err != nil {
		return "", pathErr(op, p, err)
	}
	pr, err := expect(r, fxpName)
	if err != nil {
		return "", pathErr(op, p, err)
	}
	if n := pr.u32(); n != 1 && pr.err == nil {
		return "", pathErr(op, p, fmt.Errorf("sftp: %d names in reply, want 1", n))
	}
	s := pr.str()
	if pr.err != nil {
		return "", pathErr(op, p, pr.err)
	}
	return s, nil
}

// ReadLink returns a symbolic link's target.
func (c *Client) ReadLink(ctx context.Context, p string) (string, error) {
	r, err := c.c.request(ctx, fxpReadlink, len(p)+4, pathBody(p))
	return c.name(ctx, "readlink", p, r, err)
}

// RealPath asks the server to canonicalize p (an absolute path without
// "." and ".."). On Win32-OpenSSH paths look like "/C:/Users/name".
func (c *Client) RealPath(ctx context.Context, p string) (string, error) {
	r, err := c.c.request(ctx, fxpRealpath, len(p)+4, pathBody(p))
	return c.name(ctx, "realpath", p, r, err)
}

// Getwd returns the directory relative paths start from: the user's
// home on OpenSSH.
func (c *Client) Getwd(ctx context.Context) (string, error) {
	return c.RealPath(ctx, ".")
}

// ExpandPath is RealPath that also expands "~" and "~user"
// (expand-path@openssh.com, OpenSSH 8.7+). Without the extension, paths
// without "~" go to RealPath.
func (c *Client) ExpandPath(ctx context.Context, p string) (string, error) {
	if !c.HasExtension(extExpandPath) {
		if len(p) > 0 && p[0] == '~' {
			return "", pathErr("expand-path", p, unsupported(extExpandPath))
		}
		return c.RealPath(ctx, p)
	}
	r, err := c.extended(ctx, extExpandPath, len(p)+4, pathBody(p))
	return c.name(ctx, "expand-path", p, r, err)
}

// HomeDir returns the user's home directory: home-directory (OpenSSH
// 8.9+), else expand-path "~", else the starting directory. A server that
// announces an extension but refuses it (Win32-OpenSSH 9.5 does so for
// home-directory) falls through to the next way.
func (c *Client) HomeDir(ctx context.Context) (string, error) {
	refused := func(err error) bool {
		var se *StatusError
		return errors.As(err, &se)
	}
	if c.HasExtension(extHomeDir) {
		r, err := c.extended(ctx, extHomeDir, 4, pathBody(""))
		p, err := c.name(ctx, "home-directory", "~", r, err)
		if !refused(err) {
			return p, err
		}
	}
	if c.HasExtension(extExpandPath) {
		p, err := c.ExpandPath(ctx, "~")
		if !refused(err) {
			return p, err
		}
	}
	return c.Getwd(ctx)
}

// ReadDir lists a directory, sorted by name, without "." and "..".
func (c *Client) ReadDir(ctx context.Context, p string) ([]fs.FileInfo, error) {
	h, err := c.openHandle(ctx, fxpOpendir, len(p)+4, pathBody(p))
	if err != nil {
		return nil, pathErr("readdir", p, err)
	}
	var list []fs.FileInfo
	for {
		batch, err := c.readdir(ctx, h)
		list = append(list, batch...)
		if err == io.EOF {
			break
		}
		if err != nil {
			c.closeHandle(h)
			return nil, pathErr("readdir", p, err)
		}
	}
	if err := c.closeHandleWait(ctx, h); err != nil {
		return nil, pathErr("readdir", p, err)
	}
	slices.SortFunc(list, func(a, b fs.FileInfo) int { return cmp.Compare(a.Name(), b.Name()) })
	return list, nil
}

// readdir reads one batch; io.EOF at the end.
func (c *Client) readdir(ctx context.Context, h string) ([]fs.FileInfo, error) {
	r, err := c.c.request(ctx, fxpReaddir, len(h)+4, pathBody(h))
	if err != nil {
		return nil, err
	}
	p, err := expect(r, fxpName)
	if err != nil {
		return nil, err
	}
	n := p.u32()
	var list []fs.FileInfo
	for i := uint32(0); i < n && p.err == nil; i++ {
		name := p.str()
		p.raw() // longname: ls -l text, server specific
		a := p.attrs()
		if name == "." || name == ".." {
			continue
		}
		list = append(list, &fileInfo{name: name, a: a})
	}
	return list, p.err
}

// openHandle runs OPEN or OPENDIR. If ctx ends first, a late handle is
// closed.
func (c *Client) openHandle(ctx context.Context, typ byte, size int, body func(builder) builder) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	cl, err := c.c.send(typ, size, body)
	if err != nil {
		return "", err
	}
	r, err := cl.wait(ctx, func(r reply) {
		if p, err := expect(r, fxpHandle); err == nil {
			if h := p.str(); p.err == nil {
				c.closeHandle(h)
			}
		}
	})
	if err != nil {
		return "", err
	}
	p, err := expect(r, fxpHandle)
	if err != nil {
		return "", err
	}
	h := p.str()
	return h, p.err
}

// closeHandle closes without waiting for the answer.
func (c *Client) closeHandle(h string) {
	if cl, err := c.c.send(fxpClose, len(h)+4, pathBody(h)); err == nil {
		cl.abandon(nil)
	}
}

func (c *Client) closeHandleWait(ctx context.Context, h string) error {
	cl, err := c.c.send(fxpClose, len(h)+4, pathBody(h))
	if err != nil {
		return err
	}
	// The handle is gone on the server even if we stop waiting.
	r, err := cl.wait(ctx, nil)
	if err != nil {
		return err
	}
	return status(r)
}

// StatVFS describes a filesystem (statvfs@openssh.com), like statvfs(3).
type StatVFS struct {
	BlockSize    uint64 // f_bsize
	FragmentSize uint64 // f_frsize: the unit of Blocks, Free, Available
	Blocks       uint64
	Free         uint64
	Available    uint64 // free for unprivileged users
	Files        uint64
	FreeFiles    uint64
	AvailFiles   uint64
	FSID         uint64
	Flags        uint64 // ST_RDONLY = 1, ST_NOSUID = 2
	NameMax      uint64
}

// TotalSpace is the filesystem size in bytes.
func (s *StatVFS) TotalSpace() uint64 { return s.FragmentSize * s.Blocks }

// FreeSpace is the space available to unprivileged users, in bytes.
func (s *StatVFS) FreeSpace() uint64 { return s.FragmentSize * s.Available }

func parseStatVFS(p parser) (*StatVFS, error) {
	s := &StatVFS{
		BlockSize: p.u64(), FragmentSize: p.u64(), Blocks: p.u64(), Free: p.u64(),
		Available: p.u64(), Files: p.u64(), FreeFiles: p.u64(), AvailFiles: p.u64(),
		FSID: p.u64(), Flags: p.u64(), NameMax: p.u64(),
	}
	return s, p.err
}

// StatVFS returns statistics of the filesystem holding p.
func (c *Client) StatVFS(ctx context.Context, p string) (*StatVFS, error) {
	if !c.HasExtension(extStatVFS) {
		return nil, pathErr("statvfs", p, unsupported(extStatVFS))
	}
	r, err := c.extended(ctx, extStatVFS, len(p)+4, pathBody(p))
	if err != nil {
		return nil, pathErr("statvfs", p, err)
	}
	pr, err := expect(r, fxpExtendedReply)
	if err != nil {
		return nil, pathErr("statvfs", p, err)
	}
	s, err := parseStatVFS(pr)
	return s, pathErr("statvfs", p, err)
}

// UsersGroups maps numeric ids to names (users-groups-by-id@openssh.com,
// OpenSSH 9.1+). Unknown ids map to "".
func (c *Client) UsersGroups(ctx context.Context, uids, gids []uint32) (users, groups []string, err error) {
	if !c.HasExtension(extUsersGroups) {
		return nil, nil, unsupported(extUsersGroups)
	}
	ids := func(b builder, list []uint32) builder {
		var inner builder
		for _, id := range list {
			inner = inner.u32(id)
		}
		return b.bytes(inner)
	}
	r, err := c.extended(ctx, extUsersGroups, 8+4*(len(uids)+len(gids)), func(b builder) builder {
		return ids(ids(b, uids), gids)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("sftp: users-groups-by-id: %w", err)
	}
	p, err := expect(r, fxpExtendedReply)
	if err != nil {
		return nil, nil, fmt.Errorf("sftp: users-groups-by-id: %w", err)
	}
	names := func(raw []byte, n int) []string {
		q := parser{b: raw}
		out := make([]string, 0, n)
		for range n {
			out = append(out, q.str())
		}
		if q.err != nil && p.err == nil {
			p.err = q.err
		}
		return out
	}
	users = names(p.raw(), len(uids))
	groups = names(p.raw(), len(gids))
	if p.err != nil {
		return nil, nil, fmt.Errorf("sftp: users-groups-by-id: %w", p.err)
	}
	return users, groups, nil
}

// Open opens a file for reading.
func (c *Client) Open(ctx context.Context, p string) (*File, error) {
	return c.OpenFile(ctx, p, os.O_RDONLY, 0)
}

// Create creates or truncates a file for writing, with mode 0666 before
// the server's umask.
func (c *Client) Create(ctx context.Context, p string) (*File, error) {
	return c.OpenFile(ctx, p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
}

// OpenFile opens a file with os.O_* flags. perm applies when the file is
// created. O_SYNC is not supported by the protocol; use File.Sync.
func (c *Client) OpenFile(ctx context.Context, p string, flag int, perm fs.FileMode) (*File, error) {
	var pf uint32
	switch flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_RDONLY:
		pf = fxfRead
	case os.O_WRONLY:
		pf = fxfWrite
	case os.O_RDWR:
		pf = fxfRead | fxfWrite
	}
	if flag&os.O_APPEND != 0 {
		pf |= fxfAppend
	}
	if flag&os.O_CREATE != 0 {
		pf |= fxfCreat
	}
	if flag&os.O_TRUNC != 0 {
		pf |= fxfTrunc
	}
	if flag&os.O_EXCL != 0 {
		pf |= fxfExcl
	}
	attrs := &Attrs{}
	if flag&os.O_CREATE != 0 {
		attrs = &Attrs{Flags: AttrPermissions, Mode: perm}
	}
	h, err := c.openHandle(ctx, fxpOpen, len(p)+24, func(b builder) builder {
		return b.str(p).u32(pf).attrs(attrs)
	})
	if err != nil {
		return nil, pathErr("open", p, err)
	}
	return &File{c: c, name: p, handle: h, append: flag&os.O_APPEND != 0}, nil
}

// CopyFile copies src to dst on the server (copy-data, OpenSSH 9.0+);
// the data does not cross the network. dst is created or truncated with
// src's permission bits.
func (c *Client) CopyFile(ctx context.Context, src, dst string) error {
	if !c.HasExtension(extCopyData) {
		return pathErr("copy", src, unsupported(extCopyData))
	}
	in, err := c.Open(ctx, src)
	if err != nil {
		return err
	}
	defer in.abandon()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := c.OpenFile(ctx, dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, fi.Mode().Perm())
	if err != nil {
		return err
	}
	if err := in.CopyData(ctx, 0, 0, out, 0); err != nil {
		out.abandon()
		return err
	}
	return out.Close()
}
