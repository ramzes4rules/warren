package sftp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"
)

// File is an open remote file. Like *os.File its methods take no context:
// they end when the server answers, or with ErrClosed when the client
// stops. Large reads and writes are split into requests that are kept in
// flight together (WithConcurrency), so io.Copy to or from a File runs at
// pipelined speed through ReadFrom and WriteTo.
//
// A File is safe for concurrent use; Read, Write and Seek share one
// offset, ReadAt and WriteAt do not use it.
type File struct {
	c      *Client
	name   string
	handle string
	append bool

	mu     sync.Mutex // guards off
	off    int64
	closed atomic.Bool
}

// Name returns the path the file was opened with.
func (f *File) Name() string { return f.name }

func (f *File) live() error {
	if f.closed.Load() {
		return fs.ErrClosed
	}
	return nil
}

func (f *File) err(op string, err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	return pathErr(op, f.name, err)
}

// Close closes the handle. A second Close returns fs.ErrClosed.
func (f *File) Close() error {
	if f.closed.Swap(true) {
		return f.err("close", fs.ErrClosed)
	}
	return f.err("close", f.c.closeHandleWait(context.Background(), f.handle))
}

// Stat returns the file's attributes (SSH_FXP_FSTAT).
func (f *File) Stat() (fs.FileInfo, error) {
	if err := f.live(); err != nil {
		return nil, f.err("stat", err)
	}
	r, err := f.c.c.request(context.Background(), fxpFstat, len(f.handle)+4, pathBody(f.handle))
	if err != nil {
		return nil, f.err("stat", err)
	}
	p, err := expect(r, fxpAttrs)
	if err != nil {
		return nil, f.err("stat", err)
	}
	a := p.attrs()
	if p.err != nil {
		return nil, f.err("stat", p.err)
	}
	return newFileInfo(f.name, a), nil
}

// SetStat changes the attributes named in a.Flags (SSH_FXP_FSETSTAT).
func (f *File) SetStat(a *Attrs) error {
	if err := f.live(); err != nil {
		return f.err("setstat", err)
	}
	return f.err("setstat", f.c.ok(context.Background(), fxpFsetstat, len(f.handle)+64, func(b builder) builder {
		return b.str(f.handle).attrs(a)
	}))
}

// Truncate changes the file's size.
func (f *File) Truncate(size int64) error {
	return f.SetStat(&Attrs{Flags: AttrSize, Size: size})
}

// Chmod changes permission bits.
func (f *File) Chmod(mode fs.FileMode) error {
	return f.SetStat(&Attrs{Flags: AttrPermissions, Mode: mode})
}

// Chown changes owner and group by numeric id.
func (f *File) Chown(uid, gid uint32) error {
	return f.SetStat(&Attrs{Flags: AttrUIDGID, UID: uid, GID: gid})
}

// Chtimes changes access and modification times.
func (f *File) Chtimes(atime, mtime time.Time) error {
	return f.SetStat(&Attrs{Flags: AttrTimes, Atime: atime, Mtime: mtime})
}

// Sync asks the server to flush the file to disk (fsync@openssh.com).
func (f *File) Sync() error {
	if err := f.live(); err != nil {
		return f.err("sync", err)
	}
	return f.err("sync", f.c.okExt(context.Background(), extFsync, len(f.handle)+4, pathBody(f.handle)))
}

// StatVFS returns statistics of the file's filesystem
// (fstatvfs@openssh.com).
func (f *File) StatVFS() (*StatVFS, error) {
	if !f.c.HasExtension(extFstatVFS) {
		return nil, f.err("fstatvfs", unsupported(extFstatVFS))
	}
	r, err := f.c.extended(context.Background(), extFstatVFS, len(f.handle)+4, pathBody(f.handle))
	if err != nil {
		return nil, f.err("fstatvfs", err)
	}
	p, err := expect(r, fxpExtendedReply)
	if err != nil {
		return nil, f.err("fstatvfs", err)
	}
	s, err := parseStatVFS(p)
	return s, f.err("fstatvfs", err)
}

// CopyData copies length bytes (0: to the end of src) from src at srcOff
// to dst at dstOff on the server, without the data crossing the network
// (copy-data, OpenSSH 9.0+). src must be open for reading and dst for
// writing; they may be the same file if the ranges do not overlap.
func (f *File) CopyData(ctx context.Context, srcOff, length int64, dst *File, dstOff int64) error {
	if err := f.live(); err != nil {
		return f.err("copy-data", err)
	}
	if err := dst.live(); err != nil {
		return dst.err("copy-data", err)
	}
	if srcOff < 0 || length < 0 || dstOff < 0 {
		return f.err("copy-data", errors.New("negative offset or length"))
	}
	return f.err("copy-data", f.c.okExt(ctx, extCopyData, len(f.handle)+len(dst.handle)+32, func(b builder) builder {
		return b.str(f.handle).u64(nonNeg(srcOff)).u64(nonNeg(length)).str(dst.handle).u64(nonNeg(dstOff))
	}))
}

// Seek sets the offset for the next Read or Write. io.SeekEnd asks the
// server for the size.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	if err := f.live(); err != nil {
		return 0, f.err("seek", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.off
	case io.SeekEnd:
		fi, err := f.Stat()
		if err != nil {
			return 0, err
		}
		offset += fi.Size()
	default:
		return 0, f.err("seek", fmt.Errorf("invalid whence %d", whence))
	}
	if offset < 0 {
		return 0, f.err("seek", errors.New("negative position"))
	}
	f.off = offset
	return offset, nil
}

// Read reads from the current offset.
func (f *File) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.ReadAt(p, f.off)
	f.off += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// ReadAt reads len(p) bytes at off, with requests in flight together. It
// returns io.EOF if the file ends first.
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	if err := f.live(); err != nil {
		return 0, f.err("read", err)
	}
	if off < 0 {
		return 0, f.err("read", errors.New("negative offset"))
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, eof, err := f.pipeRead(context.Background(), off, int64(len(p)), func(at int64, data []byte) error {
		copy(p[at-off:], data)
		return nil
	})
	if err != nil {
		return int(n), f.err("read", err)
	}
	if eof && int(n) < len(p) {
		return int(n), io.EOF
	}
	return int(n), nil
}

// WriteTo copies from the current offset to the end of the file into w.
// io.Copy uses it.
func (f *File) WriteTo(w io.Writer) (int64, error) {
	if err := f.live(); err != nil {
		return 0, f.err("read", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n, _, err := f.pipeRead(context.Background(), f.off, -1, func(_ int64, data []byte) error {
		_, err := w.Write(data)
		return err
	})
	f.off += n
	return n, f.err("read", err)
}

// Write writes at the current offset (or the end, with O_APPEND).
func (f *File) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.writeAt(p, f.off)
	f.off += int64(n)
	return n, err
}

// WriteAt writes len(p) bytes at off. On error, n counts the bytes the
// server confirmed without a gap from off.
func (f *File) WriteAt(p []byte, off int64) (int, error) {
	if f.append {
		return 0, f.err("write", errors.New("WriteAt on a file opened with O_APPEND"))
	}
	return f.writeAt(p, off)
}

func (f *File) writeAt(p []byte, off int64) (int, error) {
	if err := f.live(); err != nil {
		return 0, f.err("write", err)
	}
	if off < 0 {
		return 0, f.err("write", errors.New("negative offset"))
	}
	n, err := f.pipeWrite(context.Background(), off, bytes.NewReader(p), nil)
	return int(n), f.err("write", err)
}

// ReadFrom copies r to the file from the current offset until r ends.
// io.Copy uses it.
func (f *File) ReadFrom(r io.Reader) (int64, error) {
	if err := f.live(); err != nil {
		return 0, f.err("write", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.pipeWrite(context.Background(), f.off, r, nil)
	f.off += n
	return n, f.err("write", err)
}

// readReq is a READ in flight.
type readReq struct {
	off int64
	n   int
	cl  *call
}

// pipeRead reads from off, length bytes (-1: to the end), keeping up to
// the client's concurrency of requests in flight, and hands each piece to
// sink in order. Servers may return less than asked without being at the
// end; the rest is asked again. It returns the bytes delivered and
// whether the end of the file was reached.
func (f *File) pipeRead(ctx context.Context, off, length int64, sink func(off int64, data []byte) error) (int64, bool, error) {
	var (
		queue []readReq
		next  = off
		total int64
		end   = off + length
	)
	abandonAll := func() {
		for _, q := range queue {
			q.cl.abandon(nil)
		}
		queue = nil
	}
	send := func(at int64, n int) (readReq, error) {
		cl, err := f.c.c.send(fxpRead, len(f.handle)+16, func(b builder) builder {
			return b.str(f.handle).u64(nonNeg(at)).u32(uint32(n)) // #nosec G115 -- n <= maxChunk
		})
		return readReq{off: at, n: n, cl: cl}, err
	}
	for {
		for len(queue) < f.c.conc && (length < 0 || next < end) {
			n := f.c.rchunk
			if length >= 0 {
				n = int(min(int64(n), end-next))
			}
			q, err := send(next, n)
			if err != nil {
				abandonAll()
				return total, false, err
			}
			queue = append(queue, q)
			next += int64(n)
		}
		if len(queue) == 0 {
			return total, false, nil
		}
		q := queue[0]
		queue = queue[1:]
		r, err := q.cl.wait(ctx, nil)
		if err != nil {
			abandonAll()
			return total, false, err
		}
		switch r.typ {
		case fxpData:
			p := parser{b: r.data}
			data := p.raw()
			if p.err != nil || len(data) > q.n {
				r.release()
				abandonAll()
				return total, false, errShortPacket
			}
			if len(data) == 0 {
				// An empty read that is not EOF would loop forever.
				r.release()
				abandonAll()
				return total, false, errors.New("sftp: server returned an empty read")
			}
			err := sink(q.off, data)
			r.release()
			total += int64(len(data))
			if err != nil {
				abandonAll()
				return total, false, err
			}
			if len(data) < q.n {
				rest, err := send(q.off+int64(len(data)), q.n-len(data))
				if err != nil {
					abandonAll()
					return total, false, err
				}
				queue = append([]readReq{rest}, queue...)
			}
		default:
			err := status(r)
			abandonAll()
			if err == io.EOF {
				return total, true, nil
			}
			if err == nil {
				err = unexpected(r)
			}
			return total, false, err
		}
	}
}

// writeReq is a WRITE in flight.
type writeReq struct {
	n  int
	cl *call
}

// pipeWrite writes src from off, keeping requests in flight. It returns
// the bytes the server confirmed in order.
func (f *File) pipeWrite(ctx context.Context, off int64, src io.Reader, ack func(n int)) (int64, error) {
	var (
		queue  []writeReq
		total  int64
		next   = off
		srcEnd bool
		srcErr error
	)
	pb := bufPool.Get().(*[]byte)
	defer bufPool.Put(pb)
	buf := (*pb)[:f.c.wchunk]
	abandonAll := func() {
		for _, q := range queue {
			q.cl.abandon(nil)
		}
		queue = nil
	}
	for {
		for len(queue) < f.c.conc && !srcEnd {
			n, err := io.ReadFull(src, buf)
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				srcEnd = true
			} else if err != nil {
				srcEnd, srcErr = true, err
			}
			if n == 0 {
				break
			}
			at := next
			cl, err := f.c.c.send(fxpWrite, len(f.handle)+16+n, func(b builder) builder {
				return b.str(f.handle).u64(nonNeg(at)).bytes(buf[:n])
			})
			if err != nil {
				abandonAll()
				return total, err
			}
			queue = append(queue, writeReq{n: n, cl: cl})
			next += int64(n)
		}
		if len(queue) == 0 {
			return total, srcErr
		}
		q := queue[0]
		queue = queue[1:]
		r, err := q.cl.wait(ctx, nil)
		if err == nil {
			err = status(r)
		}
		if err != nil {
			abandonAll()
			return total, err
		}
		total += int64(q.n)
		if ack != nil {
			ack(q.n)
		}
	}
}
