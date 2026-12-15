package sftp

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
)

// FS returns the remote tree under root as an fs.FS, for fs.WalkDir,
// fs.Glob, template.ParseFS, http.FS and the like. ctx bounds every
// operation through it. Names are slash-separated paths relative to root
// (fs.ValidPath); root itself may be relative to the starting directory.
func (c *Client) FS(ctx context.Context, root string) fs.FS {
	return &remoteFS{c: c, ctx: ctx, root: root}
}

type remoteFS struct {
	c    *Client
	ctx  context.Context
	root string
}

var (
	_ fs.StatFS     = (*remoteFS)(nil)
	_ fs.ReadDirFS  = (*remoteFS)(nil)
	_ fs.ReadFileFS = (*remoteFS)(nil)
)

func (r *remoteFS) path(op, name string) (string, error) {
	// fs.ValidPath allows "\", but Windows servers treat it as a separator:
	// "a\..\..\x" would leave root. Such names are invalid here.
	if !fs.ValidPath(name) || strings.Contains(name, `\`) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return r.root, nil
	}
	return Join(r.root, name), nil
}

// rename puts the fs.FS name, not the remote path, in errors.
func rename(err error, name string) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return &fs.PathError{Op: pe.Op, Path: name, Err: pe.Err}
	}
	return err
}

func (r *remoteFS) Open(name string) (fs.File, error) {
	p, err := r.path("open", name)
	if err != nil {
		return nil, err
	}
	fi, err := r.c.Stat(r.ctx, p)
	if err != nil {
		return nil, rename(err, name)
	}
	if fi.IsDir() {
		return &dirFile{fs: r, path: p, name: name, fi: fi}, nil
	}
	f, err := r.c.Open(r.ctx, p)
	if err != nil {
		return nil, rename(err, name)
	}
	return &fsFile{File: f, fi: fi, name: name}, nil
}

func (r *remoteFS) Stat(name string) (fs.FileInfo, error) {
	p, err := r.path("stat", name)
	if err != nil {
		return nil, err
	}
	fi, err := r.c.Stat(r.ctx, p)
	if err != nil {
		return nil, rename(err, name)
	}
	if name == "." {
		return &fileInfo{name: ".", a: fi.Sys().(*Attrs)}, nil
	}
	return fi, nil
}

func (r *remoteFS) ReadDir(name string) ([]fs.DirEntry, error) {
	p, err := r.path("readdir", name)
	if err != nil {
		return nil, err
	}
	list, err := r.c.ReadDir(r.ctx, p)
	if err != nil {
		return nil, rename(err, name)
	}
	out := make([]fs.DirEntry, len(list))
	for i, fi := range list {
		out[i] = fs.FileInfoToDirEntry(fi)
	}
	return out, nil
}

func (r *remoteFS) ReadFile(name string) ([]byte, error) {
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, ok := f.(*dirFile); ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errors.New("is a directory")}
	}
	return io.ReadAll(f)
}

// fsFile reports the fs.FS name and the attributes seen at Open.
type fsFile struct {
	*File
	fi   fs.FileInfo
	name string
}

func (f *fsFile) Stat() (fs.FileInfo, error) { return f.fi, nil }

// dirFile is a directory opened through FS; entries are read on the
// first ReadDir.
type dirFile struct {
	fs      *remoteFS
	path    string
	name    string
	fi      fs.FileInfo
	entries []fs.DirEntry
	read    bool
	closed  bool
}

func (d *dirFile) Stat() (fs.FileInfo, error) { return d.fi, nil }
func (d *dirFile) Close() error {
	if d.closed {
		return &fs.PathError{Op: "close", Path: d.name, Err: fs.ErrClosed}
	}
	d.closed = true
	return nil
}

func (d *dirFile) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.name, Err: errors.New("is a directory")}
}

func (d *dirFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if !d.read {
		list, err := d.fs.ReadDir(d.name)
		if err != nil {
			return nil, err
		}
		d.entries, d.read = list, true
	}
	if n <= 0 {
		out := d.entries
		d.entries = nil
		return out, nil
	}
	if len(d.entries) == 0 {
		return nil, io.EOF
	}
	k := min(n, len(d.entries))
	out := slices.Clone(d.entries[:k])
	d.entries = d.entries[k:]
	return out, nil
}
