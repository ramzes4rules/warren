package sftp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	pkgsftp "github.com/pkg/sftp"
	"go.uber.org/goleak"

	"github.com/ramzes4rules/warren/internal/testserver"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/sftp"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func ctxT(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// rwc joins a reader and a writer into the server's channel.
type rwc struct {
	io.Reader
	io.WriteCloser
	closeR func() error
}

func (c rwc) Close() error {
	_ = c.closeR()
	return c.WriteCloser.Close()
}

// pipeClient runs pkg/sftp's server on dir over pipes: an independent
// implementation of the protocol.
func pipeClient(t testing.TB, dir string, opts ...sftp.Option) *sftp.Client {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv, err := pkgsftp.NewServer(rwc{c2sR, s2cW, c2sR.Close}, pkgsftp.WithServerWorkingDirectory(dir))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve()
		_ = s2cW.Close()
	}()
	c, err := sftp.NewClientPipe(ctxT(t), s2cR, c2sW, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		<-done
	})
	return c
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func TestPathOperations(t *testing.T) {
	dir := t.TempDir()
	c := pipeClient(t, dir)
	ctx := ctxT(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	wd, err := c.Getwd(ctx)
	must(err)
	want, _ := filepath.EvalSymlinks(dir)
	if ok := slices.Contains([]string{filepath.ToSlash(want), filepath.ToSlash(dir), "/" + filepath.ToSlash(want), "/" + filepath.ToSlash(dir)}, wd); !ok {
		// Windows servers answer /C:/Users/....
		t.Fatalf("Getwd = %q, want %q", wd, dir)
	}

	must(c.MkdirAll(ctx, "a/b/c", 0o755))
	must(c.MkdirAll(ctx, "a/b/c", 0o755)) // exists: fine
	f, err := c.Create(ctx, "a/b/file")
	must(err)
	_, err = f.Write([]byte("hello"))
	must(err)
	must(f.Close())
	if err := f.Close(); !errors.Is(err, fs.ErrClosed) {
		t.Fatalf("second Close = %v, want fs.ErrClosed", err)
	}

	fi, err := c.Stat(ctx, "a/b/file")
	must(err)
	if fi.Size() != 5 || fi.Name() != "file" || !fi.Mode().IsRegular() {
		t.Fatalf("Stat = %v %v %v", fi.Name(), fi.Size(), fi.Mode())
	}
	if _, ok := fi.Sys().(*sftp.Attrs); !ok {
		t.Fatalf("Sys = %T", fi.Sys())
	}

	_, err = c.Stat(ctx, "missing")
	var pe *fs.PathError
	var se *sftp.StatusError
	if !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &pe) || !errors.As(err, &se) || se.Code != sftp.StatusNoSuchFile {
		t.Fatalf("Stat(missing) = %v", err)
	}

	must(c.Chmod(ctx, "a/b/file", 0o640))
	mtime := time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)
	must(c.Truncate(ctx, "a/b/file", 3)) // before Chtimes: it sets mtime
	must(c.Chtimes(ctx, "a/b/file", mtime, mtime))
	fi, err = c.Stat(ctx, "a/b/file")
	must(err)
	windows := runtime.GOOS == "windows" // no POSIX permissions, no plain symlinks
	if (!windows && fi.Mode().Perm() != 0o640) || !fi.ModTime().Equal(mtime) || fi.Size() != 3 {
		t.Fatalf("after setstat: %v %v %v", fi.Mode(), fi.ModTime(), fi.Size())
	}

	wantNames := []string{"c", "file"}
	if !windows {
		must(c.Symlink(ctx, "file", "a/b/link"))
		target, err := c.ReadLink(ctx, "a/b/link")
		must(err)
		if target != "file" {
			t.Fatalf("ReadLink = %q", target)
		}
		lfi, err := c.Lstat(ctx, "a/b/link")
		must(err)
		if lfi.Mode()&fs.ModeSymlink == 0 {
			t.Fatalf("Lstat mode = %v", lfi.Mode())
		}
		wantNames = append(wantNames, "link")
	}

	must(c.Link(ctx, "a/b/file", "a/hard"))
	must(c.Rename(ctx, "a/hard", "a/renamed"))
	// posix-rename replaces the target.
	f, err = c.Create(ctx, "a/other")
	must(err)
	must(f.Close())
	must(c.PosixRename(ctx, "a/renamed", "a/other"))
	if fi, err := c.Stat(ctx, "a/other"); err != nil || fi.Size() != 3 {
		t.Fatalf("after posix-rename: %v %v", fi, err)
	}

	list, err := c.ReadDir(ctx, "a/b")
	must(err)
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, wantNames) {
		t.Fatalf("ReadDir = %v", names)
	}

	if runtime.GOOS == "linux" {
		vfs, err := c.StatVFS(ctx, ".")
		must(err)
		if vfs.TotalSpace() == 0 {
			t.Fatalf("StatVFS = %+v", vfs)
		}
	}

	if err := c.RemoveDir(ctx, "a"); err == nil {
		t.Fatal("RemoveDir of a non-empty directory succeeded")
	}
	must(c.Remove(ctx, "a/other"))
	must(c.RemoveAll(ctx, "a"))
	must(c.RemoveAll(ctx, "a")) // missing: fine
	if _, err := os.Stat(filepath.Join(dir, "a")); !os.IsNotExist(err) {
		t.Fatalf("a still exists: %v", err)
	}
}

func TestUnsupportedExtensions(t *testing.T) {
	c := pipeClient(t, t.TempDir())
	ctx := ctxT(t)
	// pkg/sftp's server announces none of these.
	for name, err := range map[string]error{
		"lsetstat":    c.LSetStat(ctx, "x", &sftp.Attrs{Flags: sftp.AttrPermissions}),
		"copy":        c.CopyFile(ctx, "x", "y"),
		"usersgroups": func() error { _, _, err := c.UsersGroups(ctx, []uint32{0}, nil); return err }(),
	} {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("%s: %v, want ErrUnsupported", name, err)
		}
	}
	if _, err := c.ExpandPath(ctx, "~/x"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ExpandPath(~) = %v", err)
	}
	if p, err := c.ExpandPath(ctx, "."); err != nil || p == "" {
		t.Errorf("ExpandPath(.) = %q, %v", p, err)
	}
	if home, err := c.HomeDir(ctx); err != nil || home == "" {
		t.Errorf("HomeDir = %q, %v", home, err)
	}
	if c.Limits() != (sftp.Limits{}) {
		t.Errorf("Limits = %+v", c.Limits())
	}
}

func TestFileIO(t *testing.T) {
	dir := t.TempDir()
	// Small chunks: many requests in flight for every call.
	c := pipeClient(t, dir, sftp.WithChunkSize(1000), sftp.WithConcurrency(7))
	ctx := ctxT(t)
	data := randBytes(123457)

	f, err := c.Create(ctx, "big")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.ReadFrom(bytes.NewReader(data)); err != nil || n != int64(len(data)) {
		t.Fatalf("ReadFrom = %d, %v", n, err)
	}
	// WriteAt in the middle, ReadAt across it.
	patch := randBytes(4321)
	if _, err := f.WriteAt(patch, 50000); err != nil {
		t.Fatal(err)
	}
	copy(data[50000:], patch)
	got := make([]byte, 10000)
	if n, err := f.ReadAt(got, 48000); err != nil || n != len(got) || !bytes.Equal(got, data[48000:58000]) {
		t.Fatalf("ReadAt = %d, %v, equal %v", n, err, bytes.Equal(got, data[48000:58000]))
	}
	// Past the end.
	n, err := f.ReadAt(got, int64(len(data))-10)
	if err != io.EOF || n != 10 {
		t.Fatalf("ReadAt at end = %d, %v", n, err)
	}
	if pos, err := f.Seek(-100, io.SeekEnd); err != nil || pos != int64(len(data))-100 {
		t.Fatalf("Seek = %d, %v", pos, err)
	}
	var buf bytes.Buffer
	if n, err := f.WriteTo(&buf); err != nil || n != 100 || !bytes.Equal(buf.Bytes(), data[len(data)-100:]) {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	if _, err := f.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read at EOF = %v", err)
	}
	fi, err := f.Stat()
	if err != nil || fi.Size() != int64(len(data)) {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	if err := f.Truncate(1000); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Read(got); !errors.Is(err, fs.ErrClosed) {
		t.Fatalf("Read after Close = %v", err)
	}

	f, err = c.Open(ctx, "big")
	if err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(f)
	f.Close()
	if err != nil || !bytes.Equal(all, data[:1000]) {
		t.Fatalf("ReadAll = %d, %v", len(all), err)
	}

	// Concurrent use of one client.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Go(func() {
			name := fmt.Sprintf("c%d", i)
			payload := randBytes(20000 + i)
			f, err := c.Create(ctx, name)
			if err != nil {
				errs <- err
				return
			}
			if _, err := f.Write(payload); err != nil {
				errs <- err
				return
			}
			got := make([]byte, len(payload))
			if _, err := f.ReadAt(got, 0); err != nil || !bytes.Equal(got, payload) {
				errs <- fmt.Errorf("%s: %v", name, err)
			}
			errs <- f.Close()
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}

	f, err = c.OpenFile(ctx, "app", os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("WriteAt on O_APPEND succeeded")
	}
	f.Close()

	if _, err := c.OpenFile(ctx, "big", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); !errors.Is(err, fs.ErrExist) && err == nil {
		t.Fatal("O_EXCL on an existing file succeeded")
	}
}

func TestUploadDownload(t *testing.T) {
	dir := t.TempDir()
	local := t.TempDir()
	c := pipeClient(t, dir, sftp.WithChunkSize(4096))
	ctx := ctxT(t)
	data := randBytes(300001)
	src := filepath.Join(local, "src")
	if err := os.WriteFile(src, data, 0o640); err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC)
	os.Chtimes(src, mtime, mtime)

	var reports []sftp.Progress
	res, err := c.Upload(ctx, src, "up", sftp.WithPreserve(), sftp.WithVerify(sftp.VerifyAuto),
		sftp.WithProgress(func(p sftp.Progress) { reports = append(reports, p) }))
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 1 || res.Bytes != int64(len(data)) || res.Verified != sftp.VerifiedReadBack {
		t.Fatalf("Upload = %+v", res)
	}
	if last := reports[len(reports)-1]; !last.Done || last.Bytes != int64(len(data)) || last.Total != int64(len(data)) || last.Path != "up" {
		t.Fatalf("last progress = %+v", last)
	}
	fi, _ := os.Stat(filepath.Join(dir, "up"))
	if (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640) || !fi.ModTime().Equal(mtime) {
		t.Fatalf("preserve: %v %v", fi.Mode(), fi.ModTime())
	}

	// Resume an upload cut short.
	os.Truncate(filepath.Join(dir, "up"), 100000)
	res, err = c.Upload(ctx, src, "up", sftp.WithResume(), sftp.WithVerify(sftp.VerifyReadBack))
	if err != nil || res.Resumed != 100000 || res.Bytes != int64(len(data))-100000 {
		t.Fatalf("resumed Upload = %+v, %v", res, err)
	}
	// A resume onto a different prefix is caught by the checksum.
	corrupt := slices.Clone(data[:5000])
	corrupt[10] ^= 1
	os.WriteFile(filepath.Join(dir, "up"), corrupt, 0o600)
	_, err = c.Upload(ctx, src, "up", sftp.WithResume(), sftp.WithVerify(sftp.VerifyReadBack))
	var ce *sftp.ChecksumError
	if !errors.As(err, &ce) {
		t.Fatalf("Upload over a corrupt prefix = %v", err)
	}
	// Destination longer than source.
	os.WriteFile(filepath.Join(dir, "up"), append(slices.Clone(data), 1), 0o600)
	if _, err := c.Upload(ctx, src, "up", sftp.WithResume()); !errors.Is(err, sftp.ErrResumeMismatch) {
		t.Fatalf("Upload onto longer file = %v", err)
	}
	// Without resume the file is replaced.
	if _, err := c.Upload(ctx, src, "up"); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(local, "dst")
	res, err = c.Download(ctx, "up", dst, sftp.WithVerify(sftp.VerifyAuto), sftp.WithPreserve())
	if err != nil || res.Verified != sftp.VerifiedReadBack {
		t.Fatalf("Download = %+v, %v", res, err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, data) {
		t.Fatal("downloaded data differs")
	}
	os.Truncate(dst, 12345)
	res, err = c.Download(ctx, "up", dst, sftp.WithResume(), sftp.WithVerify(sftp.VerifyReadBack))
	if err != nil || res.Resumed != 12345 {
		t.Fatalf("resumed Download = %+v, %v", res, err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, data) {
		t.Fatal("resumed download differs")
	}

	// Empty file.
	os.WriteFile(filepath.Join(local, "empty"), nil, 0o600)
	if _, err := c.Upload(ctx, filepath.Join(local, "empty"), "empty", sftp.WithVerify(sftp.VerifyReadBack)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Download(ctx, "empty", filepath.Join(local, "empty2")); err != nil {
		t.Fatal(err)
	}

	// Cancelled transfer.
	cctx, cancel := context.WithCancel(ctx)
	_, err = c.Upload(cctx, src, "cancelled", sftp.WithProgress(func(sftp.Progress) { cancel() }))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Upload = %v", err)
	}
	// The client still works.
	if _, err := c.Stat(ctx, "up"); err != nil {
		t.Fatal(err)
	}
}

func TestDirectories(t *testing.T) {
	dir := t.TempDir()
	local := t.TempDir()
	c := pipeClient(t, dir)
	ctx := ctxT(t)
	tree := map[string]string{
		"a.txt":        "a",
		"sub/b.txt":    "bb",
		"sub/deep/c":   "ccc",
		"sub/empty/.k": "",
	}
	src := filepath.Join(local, "src")
	for name, body := range tree {
		p := filepath.Join(src, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	if runtime.GOOS != "windows" {
		os.Symlink("a.txt", filepath.Join(src, "link"))
	}
	res, err := c.UploadDir(ctx, src, "remote/tree")
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != len(tree) {
		t.Fatalf("UploadDir = %+v", res)
	}
	if runtime.GOOS != "windows" && len(res.Skipped) != 1 {
		t.Fatalf("Skipped = %v", res.Skipped)
	}

	// The fs.FS view of what was uploaded.
	fsys := c.FS(ctx, "remote/tree")
	if err := fstest.TestFS(fsys, "a.txt", "sub/b.txt", "sub/deep/c"); err != nil {
		t.Fatal(err)
	}
	if b, err := fs.ReadFile(fsys, "sub/deep/c"); err != nil || string(b) != "ccc" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	if _, err := fsys.Open("../x"); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("Open(../x) = %v", err)
	}
	// A Windows server would read "\" as a separator and leave the root.
	if _, err := fsys.Open(`sub\..\..\x`); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("Open with backslashes = %v", err)
	}

	// A remote symlink pointing out of the tree.
	os.Symlink("/etc", filepath.Join(dir, "remote/tree/escape"))
	dst := filepath.Join(local, "dst")
	res, err = c.DownloadDir(ctx, "remote/tree", dst, sftp.WithFollowSymlinks())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range tree {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if err != nil || string(got) != body {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dst, "escape")); !os.IsNotExist(err) {
		t.Errorf("symlink to a directory was followed: %v", err)
	}
	if runtime.GOOS != "windows" && !slices.Contains(res.Skipped, "remote/tree/escape") {
		t.Errorf("Skipped = %v, want the directory link", res.Skipped)
	}
}

// sshServer serves pkg/sftp's server as the "sftp" subsystem of the test
// SSH server, and sha256sum through exec (wrong reports a bad hash).
func sshServer(t testing.TB, dir string, wrong *atomic.Bool) *testserver.Server {
	return testserver.Start(t, testserver.Config{
		Password: "pw",
		Subsystems: map[string]func(io.ReadWriteCloser) int{
			"sftp": func(ch io.ReadWriteCloser) int {
				srv, err := pkgsftp.NewServer(ch, pkgsftp.WithServerWorkingDirectory(dir))
				if err != nil {
					return 1
				}
				_ = srv.Serve()
				return 0
			},
		},
		Exec: func(cmd string, _ io.Reader, stdout, stderr io.Writer) (int, bool) {
			arg, ok := strings.CutPrefix(cmd, "sha256sum -b -- ")
			if !ok {
				return 0, false
			}
			arg, _, _ = strings.Cut(arg, " 2>/dev/null")
			p := strings.Trim(arg, "'")
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, p)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1, true
			}
			sum := sha256.Sum256(b)
			if wrong != nil && wrong.Load() {
				sum[0] ^= 1
			}
			fmt.Fprintf(stdout, "%s *%s\n", hex.EncodeToString(sum[:]), arg)
			return 0, true
		},
	})
}

func dial(t testing.TB, s *testserver.Server) *ssh.Client {
	t.Helper()
	p := algo.Modern()
	if fips140.Enabled() {
		p = algo.FIPS()
	}
	c, err := ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), ssh.WithAuth(auth.Password("pw")),
		ssh.WithAlgorithms(p), ssh.WithHostKeys(hostkey.Pinned(s.HostKey.Fingerprint())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestOverSSH(t *testing.T) {
	dir := t.TempDir()
	var wrong atomic.Bool
	s := sshServer(t, dir, &wrong)
	conn := dial(t, s)
	ctx := ctxT(t)
	c, err := sftp.NewClient(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	src := filepath.Join(t.TempDir(), "f")
	data := randBytes(1 << 20)
	os.WriteFile(src, data, 0o600)
	res, err := c.Upload(ctx, src, "f", sftp.WithVerify(sftp.VerifyAuto))
	if err != nil || res.Verified != sftp.VerifiedCommand {
		t.Fatalf("Upload = %+v, %v", res, err)
	}
	// The command disagrees (a chroot showing another file): the read-back
	// decides.
	wrong.Store(true)
	res, err = c.Upload(ctx, src, "f", sftp.WithVerify(sftp.VerifyAuto))
	if err != nil || res.Verified != sftp.VerifiedReadBack {
		t.Fatalf("Upload with a lying sha256sum = %+v, %v", res, err)
	}
	wrong.Store(false)
	res, err = c.Download(ctx, "f", filepath.Join(t.TempDir(), "g"), sftp.WithVerify(sftp.VerifyAuto))
	if err != nil || res.Verified != sftp.VerifiedCommand {
		t.Fatalf("Download = %+v, %v", res, err)
	}

	// The client ends with the connection.
	conn.Close()
	select {
	case <-c.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("Done not closed after the connection closed")
	}
	if _, err := c.Stat(ctx, "f"); !errors.Is(err, sftp.ErrClosed) {
		t.Fatalf("Stat after close = %v", err)
	}
}

func TestNoSubsystem(t *testing.T) {
	s := testserver.Start(t, testserver.Config{Password: "pw"})
	conn := dial(t, s)
	if _, err := sftp.NewClient(ctxT(t), conn); err == nil {
		t.Fatal("NewClient without an sftp subsystem succeeded")
	}
}

func TestClose(t *testing.T) {
	c := pipeClient(t, t.TempDir())
	ctx := ctxT(t)
	f, err := c.Create(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	<-c.Done()
	if _, err := f.Write([]byte("x")); !errors.Is(err, sftp.ErrClosed) {
		t.Fatalf("Write after client Close = %v", err)
	}
	if _, err := c.Open(ctx, "x"); !errors.Is(err, sftp.ErrClosed) {
		t.Fatalf("Open after Close = %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := pipeClient(t, t.TempDir()).Stat(cctx, "."); !errors.Is(err, context.Canceled) {
		t.Fatalf("Stat with a cancelled context = %v", err)
	}
}
