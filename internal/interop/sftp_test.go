package interop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ramzes4rules/warren/ssh/scp"
	"github.com/ramzes4rules/warren/ssh/sftp"
)

// sftpExtensions are what each server class must announce.
var sftpExtensions = map[string][]string{
	"openssh": {
		"posix-rename@openssh.com", "statvfs@openssh.com", "fstatvfs@openssh.com",
		"hardlink@openssh.com", "fsync@openssh.com", "lsetstat@openssh.com",
		"limits@openssh.com", "expand-path@openssh.com", "copy-data",
		"home-directory", "users-groups-by-id@openssh.com",
	},
	"legacy": {
		"posix-rename@openssh.com", "statvfs@openssh.com", "fstatvfs@openssh.com",
		"hardlink@openssh.com", "fsync@openssh.com",
	},
	"windows": {"posix-rename@openssh.com", "limits@openssh.com"},
}

// workDir makes a fresh directory in the user's home and removes it at
// the end.
func workDir(t *testing.T, ctx context.Context, c *sftp.Client) string {
	t.Helper()
	home, err := c.HomeDir(ctx)
	if err != nil {
		t.Fatalf("HomeDir: %v", err)
	}
	var b [6]byte
	rand.Read(b[:])
	dir := sftp.Join(home, "warren-"+hex.EncodeToString(b[:]))
	if err := c.Mkdir(ctx, dir, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := c.RemoveAll(ctx, dir); err != nil {
			t.Errorf("RemoveAll: %v", err)
		}
	})
	return dir
}

func randomFile(t *testing.T, size int) (string, []byte) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	p := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(p, data, 0o640); err != nil {
		t.Fatal(err)
	}
	return p, data
}

func TestInteropSFTP(t *testing.T) {
	for _, tg := range loadTargets(t) {
		if tg.SFTP == "" {
			continue
		}
		t.Run(tg.Name, func(t *testing.T) {
			if fipsMode() && tg.Profile == "compat" {
				t.Skip("compat profile is not FIPS")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			conn := dialTarget(t, tg)
			c, err := sftp.NewClient(ctx, conn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() }) // after workDir's cleanup
			exts := slices.Sorted(func(yield func(string) bool) {
				for name := range c.Extensions() {
					if !yield(name) {
						return
					}
				}
			})
			t.Logf("extensions: %s; limits %+v", strings.Join(exts, " "), c.Limits())
			for _, want := range sftpExtensions[tg.SFTP] {
				if !c.HasExtension(want) {
					t.Errorf("server does not announce %s", want)
				}
			}
			dir := workDir(t, ctx, c)
			windows := tg.SFTP == "windows"

			// A large transfer, resumed, verified both ways.
			src, data := randomFile(t, 8<<20+12345)
			remote := sftp.Join(dir, "big")
			res, err := c.Upload(ctx, src, remote, sftp.WithVerify(sftp.VerifyAuto), sftp.WithPreserve())
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}
			t.Logf("upload verified by %s", res.Verified)
			lfi, _ := os.Stat(src)
			rfi, err := c.Stat(ctx, remote)
			if err != nil || !rfi.ModTime().Equal(lfi.ModTime().Truncate(time.Second)) || (!windows && rfi.Mode().Perm() != 0o640) {
				t.Errorf("preserved: %v %v, want %v (%v)", rfi.ModTime(), rfi.Mode(), lfi.ModTime(), err)
			}
			if !windows && res.Verified != sftp.VerifiedCommand {
				t.Errorf("Verified = %q, want sha256sum on a Unix server", res.Verified)
			}
			if err := c.Truncate(ctx, remote, 3<<20); err != nil {
				t.Fatal(err)
			}
			res, err = c.Upload(ctx, src, remote, sftp.WithResume(), sftp.WithVerify(sftp.VerifyReadBack))
			if err != nil || res.Resumed != 3<<20 {
				t.Fatalf("resumed Upload = %+v, %v", res, err)
			}
			local := filepath.Join(t.TempDir(), "back")
			if _, err := c.Download(ctx, remote, local, sftp.WithVerify(sftp.VerifyAuto), sftp.WithPreserve()); err != nil {
				t.Fatalf("Download: %v", err)
			}
			if got, _ := os.ReadFile(local); !bytes.Equal(got, data) {
				t.Fatal("downloaded data differs")
			}

			// File I/O through io.Copy, Seek and ReadAt.
			f, err := c.OpenFile(ctx, sftp.Join(dir, "io"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(f, bytes.NewReader(data[:1<<20])); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 1000)
			if _, err := f.ReadAt(buf, 5000); err != nil || !bytes.Equal(buf, data[5000:6000]) {
				t.Fatalf("ReadAt: %v", err)
			}
			if c.HasExtension("fsync@openssh.com") {
				if err := f.Sync(); err != nil {
					t.Errorf("Sync: %v", err)
				}
			}
			if c.HasExtension("fstatvfs@openssh.com") {
				if _, err := f.StatVFS(); err != nil {
					t.Errorf("fstatvfs: %v", err)
				}
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := c.OpenFile(ctx, sftp.Join(dir, "io"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
				t.Error("O_EXCL on an existing file succeeded")
			}

			// Errors.
			if _, err := c.Stat(ctx, sftp.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Stat(missing) = %v", err)
			}

			// Extensions.
			if c.HasExtension("posix-rename@openssh.com") {
				if err := c.PosixRename(ctx, sftp.Join(dir, "io"), remote); err != nil {
					t.Errorf("PosixRename over an existing file: %v", err)
				}
			}
			if c.HasExtension("hardlink@openssh.com") && !windows {
				if err := c.Link(ctx, remote, sftp.Join(dir, "hard")); err != nil {
					t.Errorf("Link: %v", err)
				}
			}
			if c.HasExtension("statvfs@openssh.com") {
				if s, err := c.StatVFS(ctx, dir); err != nil || s.TotalSpace() == 0 {
					t.Errorf("StatVFS = %+v, %v", s, err)
				}
			}
			if c.HasExtension("copy-data") {
				if err := c.CopyFile(ctx, remote, sftp.Join(dir, "copy")); err != nil {
					t.Errorf("CopyFile: %v", err)
				} else if fi, err := c.Stat(ctx, sftp.Join(dir, "copy")); err != nil || fi.Size() != 1<<20 {
					t.Errorf("copy = %v, %v", fi, err)
				}
			}
			if c.HasExtension("lsetstat@openssh.com") {
				when := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
				if err := c.LSetStat(ctx, remote, &sftp.Attrs{Flags: sftp.AttrTimes, Atime: when, Mtime: when}); err != nil {
					t.Errorf("LSetStat: %v", err)
				} else if fi, _ := c.Lstat(ctx, remote); !fi.ModTime().Equal(when) {
					t.Errorf("LSetStat mtime = %v", fi.ModTime())
				}
			}
			if c.HasExtension("expand-path@openssh.com") {
				home, err := c.HomeDir(ctx)
				if p, err2 := c.ExpandPath(ctx, "~"); err != nil || err2 != nil || p != home {
					t.Errorf("ExpandPath(~) = %q, %v; HomeDir %q, %v", p, err2, home, err)
				}
			}
			if c.HasExtension("users-groups-by-id@openssh.com") && !windows {
				a := rfi.Sys().(*sftp.Attrs)
				users, groups, err := c.UsersGroups(ctx, []uint32{a.UID, 0}, []uint32{a.GID})
				if err != nil || users[0] != tg.User || users[1] != "root" || groups[0] == "" {
					t.Errorf("UsersGroups = %q %q, %v", users, groups, err)
				}
			}
			if !windows {
				if err := c.Symlink(ctx, "big", sftp.Join(dir, "link")); err != nil {
					t.Errorf("Symlink: %v", err)
				} else if target, err := c.ReadLink(ctx, sftp.Join(dir, "link")); err != nil || target != "big" {
					t.Errorf("ReadLink = %q, %v", target, err)
				}
			}

			// Directory trees and the fs.FS view.
			tree := t.TempDir()
			files := map[string]string{"a": "a", "sub/b": "bb", "sub/deep/c": "ccc", "name with spaces": "d"}
			for name, body := range files {
				p := filepath.Join(tree, filepath.FromSlash(name))
				os.MkdirAll(filepath.Dir(p), 0o755)
				os.WriteFile(p, []byte(body), 0o644)
			}
			if res, err := c.UploadDir(ctx, tree, sftp.Join(dir, "tree")); err != nil || res.Files != len(files) {
				t.Fatalf("UploadDir = %+v, %v", res, err)
			}
			if err := fstest.TestFS(c.FS(ctx, sftp.Join(dir, "tree")), "a", "sub/b", "sub/deep/c"); err != nil {
				t.Error(err)
			}
			back := t.TempDir()
			if res, err := c.DownloadDir(ctx, sftp.Join(dir, "tree"), back); err != nil || res.Files != len(files) {
				t.Fatalf("DownloadDir = %+v, %v", res, err)
			}
			for name, body := range files {
				if got, err := os.ReadFile(filepath.Join(back, filepath.FromSlash(name))); err != nil || string(got) != body {
					t.Errorf("%s = %q, %v", name, got, err)
				}
			}

			// Many transfers at once over one channel.
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Go(func() {
					p := sftp.Join(dir, fmt.Sprintf("par%d", i))
					f, err := c.Create(ctx, p)
					if err != nil {
						t.Error(err)
						return
					}
					payload := data[i*100000 : i*100000+300000]
					if _, err := f.Write(payload); err != nil {
						t.Error(err)
					}
					got := make([]byte, len(payload))
					if _, err := f.ReadAt(got, 0); err != nil || !bytes.Equal(got, payload) {
						t.Errorf("%s: %v", p, err)
					}
					f.Close()
				})
			}
			wg.Wait()
		})
	}
}

// scpPath turns an SFTP path into one for the remote shell: Win32-OpenSSH
// takes "C:/x" there, not "/C:/x".
func scpPath(p string, windows bool) string {
	if windows && sftp.VolumeName(p) != "" && !strings.HasPrefix(p, "//") {
		return p[1:]
	}
	return p
}

func TestInteropSCP(t *testing.T) {
	for _, tg := range loadTargets(t) {
		if !tg.SCP || tg.SFTP == "" {
			continue
		}
		t.Run(tg.Name, func(t *testing.T) {
			if fipsMode() && tg.Profile == "compat" {
				t.Skip("compat profile is not FIPS")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			conn := dialTarget(t, tg)
			// SFTP prepares and checks the remote side.
			c, err := sftp.NewClient(ctx, conn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() }) // after workDir's cleanup
			dir := workDir(t, ctx, c)
			windows := tg.SFTP == "windows"
			var opts []scp.Option
			if windows {
				opts = append(opts, scp.WithWindowsServer())
			}

			src, data := randomFile(t, 3<<20+7)
			mtime := time.Date(2018, 7, 6, 5, 4, 3, 0, time.UTC)
			os.Chtimes(src, mtime, mtime)
			remote := sftp.Join(dir, "it's a file")
			res, err := scp.Upload(ctx, conn, src, scpPath(remote, windows), append(opts, scp.WithPreserve())...)
			if err != nil || res.Bytes != int64(len(data)) {
				t.Fatalf("Upload = %+v, %v", res, err)
			}
			if fi, err := c.Stat(ctx, remote); err != nil || fi.Size() != int64(len(data)) || !fi.ModTime().Equal(mtime) {
				t.Fatalf("uploaded: %v, %v", fi, err)
			}
			local := t.TempDir()
			if _, err := scp.Download(ctx, conn, scpPath(remote, windows), filepath.Join(local, "f"), opts...); err != nil {
				t.Fatalf("Download: %v", err)
			}
			if got, _ := os.ReadFile(filepath.Join(local, "f")); !bytes.Equal(got, data) {
				t.Fatal("downloaded data differs")
			}

			tree := t.TempDir()
			for name, body := range map[string]string{"a": "a", "sub/b": "bb"} {
				p := filepath.Join(tree, filepath.FromSlash(name))
				os.MkdirAll(filepath.Dir(p), 0o755)
				os.WriteFile(p, []byte(body), 0o644)
			}
			rtree := sftp.Join(dir, "tree")
			if _, err := scp.Upload(ctx, conn, tree, scpPath(rtree, windows), append(opts, scp.WithRecursive())...); err != nil {
				t.Fatalf("recursive Upload: %v", err)
			}
			if fi, err := c.Stat(ctx, sftp.Join(rtree, "sub", "b")); err != nil || fi.Size() != 2 {
				t.Fatalf("tree/sub/b: %v, %v", fi, err)
			}
			back := filepath.Join(t.TempDir(), "back")
			if _, err := scp.Download(ctx, conn, scpPath(rtree, windows), back, append(opts, scp.WithRecursive())...); err != nil {
				t.Fatalf("recursive Download: %v", err)
			}
			if got, _ := os.ReadFile(filepath.Join(back, "sub", "b")); string(got) != "bb" {
				t.Fatalf("back/sub/b = %q", got)
			}

			_, err = scp.Download(ctx, conn, scpPath(sftp.Join(dir, "missing"), windows), filepath.Join(local, "m"), opts...)
			var re *scp.RemoteError
			if !errors.As(err, &re) {
				t.Fatalf("Download(missing) = %v, want a RemoteError", err)
			}
		})
	}
}
