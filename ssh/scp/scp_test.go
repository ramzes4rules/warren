package scp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ramzes4rules/warren/internal/testserver"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/scp"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func ctxT(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func dial(t testing.TB, exec func(cmd string, stdin io.Reader, stdout, stderr io.Writer) (int, bool)) *ssh.Client {
	t.Helper()
	s := testserver.Start(t, testserver.Config{Password: "pw", Exec: exec})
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

// realSCP runs the local OpenSSH scp as the remote side, in dir.
func realSCP(t *testing.T, dir string) *ssh.Client {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell and OpenSSH scp")
	}
	if _, err := exec.LookPath("scp"); err != nil {
		t.Skip("no scp installed")
	}
	return dial(t, func(cmd string, stdin io.Reader, stdout, stderr io.Writer) (int, bool) {
		c := exec.Command("sh", "-c", cmd)
		c.Dir = dir
		c.Stdout, c.Stderr = stdout, stderr
		// Like sshd: the session ends when the process does, without
		// waiting for the client to close stdin.
		in, err := c.StdinPipe()
		if err != nil {
			return 255, true
		}
		go func() {
			io.Copy(in, stdin)
			in.Close()
		}()
		if err := c.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode(), true
			}
			return 255, true
		}
		return 0, true
	})
}

func writeTree(t *testing.T, root string, files map[string]string) {
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRoundTripWithOpenSSH(t *testing.T) {
	remote := t.TempDir()
	local := t.TempDir()
	c := realSCP(t, remote)
	ctx := ctxT(t)

	big := bytes.Repeat([]byte("warren "), 300000)
	writeTree(t, local, map[string]string{"one": string(big), "tree/a": "a", "tree/sub/b": "bb", "tree/odd name 'q'": "q"})
	mtime := time.Date(2019, 3, 4, 5, 6, 7, 0, time.UTC)
	os.Chtimes(filepath.Join(local, "one"), mtime, mtime)

	var last scp.Progress
	res, err := scp.Upload(ctx, c, filepath.Join(local, "one"), "copy of one", scp.WithPreserve(),
		scp.WithProgress(func(p scp.Progress) { last = p }))
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 1 || res.Bytes != int64(len(big)) || !last.Done || last.Bytes != int64(len(big)) {
		t.Fatalf("Upload = %+v, progress %+v", res, last)
	}
	fi, err := os.Stat(filepath.Join(remote, "copy of one"))
	if err != nil || !fi.ModTime().Equal(mtime) || fi.Mode().Perm() != 0o640 {
		t.Fatalf("uploaded: %v %v", fi, err)
	}

	if _, err := scp.Upload(ctx, c, filepath.Join(local, "tree"), "."); err == nil {
		t.Fatal("directory upload without WithRecursive succeeded")
	}
	if _, err := scp.Upload(ctx, c, filepath.Join(local, "tree"), ".", scp.WithRecursive()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(remote, "tree", "odd name 'q'")); err != nil || string(b) != "q" {
		t.Fatalf("odd name: %q %v", b, err)
	}

	// Download a file to a new name and into a directory.
	dl := t.TempDir()
	if _, err := scp.Download(ctx, c, "copy of one", filepath.Join(dl, "renamed"), scp.WithPreserve()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dl, "renamed")); !bytes.Equal(b, big) {
		t.Fatal("downloaded data differs")
	}
	if fi, _ := os.Stat(filepath.Join(dl, "renamed")); !fi.ModTime().Equal(mtime) {
		t.Fatalf("mtime not preserved: %v", fi.ModTime())
	}
	if _, err := scp.Download(ctx, c, "copy of one", dl); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dl, "copy of one")); err != nil {
		t.Fatal(err)
	}

	// Recursive download into an existing directory and to a new one.
	if _, err := scp.Download(ctx, c, "tree", dl, scp.WithRecursive()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dl, "tree", "sub", "b")); string(b) != "bb" {
		t.Fatalf("tree/sub/b = %q", b)
	}
	if _, err := scp.Download(ctx, c, "tree", filepath.Join(dl, "fresh"), scp.WithRecursive(), scp.WithPreserve()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dl, "fresh", "a")); string(b) != "a" {
		t.Fatalf("fresh/a = %q", b)
	}

	// A missing remote file is the server's error.
	_, err = scp.Download(ctx, c, "missing", filepath.Join(dl, "x"))
	var re *scp.RemoteError
	if !errors.As(err, &re) || !strings.Contains(re.Msg, "No such file") {
		t.Fatalf("Download(missing) = %v", err)
	}
}

// hostile answers scp -f with a fixed script.
func hostile(t *testing.T, script string) *ssh.Client {
	return dial(t, func(cmd string, stdin io.Reader, stdout, _ io.Writer) (int, bool) {
		if !strings.Contains(cmd, " -f ") {
			return 1, true
		}
		io.WriteString(stdout, script)
		// Stay until the client is done, so its checks, not a closed
		// channel, end the copy.
		if cw, ok := stdout.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		io.Copy(io.Discard, stdin)
		return 0, true
	})
}

func TestHostileServer(t *testing.T) {
	for name, tc := range map[string]struct {
		script    string
		recursive bool
		want      string
	}{
		"dotdot":         {"C0644 1 ..\nx\x00", false, "unsafe file name"},
		"slash":          {"C0644 1 a/b\nx\x00", false, "unsafe file name"},
		"absolute":       {"C0644 1 /etc/passwd\nx\x00", false, "unsafe file name"},
		"empty":          {"C0644 1 \nx\x00", false, "unsafe file name"},
		"dot dir":        {"D0755 0 .\nE\n", true, "unsafe file name"},
		"second entry":   {"C0644 1 a\nx\x00C0644 1 b\ny\x00", false, "more than the requested"},
		"dir unasked":    {"D0755 0 d\nE\n", false, "without WithRecursive"},
		"stray end":      {"E\n", true, "outside a directory"},
		"unclosed dir":   {"D0755 0 d\n", true, "directory not closed"},
		"bad mode":       {"C9999 1 a\nx\x00", false, "bad mode"},
		"negative size":  {"C0644 -1 a\n", false, "bad size"},
		"short data":     {"C0644 10 a\nxy", false, "ended unexpectedly"},
		"unknown record": {"Z\n", false, "unknown record"},
		"nothing":        {"", false, "sent nothing"},
		"huge line":      {"C0644 1 " + strings.Repeat("a", 10000) + "\n", false, "line longer"},
		"nested dotdot":  {"D0755 0 d\nC0644 1 ..\nx\x00E\n", true, "unsafe file name"},
		"bad times":      {"T1 2\nC0644 1 a\nx\x00", false, "malformed times"},
	} {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			c := hostile(t, tc.script)
			var opts []scp.Option
			if tc.recursive {
				opts = append(opts, scp.WithRecursive())
			}
			_, err := scp.Download(ctxT(t), c, "x", filepath.Join(dst, "out"), opts...)
			var pe *scp.ProtocolError
			if !errors.As(err, &pe) || !strings.Contains(pe.Msg, tc.want) {
				t.Fatalf("Download = %v, want a ProtocolError with %q", err, tc.want)
			}
			// Nothing outside dst.
			parent := filepath.Dir(dst)
			entries, _ := os.ReadDir(parent)
			for _, e := range entries {
				if e.Name() != filepath.Base(dst) && (e.Name() == "a" || e.Name() == "b" || e.Name() == "d") {
					t.Fatalf("%s written outside the destination", e.Name())
				}
			}
		})
	}
}

func TestSymlinkInDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	// The destination holds a link to elsewhere; the server names it.
	dst := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dst, "d")); err != nil {
		t.Fatal(err)
	}
	c := hostile(t, "D0755 0 d\nC0644 1 a\nx\x00E\n")
	if _, err := scp.Download(ctxT(t), c, "d", dst, scp.WithRecursive()); err == nil {
		t.Fatal("Download through a symlink succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "a")); !os.IsNotExist(err) {
		t.Fatalf("file written through the symlink: %v", err)
	}
}

func TestQuoting(t *testing.T) {
	var got string
	c := dial(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) (int, bool) {
		got = cmd
		io.WriteString(stdout, "\x02stop\n")
		return 1, true
	})
	ctx := ctxT(t)
	scp.Download(ctx, c, "a b'$(x)", t.TempDir())
	if want := `scp -f -- 'a b'\''$(x)'`; got != want {
		t.Fatalf("command %q, want %q", got, want)
	}
	scp.Download(ctx, c, `C:\Users\me\f`, t.TempDir(), scp.WithWindowsServer(), scp.WithRecursive(), scp.WithPreserve())
	if want := `scp -f -r -p -- "C:\Users\me\f"`; got != want {
		t.Fatalf("command %q, want %q", got, want)
	}
	if _, err := scp.Download(ctx, c, `a"b`, t.TempDir(), scp.WithWindowsServer()); err == nil {
		t.Fatal("unquotable path accepted")
	}
	var re *scp.RemoteError
	if _, err := scp.Download(ctx, c, "x", t.TempDir()); !errors.As(err, &re) || re.Msg != "stop" {
		t.Fatalf("fatal remote error = %v", err)
	}
}
