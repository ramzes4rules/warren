package scp

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// FuzzDownload runs the receiving side on arbitrary server output: no
// panic, and nothing written outside the destination.
func FuzzDownload(f *testing.F) {
	for _, s := range []string{
		"C0644 5 a\nhello\x00",
		"T1 0 2 0\nD0755 0 d\nC0600 1 b\nx\x00E\n",
		"D0755 0 d\nD0755 0 e\nE\nE\n",
		"\x01warn\nC0644 1 a\nx\x00",
		"C0644 1 ../a\nx\x00",
	} {
		f.Add([]byte(s), true)
	}
	f.Fuzz(func(t *testing.T, in []byte, recursive bool) {
		base := t.TempDir()
		dst := filepath.Join(base, "dst")
		if err := os.Mkdir(dst, 0o755); err != nil {
			t.Fatal(err)
		}
		d := &downloader{
			ctx: context.Background(), o: &options{recursive: recursive, preserve: true},
			r: bufio.NewReader(bytes.NewReader(in)), w: io.Discard, res: &Result{},
			local: filepath.Join(dst, "out"),
		}
		d.receive()
		d.close()
		// WithPreserve applies modes as sent, 0000 included (as scp -p
		// does): make the tree removable again.
		filepath.WalkDir(dst, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.IsDir() {
				os.Chmod(p, 0o700)
			}
			return nil
		})
		entries, _ := os.ReadDir(base)
		if len(entries) != 1 || entries[0].Name() != "dst" {
			t.Fatalf("written outside the destination: %v", entries)
		}
	})
}
