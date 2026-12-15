package sftp

import (
	"context"
	"io"
	"testing"
	"time"
)

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// FuzzReplies feeds arbitrary server output to a client running a mix of
// operations: no panic, no hang, no allocation beyond the packet cap.
func FuzzReplies(f *testing.F) {
	version := builder(make([]byte, 4)).u8(fxpVersion).u32(3).str(extLimits).str("1")
	putLen := func(b builder) builder {
		b[0], b[1], b[2], b[3] = byte((len(b)-4)>>24), byte((len(b)-4)>>16), byte((len(b)-4)>>8), byte(len(b)-4)
		return b
	}
	seed := append([]byte{}, putLen(version)...)
	limits := builder(make([]byte, 4)).u8(fxpExtendedReply).u32(0).u64(1 << 20).u64(1 << 20).u64(1 << 20).u64(0)
	seed = append(seed, putLen(limits)...)
	handle := builder(make([]byte, 4)).u8(fxpHandle).u32(1).str("h")
	seed = append(seed, putLen(handle)...)
	data := builder(make([]byte, 4)).u8(fxpData).u32(2).str("hello")
	seed = append(seed, putLen(data)...)
	names := builder(make([]byte, 4)).u8(fxpName).u32(3).u32(2).str("a").str("-rw").u32(uint32(AttrSize)).u64(5).str("..").str("").u32(0)
	seed = append(seed, putLen(names)...)
	f.Add(seed)
	f.Add([]byte(putLen(version)))
	f.Fuzz(func(t *testing.T, in []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		pr, pw := io.Pipe()
		go func() {
			pw.Write(in)
			pw.Close()
		}()
		c, err := NewClientPipe(ctx, pr, nopWriteCloser{io.Discard})
		if err != nil {
			pr.Close()
			return
		}
		defer c.Close()
		if file, err := c.Open(ctx, "x"); err == nil {
			buf := make([]byte, 100)
			file.ReadAt(buf, 0)
			file.Stat()
			file.WriteTo(io.Discard)
		}
		c.ReadDir(ctx, ".")
		c.Stat(ctx, "x")
		c.RealPath(ctx, ".")
		c.StatVFS(ctx, ".")
		c.UsersGroups(ctx, []uint32{1}, []uint32{2})
	})
}

// FuzzPaths: Clean is idempotent and never loses a Windows volume; Dir
// stays on the same volume.
func FuzzPaths(f *testing.F) {
	for _, p := range []string{"/C:/a/../..", "//srv/share/x/../..", `C:\x\y`, "a/./b/", "/", "", "//", "c:"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		c := Clean(p)
		if Clean(c) != c {
			t.Fatalf("Clean(%q) = %q, not idempotent (%q)", p, c, Clean(c))
		}
		if v := VolumeName(p); v != "" {
			if VolumeName(c) != v {
				t.Fatalf("Clean(%q) = %q lost volume %q", p, c, v)
			}
			if VolumeName(Dir(p)) != v {
				t.Fatalf("Dir(%q) = %q left volume %q", p, Dir(p), v)
			}
			if VolumeName(Join(p, "..", "..", "x")) != v {
				t.Fatalf("Join(%q, ../../x) left volume %q", p, v)
			}
		}
		_ = Base(p)
		_ = FromWindows(p)
	})
}
