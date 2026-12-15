package sftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// fake is a scripted server: handle answers each request.
type fake struct {
	t      *testing.T
	r      *io.PipeReader // from the client
	w      *io.PipeWriter // to the client
	mu     sync.Mutex
	closed []string // handles closed
	done   chan struct{}
}

type fakeReq struct {
	typ  byte
	id   uint32
	body parser
}

func (f *fake) send(typ byte, id uint32, body func(builder) builder) {
	b := builder(make([]byte, 4)).u8(typ).u32(id)
	if body != nil {
		b = body(b)
	}
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	_, _ = f.w.Write(b)
}

func (f *fake) status(id uint32, s Status) {
	f.send(fxpStatus, id, func(b builder) builder { return b.u32(uint32(s)).str("").str("") })
}

func startFake(t *testing.T, version uint32, exts []Extension, handle func(f *fake, r fakeReq)) (*Client, *fake, error) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	f := &fake{t: t, r: c2sR, w: s2cW, done: make(chan struct{})}
	go func() {
		defer close(f.done)
		defer s2cW.Close()
		read := func() (byte, []byte, bool) {
			var hdr [5]byte
			if _, err := io.ReadFull(c2sR, hdr[:]); err != nil {
				return 0, nil, false
			}
			body := make([]byte, binary.BigEndian.Uint32(hdr[:4])-1)
			if _, err := io.ReadFull(c2sR, body); err != nil {
				return 0, nil, false
			}
			return hdr[4], body, true
		}
		if typ, _, ok := read(); !ok || typ != fxpInit {
			return
		}
		b := builder(make([]byte, 4)).u8(fxpVersion).u32(version)
		for _, e := range exts {
			b = b.str(e.Name).str(e.Data)
		}
		binary.BigEndian.PutUint32(b, uint32(len(b)-4))
		_, _ = s2cW.Write(b)
		for {
			typ, body, ok := read()
			if !ok {
				return
			}
			p := parser{b: body}
			id := p.u32()
			if typ == fxpClose {
				f.mu.Lock()
				f.closed = append(f.closed, p.str())
				f.mu.Unlock()
				f.status(id, StatusOK)
				continue
			}
			handle(f, fakeReq{typ: typ, id: id, body: p})
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := NewClientPipe(ctx, s2cR, c2sW)
	if err != nil {
		c2sR.Close()
		<-f.done
		return nil, nil, err
	}
	t.Cleanup(func() {
		c.Close()
		<-f.done
	})
	return c, f, nil
}

func TestShortReads(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 10000)
	c, _, err := startFake(t, 3, nil, func(f *fake, r fakeReq) {
		switch r.typ {
		case fxpOpen:
			f.send(fxpHandle, r.id, func(b builder) builder { return b.str("h") })
		case fxpRead:
			r.body.str()
			off, n := r.body.u64(), r.body.u32()
			if off >= uint64(len(data)) {
				f.status(r.id, StatusEOF)
				return
			}
			// At most 777 bytes per reply, like a server with a small
			// buffer.
			end := min(off+uint64(min(n, 777)), uint64(len(data)))
			f.send(fxpData, r.id, func(b builder) builder { return b.bytes(data[off:end]) })
		default:
			f.status(r.id, StatusOpUnsupported)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	file, err := c.Open(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 50000)
	n, err := file.ReadAt(got, 1000)
	if err != nil || n != len(got) || !bytes.Equal(got, data[1000:51000]) {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	var all bytes.Buffer
	if _, err := file.WriteTo(&all); err != nil || !bytes.Equal(all.Bytes(), data) {
		t.Fatalf("WriteTo = %d bytes, %v", all.Len(), err)
	}
	if _, err := file.Stat(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Stat = %v", err)
	}
}

func TestAbandonedOpenIsClosed(t *testing.T) {
	release := make(chan struct{})
	c, f, err := startFake(t, 3, nil, func(f *fake, r fakeReq) {
		if r.typ == fxpOpen {
			go func() {
				<-release
				f.send(fxpHandle, r.id, func(b builder) builder { return b.str("late") })
			}()
			return
		}
		f.status(r.id, StatusOK)
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Open(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Open = %v", err)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		closed := strings.Join(f.closed, ",")
		f.mu.Unlock()
		if closed == "late" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("late handle not closed: %q", closed)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestBadServers(t *testing.T) {
	if _, _, err := startFake(t, 6, nil, nil); err == nil || !strings.Contains(err.Error(), "version 6") {
		t.Fatalf("version 6: %v", err)
	}
	// A huge packet ends the client instead of allocating.
	c, f, err := startFake(t, 3, nil, func(f *fake, r fakeReq) {
		var hdr [9]byte
		binary.BigEndian.PutUint32(hdr[:], 1<<30)
		hdr[4] = fxpStatus
		_, _ = f.w.Write(hdr[:])
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = f
	if _, err := c.Stat(context.Background(), "x"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Stat after a huge packet = %v", err)
	}
	// Replies to unknown ids are ignored.
	c, _, err = startFake(t, 3, nil, func(f *fake, r fakeReq) {
		f.status(r.id+1000, StatusFailure)
		f.status(r.id, StatusPermissionDenied)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("Remove = %v", err)
	}
}

func TestLimits(t *testing.T) {
	c, _, err := startFake(t, 3, []Extension{{extLimits, "1"}}, func(f *fake, r fakeReq) {
		if r.typ == fxpExtended && r.body.str() == extLimits {
			f.send(fxpExtendedReply, r.id, func(b builder) builder {
				return b.u64(256 << 10).u64(261120).u64(100000).u64(0)
			})
			return
		}
		f.status(r.id, StatusOpUnsupported)
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.rchunk != 255<<10 || c.wchunk != 100000 {
		t.Fatalf("chunks %d/%d", c.rchunk, c.wchunk)
	}
	if l := c.Limits(); l.MaxPacket != 256<<10 || l.MaxRead != 261120 {
		t.Fatalf("Limits = %+v", l)
	}
}

func TestAttrs(t *testing.T) {
	a := &Attrs{
		Flags: AttrSize | AttrUIDGID | AttrPermissions | AttrTimes | AttrExtended,
		Size:  42, UID: 1, GID: 2, Mode: 0o4755,
		Atime: time.Unix(100, 0), Mtime: time.Unix(200, 0),
		Extended: []Extension{{"a@b", "c"}},
	}
	a.Mode = fileMode(sIFDIR | 0o4755)
	p := parser{b: builder(nil).attrs(a)}
	got := p.attrs()
	if p.err != nil || !p.empty() {
		t.Fatal(p.err)
	}
	// Type bits are not sent on SETSTAT.
	if got.Mode != fileMode(0o4755) || got.Size != 42 || got.GID != 2 || !got.Mtime.Equal(a.Mtime) || got.Extended[0].Data != "c" {
		t.Fatalf("round trip = %+v", got)
	}
	for m, want := range map[uint32]string{
		sIFLNK | 0o777: "Lrwxrwxrwx", sIFSOCK | 0o600: "Srw-------", sIFCHR | 0o600: "Dcrw-------",
		sIFIFO | 0o644: "prw-r--r--", 0o1777 | sIFDIR: "dtrwxrwxrwx",
	} {
		if s := fileMode(m).String(); s != want {
			t.Errorf("fileMode(%o) = %s, want %s", m, s, want)
		}
	}
	// Truncated input fails instead of panicking.
	for i := range len(builder(nil).attrs(a)) {
		p := parser{b: builder(nil).attrs(a)[:i]}
		p.attrs()
		if p.err == nil {
			t.Fatalf("truncated at %d: no error", i)
		}
	}
}

func TestPaths(t *testing.T) {
	for _, c := range []struct{ in, clean, dir, base, vol string }{
		{"/home/u/x", "/home/u/x", "/home/u", "x", ""},
		{"a/../../b", "../b", "..", "b", ""},
		{"/C:/Users/../..", "/C:/", "/C:/", "C:", "/C:"},
		{"C:/x/y", "/C:/x/y", "/C:/x", "y", "/C:"},
		{"c:", "/c:/", "/c:/", "c:", "/c:"},
		{"//srv/share/a/../..", "//srv/share/", "//srv/share/", "share", "//srv/share"},
		{"//srv", "/srv", "/", "srv", ""},
		{"/Cx:/y", "/Cx:/y", "/Cx:", "y", ""},
	} {
		if got := Clean(c.in); got != c.clean {
			t.Errorf("Clean(%q) = %q, want %q", c.in, got, c.clean)
		}
		if got := Dir(c.in); got != c.dir {
			t.Errorf("Dir(%q) = %q, want %q", c.in, got, c.dir)
		}
		if got := Base(c.clean); got != c.base {
			t.Errorf("Base(%q) = %q, want %q", c.clean, got, c.base)
		}
		if got := VolumeName(c.in); got != c.vol {
			t.Errorf("VolumeName(%q) = %q, want %q", c.in, got, c.vol)
		}
	}
	for in, want := range map[string]string{
		`C:\Users\me`:        "/C:/Users/me",
		`\\srv\share\d\..\e`: "//srv/share/e",
		`dir\file`:           "dir/file",
		`D:`:                 "/D:/",
	} {
		if got := FromWindows(in); got != want {
			t.Errorf("FromWindows(%q) = %q, want %q", in, got, want)
		}
	}
	if Join("/C:", "..", "x") != "/C:/x" || Join("", "a", "b") != "a/b" || Join() != "" {
		t.Error("Join")
	}
	if !IsAbs("C:/x") || !IsAbs("/x") || IsAbs("x") {
		t.Error("IsAbs")
	}
}

func TestSafeLocalName(t *testing.T) {
	good := []string{"a", "a.txt", ".hidden", "a b", "…"}
	bad := []string{"", ".", "..", "a/b", "/", "a\x00b"}
	if runtime.GOOS == "windows" {
		// Writes go through os.Root, which refuses device names in any form;
		// filepath.IsLocal alone accepts "con.txt" in current Go.
		bad = append(bad, `a\b`, "C:", "NUL", "a:b")
	} else {
		good = append(good, `a\b`, "a:b")
	}
	for _, n := range good {
		if !safeLocalName(n) {
			t.Errorf("safeLocalName(%q) = false", n)
		}
	}
	for _, n := range bad {
		if safeLocalName(n) {
			t.Errorf("safeLocalName(%q) = true", n)
		}
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote(`a b'c$(x)`); got != `'a b'\''c$(x)'` {
		t.Fatal(got)
	}
}

// TestExtensionsWire checks the request and reply formats of the OpenSSH
// extensions that pkg/sftp's server lacks, against OpenSSH's PROTOCOL.
func TestExtensionsWire(t *testing.T) {
	all := []Extension{
		{extLsetstat, "1"}, {extExpandPath, "1"}, {extCopyData, "1"}, {extHomeDir, "1"},
		{extUsersGroups, "1"}, {extFsync, "1"}, {extFstatVFS, "2"}, {extStatVFS, "2"},
	}
	var got sync.Map
	c, _, err := startFake(t, 3, all, func(f *fake, r fakeReq) {
		switch r.typ {
		case fxpOpen:
			name := r.body.str()
			f.send(fxpHandle, r.id, func(b builder) builder { return b.str("h-" + name) })
			return
		case fxpFstat:
			f.send(fxpAttrs, r.id, func(b builder) builder {
				return b.attrs(&Attrs{Flags: AttrPermissions | AttrSize, Mode: 0o640, Size: 9})
			})
			return
		case fxpFsetstat:
			h := r.body.str()
			got.Store("fsetstat "+h, r.body.attrs().Flags)
			f.status(r.id, StatusOK)
			return
		case fxpExtended:
		default:
			f.status(r.id, StatusOpUnsupported)
			return
		}
		ext := r.body.str()
		switch ext {
		case extLsetstat:
			p := r.body.str()
			got.Store(ext, p+" "+r.body.attrs().Mtime.UTC().Format(time.RFC3339))
			f.status(r.id, StatusOK)
		case extExpandPath, extHomeDir:
			arg := r.body.str()
			f.send(fxpName, r.id, func(b builder) builder {
				return b.u32(1).str("/home/u" + strings.TrimPrefix(arg, "~")).str("").u32(0)
			})
		case extCopyData:
			src, so, n, dst, do := r.body.str(), r.body.u64(), r.body.u64(), r.body.str(), r.body.u64()
			got.Store(ext, strings.Join([]string{src, dst}, ">")+" "+string(rune('0'+so))+string(rune('0'+n))+string(rune('0'+do)))
			f.status(r.id, StatusOK)
		case extUsersGroups:
			uids, gids := parser{b: r.body.raw()}, parser{b: r.body.raw()}
			f.send(fxpExtendedReply, r.id, func(b builder) builder {
				var us, gs builder
				for !uids.empty() {
					if uids.u32() == 0 {
						us = us.str("root")
					} else {
						us = us.str("")
					}
				}
				for !gids.empty() {
					gids.u32()
					gs = gs.str("wheel")
				}
				return b.bytes(us).bytes(gs)
			})
		case extFsync:
			got.Store(ext, r.body.str())
			f.status(r.id, StatusOK)
		case extFstatVFS, extStatVFS:
			r.body.str()
			f.send(fxpExtendedReply, r.id, func(b builder) builder {
				for i := range 11 {
					b = b.u64(uint64(i + 1))
				}
				return b
			})
		default:
			f.status(r.id, StatusOpUnsupported)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	when := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := c.LSetStat(ctx, "l", &Attrs{Flags: AttrTimes, Atime: when, Mtime: when}); err != nil {
		t.Fatal(err)
	}
	if v, _ := got.Load(extLsetstat); v != "l 2001-02-03T04:05:06Z" {
		t.Errorf("lsetstat sent %v", v)
	}
	if p, err := c.ExpandPath(ctx, "~/x"); err != nil || p != "/home/u/x" {
		t.Errorf("ExpandPath = %q, %v", p, err)
	}
	if p, err := c.HomeDir(ctx); err != nil || p != "/home/u" {
		t.Errorf("HomeDir = %q, %v", p, err)
	}
	if err := c.CopyFile(ctx, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if v, _ := got.Load(extCopyData); v != "h-a>h-b 000" {
		t.Errorf("copy-data sent %v", v)
	}
	users, groups, err := c.UsersGroups(ctx, []uint32{0, 7}, []uint32{10})
	if err != nil || strings.Join(users, ",") != "root," || strings.Join(groups, ",") != "wheel" {
		t.Errorf("UsersGroups = %q %q, %v", users, groups, err)
	}
	file, err := c.Open(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	if v, _ := got.Load(extFsync); v != "h-f" {
		t.Errorf("fsync sent %v", v)
	}
	if s, err := file.StatVFS(); err != nil || s.NameMax != 11 || s.FreeSpace() != 2*5 {
		t.Errorf("fstatvfs = %+v, %v", s, err)
	}
	if err := file.CopyData(ctx, 1, 2, file, 3); err != nil {
		t.Fatal(err)
	}
	if v, _ := got.Load(extCopyData); v != "h-f>h-f 123" {
		t.Errorf("copy-data sent %v", v)
	}
	if err := file.CopyData(ctx, -1, 0, file, 0); err == nil {
		t.Error("negative offset accepted")
	}
	for name, err := range map[string]error{
		"chmod":   file.Chmod(0o600),
		"chown":   file.Chown(1, 2),
		"chtimes": file.Chtimes(when, when),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if v, _ := got.Load("fsetstat h-f"); v != AttrTimes {
		t.Errorf("last fsetstat flags %v", v)
	}
	file.Close()
	if err := file.Sync(); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("Sync after Close = %v", err)
	}
}

// TestHomeDirFallback: Win32-OpenSSH 9.5 announces home-directory and
// answers it with a failure; HomeDir goes on to expand-path, then ".".
func TestHomeDirFallback(t *testing.T) {
	for name, expandOK := range map[string]bool{"expand-path": true, "realpath": false} {
		t.Run(name, func(t *testing.T) {
			c, _, err := startFake(t, 3, []Extension{{extHomeDir, "1"}, {extExpandPath, "1"}}, func(f *fake, r fakeReq) {
				switch r.typ {
				case fxpExtended:
					if ext := r.body.str(); ext == extExpandPath && expandOK {
						f.send(fxpName, r.id, func(b builder) builder { return b.u32(1).str("/C:/Users/me").str("").u32(0) })
						return
					}
					f.status(r.id, StatusFailure)
				case fxpRealpath:
					f.send(fxpName, r.id, func(b builder) builder { return b.u32(1).str("/C:/Users/start").str("").u32(0) })
				default:
					f.status(r.id, StatusOpUnsupported)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			want := "/C:/Users/start"
			if expandOK {
				want = "/C:/Users/me"
			}
			if got, err := c.HomeDir(context.Background()); err != nil || got != want {
				t.Fatalf("HomeDir = %q, %v; want %q", got, err, want)
			}
		})
	}
}
