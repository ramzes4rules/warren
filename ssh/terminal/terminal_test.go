package terminal

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ramzes4rules/warren/internal/testserver"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/algo"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/observe"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func dial(t *testing.T, cfg testserver.Config) (*testserver.Server, *ssh.Client) {
	t.Helper()
	cfg.Password = "pw"
	s := testserver.Start(t, cfg)
	profile := algo.Modern()
	if fips140.Enabled() {
		profile = algo.FIPS()
	}
	c, err := ssh.Dial(ctxT(t), s.Addr, ssh.WithUser("alice"), ssh.WithAuth(auth.Password("pw")), ssh.WithAlgorithms(profile),
		ssh.WithHostKeys(hostkey.Pinned(s.HostKey.Fingerprint())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return s, c
}

// fixedEnv isolates the tests from the developer's environment.
func fixedEnv(vars ...string) Option {
	return func(o *options) {
		m := map[string]string{}
		for _, kv := range vars {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = v
		}
		o.getenv = func(k string) string { return m[k] }
		o.environ = func() []string { return vars }
	}
}

func TestPTYRequestAndEnv(t *testing.T) {
	s, c := dial(t, testserver.Config{AcceptEnv: []string{"LANG", "LC_*"}})
	term, err := Open(ctxT(t), c,
		fixedEnv("LANG=ru_RU.UTF-8", "LC_TIME=de_DE.ISO-8859-1", "LC_CTYPE=en_US.utf8"),
		WithTerm("tmux-256color"),
		WithSize(Size{Cols: 132, Rows: 43, WidthPx: 1188, HeightPx: 774}),
		WithEnv(map[string]string{"LC_PAPER": "C.UTF-8"}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()

	p, ok := s.PTY()
	if !ok {
		t.Fatal("no pty-req")
	}
	if p.Term != "tmux-256color" || p.Cols != 132 || p.Rows != 43 || p.WidthPx != 1188 || p.HeightPx != 774 {
		t.Errorf("pty = %+v", p)
	}
	for op, want := range map[Opcode]uint32{IUTF8: 1, VERASE: 127, ECHO: 1, ICANON: 1, ISIG: 1, CS8: 1, TTY_OP_OSPEED: 38400} {
		if p.Modes[uint8(op)] != want {
			t.Errorf("mode %d = %d, want %d", op, p.Modes[uint8(op)], want)
		}
	}
	// COLORTERM is not in AcceptEnv; the non-UTF-8 LC_TIME is not sent.
	if got := term.RejectedEnv(); !slices.Equal(got, []string{"COLORTERM"}) {
		t.Errorf("rejected = %v", got)
	}
}

func TestDefaultEnv(t *testing.T) {
	env := defaultEnv(func(string) string { return "" }, func() []string { return []string{"LANG=C", "LC_ALL=POSIX"} })
	if env["LANG"] != "C.UTF-8" || env["COLORTERM"] != "truecolor" || len(env) != 2 {
		t.Errorf("env = %v", env)
	}
	env = defaultEnv(func(k string) string {
		if k == "COLORTERM" {
			return "24bit"
		}
		return ""
	}, func() []string { return []string{"LC_ALL=en_GB.UTF-8"} })
	if env["LC_ALL"] != "en_GB.UTF-8" || env["LANG"] != "" || env["COLORTERM"] != "24bit" {
		t.Errorf("env = %v", env)
	}
}

func TestModesEncode(t *testing.T) {
	got := Modes{IUTF8: 1, VINTR: 3, 200: 5}.encode()
	want := []byte{1, 0, 0, 0, 3, 42, 0, 0, 0, 1, 0}
	if !bytes.Equal(got, want) {
		t.Errorf("encode = %v, want %v", got, want)
	}
	m := DefaultModes()
	c := m.Clone()
	c[ECHO] = 0
	if m[ECHO] != 1 {
		t.Error("Clone shares the map")
	}
}

// Every byte value and typical TUI sequences (alternate screen, SGR mouse,
// bracketed paste, OSC 52, truecolor, UTF-8) must pass unchanged both
// ways: the library must not interpret or line-buffer the stream.
func TestTransparentStream(t *testing.T) {
	_, c := dial(t, testserver.Config{})
	term, err := Open(ctxT(t), c, fixedEnv())
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()

	var payload []byte
	for i := range 256 {
		payload = append(payload, byte(i))
	}
	payload = append(payload, "\x1b[?1049h\x1b[?1006h\x1b[<0;10;5M\x1b[200~paste\x1b[201~"+
		"\x1b]52;c;aGVsbG8=\x07\x1b[38;2;255;100;0mцвет 🎨\x1b[0m\r\n\x1b[?1049l"...)

	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(term.Stdout(), int64(len(payload))))
		got <- b
	}()
	// Byte by byte first, to catch any buffering until newline.
	in := term.Stdin()
	for _, b := range payload[:16] {
		if _, err := in.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := in.Write(payload[16:]); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-got:
		if !bytes.Equal(b, payload) {
			t.Fatalf("stream changed:\n got %q\nwant %q", b, payload)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
	in.Close() // EOF ends cat
	if err := term.Wait(); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	if _, err := in.Write([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Errorf("write after end = %v", err)
	}
	if err := term.Resize(Size{Cols: 1, Rows: 1}); !errors.Is(err, ErrClosed) {
		t.Errorf("resize after end = %v", err)
	}
}

func TestResizeCoalesced(t *testing.T) {
	s, c := dial(t, testserver.Config{})
	term, err := Open(ctxT(t), c, fixedEnv())
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()
	go io.Copy(io.Discard, term.Stdout())

	if err := term.Resize(Size{Cols: 0, Rows: 10}); err == nil {
		t.Error("invalid size accepted")
	}
	// A window edge drag: 40 sizes in quick succession.
	for i := range 40 {
		if err := term.Resize(Size{Cols: 100 + i, Rows: 30}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	final := testserver.WindowChange{Cols: 139, Rows: 30}
	deadline := time.Now().Add(5 * time.Second)
	var wc []testserver.WindowChange
	for time.Now().Before(deadline) {
		wc = s.WindowChanges()
		if len(wc) > 0 && wc[len(wc)-1] == final {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(wc) == 0 || wc[len(wc)-1] != final {
		t.Fatalf("window changes = %v", wc)
	}
	// ~40 ms of calls at one per 50 ms: a handful of requests, not 40.
	if len(wc) > 5 {
		t.Errorf("%d window-change requests for one drag", len(wc))
	}
	// Setting the size already sent sends nothing.
	n := len(wc)
	term.Resize(Size{Cols: 139, Rows: 30})
	time.Sleep(3 * resizeInterval)
	if len(s.WindowChanges()) != n {
		t.Error("unchanged size was sent")
	}
}

func TestCommandExitStatus(t *testing.T) {
	_, c := dial(t, testserver.Config{})
	var out bytes.Buffer
	term, err := Open(ctxT(t), c, fixedEnv(), WithCommand("exit 3"), WithStdio(strings.NewReader(""), &out))
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()
	if term.Stdin() != nil || term.Stdout() != nil {
		t.Error("pipes with WithStdio")
	}
	var ee *ssh.ExitError
	if err := term.Wait(); !errors.As(err, &ee) || ee.Status != 3 {
		t.Fatalf("Wait = %v", err)
	}
	<-term.Done()
}

// Close must not hang when nobody reads the output.
func TestCloseUnread(t *testing.T) {
	_, c := dial(t, testserver.Config{})
	term, err := Open(ctxT(t), c, fixedEnv())
	if err != nil {
		t.Fatal(err)
	}
	go term.Stdin().Write(bytes.Repeat([]byte("x"), 1<<20))
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() { term.Close(); term.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close hangs")
	}
}

func TestOpenErrors(t *testing.T) {
	_, c := dial(t, testserver.Config{})
	if _, err := Open(ctxT(t), c, WithSize(Size{Cols: -1, Rows: 2})); err == nil {
		t.Error("negative size accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, c); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled Open = %v", err)
	}
}

type memRecorder struct {
	mu      sync.Mutex
	out, in bytes.Buffer
	sizes   []string
}

func (m *memRecorder) Output(p []byte) { m.mu.Lock(); m.out.Write(p); m.mu.Unlock() }
func (m *memRecorder) Input(p []byte)  { m.mu.Lock(); m.in.Write(p); m.mu.Unlock() }
func (m *memRecorder) Resize(c, r int) {
	m.mu.Lock()
	m.sizes = append(m.sizes, strconv.Itoa(c)+"x"+strconv.Itoa(r))
	m.mu.Unlock()
}

func TestRecorder(t *testing.T) {
	s, c := dial(t, testserver.Config{})
	rec := &memRecorder{}
	term, err := Open(ctxT(t), c, fixedEnv(), WithRecorder(rec))
	if err != nil {
		t.Fatal(err)
	}
	defer term.Close()
	term.Stdin().Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(term.Stdout(), buf); err != nil {
		t.Fatal(err)
	}
	term.Resize(Size{Cols: 100, Rows: 40})
	for len(s.WindowChanges()) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	for {
		rec.mu.Lock()
		n := len(rec.sizes)
		rec.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	term.Stdin().Close()
	if err := term.Wait(); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.out.String() != "hello" || rec.in.String() != "hello" {
		t.Errorf("recorded out %q in %q", rec.out.String(), rec.in.String())
	}
	if !slices.Equal(rec.sizes, []string{"80x24", "100x40"}) {
		t.Errorf("sizes = %v", rec.sizes)
	}
}

var _ Recorder = (*observe.Asciicast)(nil)
