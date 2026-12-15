package tuitest

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/auth"
	"github.com/ramzes4rules/warren/ssh/hostkey"
	"github.com/ramzes4rules/warren/ssh/keys"
	"github.com/ramzes4rules/warren/ssh/terminal"
	"github.com/ramzes4rules/warren/vt"
)

var update = flag.Bool("update", false, "rewrite the golden screens in testdata")

// waitTimeout bounds every wait for the screen to reach a state.
const waitTimeout = 15 * time.Second

type target struct {
	Name     string `json:"name"`
	Addr     string `json:"addr"`
	User     string `json:"user"`
	Password string `json:"password"`
	// TUI is "unix" for servers with htop, mc, vim, tmux, less and nano,
	// "windows" for Win32-OpenSSH (ConPTY, cmd.exe).
	TUI string `json:"tui"`
}

// tuiTargets returns the stand servers of the given TUI kind.
func tuiTargets(t *testing.T, kind string) []target {
	t.Helper()
	if os.Getenv("WARREN_INTEROP") != "1" {
		t.Skip("set WARREN_INTEROP=1 and start the servers: make interop-up")
	}
	path := os.Getenv("WARREN_INTEROP_TARGETS")
	if path == "" {
		path = filepath.Join("..", "testenv", "targets.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var all, tui []target
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	for _, tg := range all {
		if tg.TUI == kind {
			tui = append(tui, tg)
		}
	}
	if len(tui) == 0 {
		t.Skipf("no %s TUI targets", kind)
	}
	return tui
}

func dial(t *testing.T, tg target) *ssh.Client {
	t.Helper()
	kh, err := hostkey.NewKnownHosts(filepath.Join(t.TempDir(), "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	kh = kh.WithTOFU(func(context.Context, string, keys.PublicKey) (bool, error) { return true, nil })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := ssh.Dial(ctx, tg.Addr, ssh.WithUser(tg.User), ssh.WithHostKeys(kh), ssh.WithAuth(auth.Password(tg.Password)))
	if err != nil {
		t.Fatalf("dial %s: %v", tg.Name, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

var (
	envMu       sync.Mutex
	envAccepted = map[string]bool{}
)

// acceptsLang reports whether LANG sent in an env request reaches the
// remote program. OpenSSH applies it if AcceptEnv allows; Dropbear
// answers the request with success but ignores it, so the answer alone
// proves nothing. Where it does not work, commands get LANG on the
// command line.
func acceptsLang(t *testing.T, tg target, c *ssh.Client) bool {
	envMu.Lock()
	defer envMu.Unlock()
	if ok, known := envAccepted[tg.Name]; known {
		return ok
	}
	var out strings.Builder
	term, err := terminal.Open(context.Background(), c, terminal.WithCommand(`printf '<%s>' "$LANG"`),
		terminal.WithEnv(map[string]string{"LANG": "C.UTF-8"}), terminal.WithStdio(strings.NewReader(""), &out))
	if err != nil {
		t.Fatal(err)
	}
	_ = term.Wait()
	term.Close()
	ok := strings.Contains(out.String(), "<C.UTF-8>")
	envAccepted[tg.Name] = ok
	return ok
}

// screen is a running full-screen program and the emulated screen it
// draws on.
type screen struct {
	t      *testing.T
	term   *terminal.Terminal
	scr    *vt.Screen
	copied chan struct{}
}

func start(t *testing.T, tg target, cmd string, cols, rows int) *screen {
	t.Helper()
	c := dial(t, tg)
	if tg.TUI == "unix" && !acceptsLang(t, tg, c) {
		cmd = "export LANG=C.UTF-8; " + cmd
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	term, err := terminal.Open(ctx, c,
		terminal.WithCommand(cmd),
		terminal.WithSize(terminal.Size{Cols: cols, Rows: rows}),
		terminal.WithEnv(map[string]string{"LANG": "C.UTF-8"}),
	)
	if err != nil {
		t.Fatalf("open %q: %v", cmd, err)
	}
	s := &screen{t: t, term: term, scr: vt.New(cols, rows, vt.WithReplies(term.Stdin())), copied: make(chan struct{})}
	go func() {
		defer close(s.copied)
		_, _ = io.Copy(s.scr, term.Stdout())
	}()
	t.Cleanup(func() {
		term.Close()
		<-s.copied
		s.scr.Close()
	})
	return s
}

func (s *screen) keys(k string) {
	s.t.Helper()
	if _, err := io.WriteString(s.term.Stdin(), k); err != nil {
		s.t.Fatalf("keys %q: %v", k, err)
	}
}

func (s *screen) resize(cols, rows int) {
	s.t.Helper()
	s.scr.Resize(cols, rows)
	if err := s.term.Resize(terminal.Size{Cols: cols, Rows: rows}); err != nil {
		s.t.Fatal(err)
	}
}

func (s *screen) dump() string {
	var b strings.Builder
	for i, l := range s.scr.Lines() {
		b.WriteString(strings.Repeat(" ", 2-len(itoa(i))) + itoa(i) + "|" + l + "\n")
	}
	return b.String()
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

// waitFor waits until cond holds for the screen lines.
func (s *screen) waitFor(what string, cond func(lines []string) bool) {
	s.t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for !cond(s.scr.Lines()) {
		if time.Now().After(deadline) {
			s.t.Fatalf("timeout waiting for %s; screen:\n%s", what, s.dump())
		}
		select {
		case <-s.term.Done():
			// One last look: the program may have drawn and exited.
			<-s.copied
			if cond(s.scr.Lines()) {
				return
			}
			s.t.Fatalf("program exited (%v) waiting for %s; screen:\n%s", s.term.Wait(), what, s.dump())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// exit waits for the program to end and returns its result.
func (s *screen) exit() error {
	s.t.Helper()
	select {
	case <-s.term.Done():
		return s.term.Wait()
	case <-time.After(waitTimeout):
		s.t.Fatalf("program does not exit; screen:\n%s", s.dump())
		return nil
	}
}

func (s *screen) exitOK() {
	s.t.Helper()
	if err := s.exit(); err != nil {
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			s.t.Fatalf("exit status %d; screen:\n%s", ee.Status, s.dump())
		}
		s.t.Fatal(err)
	}
}

// golden compares the whole screen with testdata/name.golden; it waits
// for a match first, since programs draw in several steps.
func (s *screen) golden(name string) {
	s.t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *update {
		time.Sleep(time.Second) // let the program finish drawing
		if err := os.WriteFile(path, []byte(s.scr.Text()+"\n"), 0o644); err != nil {
			s.t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		s.t.Fatal(err)
	}
	s.waitFor("screen "+path, func([]string) bool { return s.scr.Text()+"\n" == string(want) })
}

func line(lines []string, i int) string {
	if i < 0 {
		i += len(lines)
	}
	if i < 0 || i >= len(lines) {
		return ""
	}
	return lines[i]
}

func anyLine(lines []string, f func(string) bool) bool {
	for _, l := range lines {
		if f(l) {
			return true
		}
	}
	return false
}
