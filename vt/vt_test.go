package vt

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestText(t *testing.T) {
	s := New(20, 5)
	defer s.Close()
	s.Write([]byte("hello\r\nмир 世界!\r\n\x1b[1;31mred\x1b[0m"))
	want := "hello\nмир 世界!\nred"
	if got := s.Text(); got != want {
		t.Fatalf("Text = %q, want %q", got, want)
	}
	if c := s.Cell(4, 1); c.Content != "世" || c.Width != 2 {
		t.Errorf("wide cell = %+v", c)
	}
	if c := s.Cell(0, 2); !c.Bold || c.Fg == nil {
		t.Errorf("styled cell = %+v", c)
	}
	if x, y, vis := s.Cursor(); x != 3 || y != 2 || !vis {
		t.Errorf("cursor = %d,%d %v", x, y, vis)
	}
}

// Sequences full-screen programs depend on.
func TestTUISequences(t *testing.T) {
	s := New(10, 4)
	defer s.Close()
	// Alternate screen, absolute positioning, DEC line drawing, hidden cursor.
	s.Write([]byte("main\x1b[?1049h\x1b[?25l\x1b[2J\x1b[1;1H\x1b(0lqqk\x1b(B\x1b[4;3HX"))
	if !s.AltScreen() {
		t.Error("alternate screen not active")
	}
	lines := s.Lines()
	if lines[0] != "┌──┐" || lines[3] != "  X" {
		t.Errorf("lines = %q", lines)
	}
	if _, _, vis := s.Cursor(); vis {
		t.Error("cursor visible")
	}
	// Scroll region: a line feed at the region bottom scrolls rows 2-3 only.
	s.Write([]byte("\x1b[2;3r\x1b[2;1Ha\x1b[3;1Hb\n"))
	if l := s.Lines(); l[0] != "┌──┐" || l[1] != "b" || l[2] != "" || l[3] != "  X" {
		t.Errorf("after scroll = %q", l)
	}
	// Leaving the alternate screen restores the main one.
	s.Write([]byte("\x1b[r\x1b[?1049l"))
	if s.AltScreen() || s.Lines()[0] != "main" {
		t.Errorf("main screen = %q", s.Lines())
	}
}

func TestResize(t *testing.T) {
	s := New(10, 3)
	defer s.Close()
	s.Resize(30, 8)
	if c, r := s.Size(); c != 30 || r != 8 {
		t.Errorf("size = %dx%d", c, r)
	}
	s.Write([]byte(strings.Repeat("x", 25)))
	if got := s.Lines()[0]; len(got) != 25 {
		t.Errorf("line = %q", got)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Answers to queries reach the replies writer; without one, queries must
// not block the emulator.
func TestReplies(t *testing.T) {
	var out syncBuf
	s := New(10, 3, WithReplies(&out))
	s.Write([]byte("\x1b[2;5H\x1b[6n")) // cursor position report
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "\x1b[2;5R") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "\x1b[2;5R") {
		t.Errorf("reply = %q", out.String())
	}
	s.Close()

	quiet := New(10, 3)
	defer quiet.Close()
	for range 100 {
		quiet.Write([]byte("\x1b[c\x1b[6n"))
	}
}
