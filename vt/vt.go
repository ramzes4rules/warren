// Package vt is a headless VT terminal emulator: it keeps the screen that
// a stream of terminal output would draw, without displaying it. Use it
// for previews and thumbnails of sessions, for rendering recordings and
// for tests of full-screen programs.
//
// It is a separate module so that the main module does not pull in the
// emulator's dependencies. The emulation itself is
// charm.land/cvt (Apache-2.0); this package wraps it in a small,
// stable API.
package vt

import (
	"image/color"
	"io"
	"strings"
	"sync"

	cvt "charm.land/cvt"
	uv "github.com/charmbracelet/ultraviolet"
)

// Screen is an emulated terminal screen. It is safe for concurrent use.
type Screen struct {
	mu      sync.Mutex
	e       *cvt.Emulator
	replies io.Writer
	drained chan struct{}
}

// Option configures New.
type Option func(*Screen)

// WithReplies sends the emulator's answers to terminal queries (device
// attributes, cursor position reports) to w, normally the session's
// input. Programs such as vim and tmux ask and wait for the answer.
// Without it the answers are discarded.
func WithReplies(w io.Writer) Option { return func(s *Screen) { s.replies = w } }

// New returns a blank screen of the given size.
func New(cols, rows int, opts ...Option) *Screen {
	s := &Screen{e: cvt.NewEmulator(cols, rows), replies: io.Discard, drained: make(chan struct{})}
	for _, o := range opts {
		o(s)
	}
	// The emulator writes answers into a synchronous pipe: it must be
	// read or Write blocks.
	go func() {
		defer close(s.drained)
		_, _ = io.Copy(s.replies, s.e)
	}()
	return s
}

// Write feeds terminal output to the emulator.
func (s *Screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.e.Write(p)
}

// Resize changes the screen size, as a terminal window resize would.
func (s *Screen) Resize(cols, rows int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.e.Resize(cols, rows)
}

// Size returns the screen size.
func (s *Screen) Size() (cols, rows int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.e.Width(), s.e.Height()
}

// Lines returns the visible text, one string per row, trailing blanks
// removed. Wide characters appear once.
func (s *Screen) Lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, h := s.e.Width(), s.e.Height()
	lines := make([]string, h)
	var b strings.Builder
	for y := range h {
		b.Reset()
		for x := 0; x < w; x++ {
			c := s.e.CellAt(x, y)
			switch {
			case c == nil || c.Content == "":
				b.WriteByte(' ')
			default:
				b.WriteString(c.Content)
				if c.Width > 1 {
					x += c.Width - 1
				}
			}
		}
		lines[y] = strings.TrimRight(b.String(), " ")
	}
	return lines
}

// Text returns Lines joined with newlines, trailing empty rows removed.
func (s *Screen) Text() string {
	return strings.TrimRight(strings.Join(s.Lines(), "\n"), "\n")
}

// Cursor returns the cursor position (0-based) and whether it is visible.
func (s *Screen) Cursor() (x, y int, visible bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.e.CursorPosition()
	return p.X, p.Y, !s.e.CursorHidden()
}

// AltScreen reports whether the alternate screen (used by full-screen
// programs) is active.
func (s *Screen) AltScreen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.e.IsAltScreen()
}

// Cell is one character cell.
type Cell struct {
	Content                                                string // a grapheme cluster, "" for an empty cell
	Width                                                  int    // 2 for wide characters, 0 for the cell a wide one covers
	Fg, Bg                                                 color.Color
	Bold, Faint, Italic, Underline, Reverse, Strikethrough bool
}

// Cell returns the cell at x, y (0-based); a blank cell outside the screen.
func (s *Screen) Cell(x, y int) Cell {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.e.CellAt(x, y)
	if c == nil {
		return Cell{Width: 1}
	}
	a := c.Style.Attrs
	return Cell{
		Content: c.Content, Width: c.Width,
		Fg: c.Style.Fg, Bg: c.Style.Bg,
		Bold: a&uv.AttrBold != 0, Faint: a&uv.AttrFaint != 0, Italic: a&uv.AttrItalic != 0,
		Underline: c.Style.Underline != 0, Reverse: a&uv.AttrReverse != 0,
		Strikethrough: a&uv.AttrStrikethrough != 0,
	}
}

// Close stops the screen. Writes after Close fail.
func (s *Screen) Close() error {
	s.mu.Lock()
	err := s.e.Close()
	s.mu.Unlock()
	<-s.drained
	return err
}
