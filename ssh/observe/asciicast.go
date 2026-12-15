package observe

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

// AsciicastOptions configures a session recording.
type AsciicastOptions struct {
	// Width and Height go into the header. If zero, the first Resize call
	// (ssh/terminal makes one with the initial size) provides them.
	Width, Height int
	Title         string
	// Env goes into the header, typically TERM and SHELL.
	Env map[string]string
	// Timestamp is the recording start (default: now).
	Timestamp time.Time
	// RecordInput records key presses as "i" events. Off by default:
	// input includes whatever the user types at password prompts.
	RecordInput bool
}

// Asciicast writes a terminal session in asciicast v2 format
// (https://docs.asciinema.org/manual/asciicast/v2/), playable with
// asciinema. It implements terminal.Recorder. Methods are safe for
// concurrent use; write errors are kept and returned by Err and Close.
type Asciicast struct {
	mu      sync.Mutex
	w       io.Writer
	o       AsciicastOptions
	start   time.Time
	now     func() time.Time
	started bool // header written
	out, in []byte
	err     error
	closed  bool
}

// NewAsciicast starts a recording to w.
func NewAsciicast(w io.Writer, o AsciicastOptions) *Asciicast {
	a := &Asciicast{w: w, o: o, now: time.Now}
	a.start = o.Timestamp
	if a.start.IsZero() {
		a.start = a.now()
	}
	return a
}

// Output records bytes written to the terminal.
func (a *Asciicast) Output(p []byte) { a.data("o", &a.out, p) }

// Input records key presses if RecordInput is set.
func (a *Asciicast) Input(p []byte) {
	if a.o.RecordInput {
		a.data("i", &a.in, p)
	}
}

// Resize records a terminal size change.
func (a *Asciicast) Resize(cols, rows int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started && a.o.Width == 0 && a.o.Height == 0 {
		a.o.Width, a.o.Height = cols, rows
		a.header()
		return
	}
	a.event("r", strconv.Itoa(cols)+"x"+strconv.Itoa(rows))
}

// Marker adds a marker (asciicast "m" event), e.g. to label a step.
func (a *Asciicast) Marker(label string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.event("m", label)
}

// Err returns the first write error.
func (a *Asciicast) Err() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

// Close writes out incomplete UTF-8 kept back from the last events and
// returns the first write error. It does not close the writer.
func (a *Asciicast) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closed {
		a.flushPartial("o", &a.out)
		a.flushPartial("i", &a.in)
		if !a.started {
			a.header()
		}
		a.closed = true
	}
	return a.err
}

// data records p, holding back a UTF-8 sequence split at its end: events
// are JSON strings and a split character would turn into two U+FFFD.
func (a *Asciicast) data(code string, held *[]byte, p []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	buf := append(*held, p...)
	cut := len(buf) - incompleteTail(buf)
	*held = append([]byte(nil), buf[cut:]...)
	if cut > 0 {
		a.event(code, string(buf[:cut]))
	}
}

func (a *Asciicast) flushPartial(code string, held *[]byte) {
	if len(*held) > 0 {
		a.event(code, string(*held))
		*held = nil
	}
}

// incompleteTail returns the length of an unfinished UTF-8 sequence at the
// end of b (0 if none).
func incompleteTail(b []byte) int {
	for i := 1; i <= utf8.UTFMax-1 && i <= len(b); i++ {
		c := b[len(b)-i]
		if c < 0x80 {
			return 0 // ASCII: nothing pending
		}
		if c >= 0xc0 { // a lead byte: is its sequence complete?
			need := 2
			switch {
			case c >= 0xf0:
				need = 4
			case c >= 0xe0:
				need = 3
			}
			if i < need {
				return i
			}
			return 0
		}
	}
	return 0
}

func (a *Asciicast) header() {
	a.started = true
	h := struct {
		Version   int               `json:"version"`
		Width     int               `json:"width"`
		Height    int               `json:"height"`
		Timestamp int64             `json:"timestamp"`
		Title     string            `json:"title,omitempty"`
		Env       map[string]string `json:"env,omitempty"`
	}{2, a.o.Width, a.o.Height, a.start.Unix(), a.o.Title, a.o.Env}
	a.line(h)
}

func (a *Asciicast) event(code, data string) {
	if !a.started {
		a.header()
	}
	t := a.now().Sub(a.start).Seconds()
	if t < 0 {
		t = 0
	}
	a.line([]any{json.Number(strconv.FormatFloat(t, 'f', 6, 64)), code, data})
}

func (a *Asciicast) line(v any) {
	if a.err != nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		a.err = fmt.Errorf("asciicast: %w", err)
		return
	}
	if _, err := a.w.Write(append(b, '\n')); err != nil {
		a.err = errors.Join(errors.New("asciicast: write failed"), err)
	}
}
