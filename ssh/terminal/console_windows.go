//go:build windows

package terminal

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	utf8CodePage = 65001
	// sizePoll backs up WINDOW_BUFFER_SIZE_EVENT, which Windows Terminal
	// does not send for every window resize.
	sizePoll  = 250 * time.Millisecond
	inputWait = 100 // ms between cancellation checks while reading
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procPeekConsoleInputW = kernel32.NewProc("PeekConsoleInputW")
	procReadConsoleInputW = kernel32.NewProc("ReadConsoleInputW")
)

// makeRaw puts the console into VT mode: key presses (arrows, function
// keys, mouse when the remote program asks for it) arrive as VT
// sequences, output escape sequences are interpreted, and both code pages
// are UTF-8. Everything is restored by the returned function.
func makeRaw(in, out *os.File) (func() error, error) {
	hin, hout := windows.Handle(in.Fd()), windows.Handle(out.Fd())
	var inMode, outMode uint32
	if err := windows.GetConsoleMode(hin, &inMode); err != nil {
		return nil, err
	}
	if err := windows.GetConsoleMode(hout, &outMode); err != nil {
		return nil, err
	}
	inCP, _ := windows.GetConsoleCP()
	outCP, _ := windows.GetConsoleOutputCP()

	restore := func() error {
		err := windows.SetConsoleMode(hin, inMode)
		if err2 := windows.SetConsoleMode(hout, outMode); err == nil {
			err = err2
		}
		if inCP != 0 {
			_ = windows.SetConsoleCP(inCP)
		}
		if outCP != 0 {
			_ = windows.SetConsoleOutputCP(outCP)
		}
		return err
	}
	raw := inMode&^(windows.ENABLE_ECHO_INPUT|windows.ENABLE_PROCESSED_INPUT|windows.ENABLE_LINE_INPUT) |
		windows.ENABLE_VIRTUAL_TERMINAL_INPUT | windows.ENABLE_WINDOW_INPUT
	if err := windows.SetConsoleMode(hin, raw); err != nil {
		return nil, err
	}
	vt := outMode | windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.DISABLE_NEWLINE_AUTO_RETURN
	if err := windows.SetConsoleMode(hout, vt); err != nil {
		_ = restore()
		return nil, err // Windows older than 10 1809: no VT support
	}
	_ = windows.SetConsoleCP(utf8CodePage)
	_ = windows.SetConsoleOutputCP(utf8CodePage)
	var once sync.Once
	return func() (err error) {
		once.Do(func() { err = restore() })
		return err
	}, nil
}

func consoleSize(out *os.File) (Size, error) {
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(out.Fd()), &info); err != nil {
		return Size{}, err
	}
	s := Size{
		Cols: int(info.Window.Right) - int(info.Window.Left) + 1,
		Rows: int(info.Window.Bottom) - int(info.Window.Top) + 1,
	}
	if !s.valid() {
		return Size{}, windows.ERROR_INVALID_DATA
	}
	return s, nil
}

// watchSize calls f on console buffer size events and on a timer.
func watchSize(ctx context.Context, events <-chan struct{}, f func()) {
	t := time.NewTicker(sizePoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
			f()
		case <-t.C:
			f()
		}
	}
}

// onTerminate handles closing the console window, logoff and shutdown,
// which Go delivers as SIGTERM.
func onTerminate(f func(os.Signal)) (stop func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case sig := <-c:
			f(sig)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(c)
		close(done)
	}
}

// inputRecord is INPUT_RECORD: EventType, padding, then the event union
// (KEY_EVENT_RECORD is the largest member, 16 bytes).
type inputRecord struct {
	eventType uint16
	_         uint16
	event     [16]byte
}

// isText reports a key-down record that carries a character. In VT input
// mode every key press, including arrows and function keys, arrives as
// such records holding the VT sequence.
func (r *inputRecord) isText() bool {
	return r.eventType == windows.KEY_EVENT &&
		binary.LittleEndian.Uint32(r.event[0:4]) != 0 && // bKeyDown
		binary.LittleEndian.Uint16(r.event[10:12]) != 0 // uChar
}

type windowsReader struct {
	h         windows.Handle
	cancelled atomic.Bool
	sizes     chan struct{}

	pending []byte // UTF-8 not yet returned
	high    uint16 // a high surrogate waiting for its pair
}

func newConsoleReader(in *os.File) (consoleReader, error) {
	return &windowsReader{h: windows.Handle(in.Fd()), sizes: make(chan struct{}, 1)}, nil
}

// Read waits for input with a timeout so that cancel takes effect, and
// consumes non-text records (focus, menu, mouse, key-up, buffer size)
// itself: ReadFile would block on a buffer holding only those.
func (r *windowsReader) Read(p []byte) (int, error) {
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		return n, nil
	}
	var recs [64]inputRecord
	for {
		if r.cancelled.Load() {
			return 0, io.EOF
		}
		ev, err := windows.WaitForSingleObject(r.h, inputWait)
		if err != nil {
			return 0, err
		}
		if ev != windows.WAIT_OBJECT_0 {
			continue
		}
		var n uint32
		if err := consoleInput(procPeekConsoleInputW, r.h, recs[:], &n); err != nil {
			return 0, err
		}
		text := false
		for i := range recs[:n] {
			if recs[i].isText() {
				text = true
				break
			}
		}
		if text {
			// ReadConsoleW, not ReadFile: ReadFile with the UTF-8 code
			// page loses non-ASCII input on many Windows versions.
			var buf [256]uint16
			var got uint32
			if err := windows.ReadConsole(r.h, &buf[0], uint32(len(buf)), &got, nil); err != nil {
				return 0, err
			}
			units := buf[:got]
			if r.high != 0 {
				units = append([]uint16{r.high}, units...)
				r.high = 0
			}
			if l := len(units); l > 0 && utf16.IsSurrogate(rune(units[l-1])) && units[l-1] < 0xdc00 {
				r.high = units[l-1]
				units = units[:l-1]
			}
			r.pending = append(r.pending[:0], string(utf16.Decode(units))...)
			if len(r.pending) == 0 {
				continue
			}
			n := copy(p, r.pending)
			r.pending = r.pending[n:]
			return n, nil
		}
		// Only non-text records: drop them, noting size changes.
		if err := consoleInput(procReadConsoleInputW, r.h, recs[:n], &n); err != nil {
			return 0, err
		}
		for i := range recs[:n] {
			if recs[i].eventType == windows.WINDOW_BUFFER_SIZE_EVENT {
				select {
				case r.sizes <- struct{}{}:
				default:
				}
			}
		}
	}
}

func consoleInput(proc *windows.LazyProc, h windows.Handle, recs []inputRecord, n *uint32) error {
	if len(recs) == 0 {
		*n = 0
		return nil
	}
	ok, _, err := proc.Call(uintptr(h), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(n)))
	if ok == 0 {
		return err
	}
	return nil
}

func (r *windowsReader) cancel() { r.cancelled.Store(true) }

func (r *windowsReader) resized() <-chan struct{} { return r.sizes }
