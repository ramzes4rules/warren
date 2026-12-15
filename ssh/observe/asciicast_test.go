package observe

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func fakeClock(a *Asciicast, step time.Duration) {
	t := a.start
	a.now = func() time.Time { t = t.Add(step); return t }
}

func lines(t *testing.T, b []byte) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if !json.Valid([]byte(l)) {
			t.Fatalf("invalid JSON line %q", l)
		}
		out = append(out, json.RawMessage(l))
	}
	return out
}

func TestAsciicast(t *testing.T) {
	var buf bytes.Buffer
	start := time.Unix(1700000000, 0)
	a := NewAsciicast(&buf, AsciicastOptions{Timestamp: start, Title: "demo", Env: map[string]string{"TERM": "xterm-256color"}})
	fakeClock(a, 500*time.Millisecond)

	a.Resize(80, 24)            // header size
	a.Output([]byte("hi \xd1")) // "я" split across writes
	a.Output([]byte("\x8f\x1b[0m"))
	a.Input([]byte("secret")) // not recorded by default
	a.Resize(100, 30)
	a.Marker("step")
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a.Output([]byte("late")) // ignored after Close

	got := lines(t, buf.Bytes())
	want := []string{
		`{"version":2,"width":80,"height":24,"timestamp":1700000000,"title":"demo","env":{"TERM":"xterm-256color"}}`,
		`[0.500000,"o","hi "]`,
		`[1.000000,"o","я\u001b[0m"]`,
		`[1.500000,"r","100x30"]`,
		`[2.000000,"m","step"]`,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d lines:\n%s", len(got), buf.String())
	}
	for i := range want {
		var g, w any
		json.Unmarshal(got[i], &g)
		json.Unmarshal([]byte(want[i]), &w)
		gb, _ := json.Marshal(g)
		wb, _ := json.Marshal(w)
		if !bytes.Equal(gb, wb) {
			t.Errorf("line %d = %s, want %s", i, got[i], want[i])
		}
	}
}

func TestAsciicastInputAndPartialFlush(t *testing.T) {
	var buf bytes.Buffer
	a := NewAsciicast(&buf, AsciicastOptions{Width: 10, Height: 5, RecordInput: true})
	fakeClock(a, time.Second)
	a.Input([]byte("ls\r"))
	a.Output([]byte{0xe2, 0x82}) // incomplete "€", flushed by Close
	a.Close()
	got := lines(t, buf.Bytes())
	if len(got) != 3 || !strings.Contains(string(got[0]), `"width":10`) ||
		!strings.Contains(string(got[1]), `"i","ls\r"`) || !strings.Contains(string(got[2]), `"o","�`) {
		t.Errorf("recording:\n%s", buf.String())
	}
}

func TestAsciicastEmpty(t *testing.T) {
	var buf bytes.Buffer
	NewAsciicast(&buf, AsciicastOptions{Width: 1, Height: 1}).Close()
	if got := lines(t, buf.Bytes()); len(got) != 1 {
		t.Errorf("empty recording: %s", buf.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestAsciicastWriteError(t *testing.T) {
	a := NewAsciicast(failWriter{}, AsciicastOptions{})
	a.Output([]byte("x"))
	if a.Err() == nil || !strings.Contains(a.Close().Error(), "disk full") {
		t.Errorf("err = %v", a.Err())
	}
}

func TestIncompleteTail(t *testing.T) {
	for in, want := range map[string]int{
		"": 0, "abc": 0, "я": 0, "\xd1": 1, "a\xe2\x82": 2, "\xf0\x9f\x8e": 3,
		"🎨": 0, "\x80\x80\x80": 0,
	} {
		if got := incompleteTail([]byte(in)); got != want {
			t.Errorf("incompleteTail(%q) = %d, want %d", in, got, want)
		}
	}
}
