package terminal

import (
	"sync"
	"time"
)

// resizeInterval is the minimum gap between window-change requests.
// Dragging a window edge produces dozens of size events per second;
// every window-change makes full-screen programs redraw everything.
const resizeInterval = 50 * time.Millisecond

// resizer coalesces size changes: the first change after a quiet period
// goes out at once, later ones at most every resizeInterval, always with
// the latest size.
type resizer struct {
	send func(Size)

	mu       sync.Mutex
	sent     Size // last size sent (or the initial size)
	want     Size
	lastSend time.Time
	timer    *time.Timer
	stopped  bool
}

func newResizer(initial Size, send func(Size)) *resizer {
	return &resizer{send: send, sent: initial, want: initial}
}

func (r *resizer) set(s Size) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	r.want = s
	if r.timer != nil {
		return // a send is already scheduled and will pick up s
	}
	wait := resizeInterval - time.Since(r.lastSend)
	if wait < 0 {
		wait = 0
	}
	r.timer = time.AfterFunc(wait, r.flush)
}

func (r *resizer) flush() {
	r.mu.Lock()
	r.timer = nil
	if r.stopped || r.want == r.sent {
		r.mu.Unlock()
		return
	}
	s := r.want
	r.sent = s
	r.lastSend = time.Now()
	r.mu.Unlock()
	r.send(s)
}

func (r *resizer) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
}
