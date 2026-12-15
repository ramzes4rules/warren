package ssh

import (
	"errors"
	"net"
	"testing"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

// fakeNewChannel records how the router decided.
type fakeNewChannel struct {
	kind     string
	extra    []byte
	rejected xssh.RejectionReason
}

func (f *fakeNewChannel) Accept() (xssh.Channel, <-chan *xssh.Request, error) {
	return nil, nil, errors.New("not in this test")
}
func (f *fakeNewChannel) Reject(r xssh.RejectionReason, _ string) error { f.rejected = r; return nil }
func (f *fakeNewChannel) ChannelType() string                           { return f.kind }
func (f *fakeNewChannel) ExtraData() []byte                             { return f.extra }

func forwardedTCP(host string, port uint32) *fakeNewChannel {
	return &fakeNewChannel{kind: "forwarded-tcpip", extra: xssh.Marshal(struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}{host, port, "10.0.0.1", 5555})}
}

// TestRouteBeforeListenReply: a connection that arrives before the reply
// to its listen request waits for it instead of being refused.
func TestRouteBeforeListenReply(t *testing.T) {
	c := &Client{done: make(chan struct{})}
	f := &c.fwd
	newL := func(host string, port uint32) *remoteListener {
		return &remoteListener{c: c, network: "tcp", host: host, port: port,
			queue: make(chan accepted, 1), done: make(chan struct{})}
	}

	f.inflight = 2
	early := forwardedTCP("localhost", 4000)
	stray := forwardedTCP("localhost", 4999)
	f.route(c, early)
	f.route(c, stray)
	if len(f.limbo) != 2 || early.rejected != 0 || stray.rejected != 0 {
		t.Fatalf("limbo = %d, rejected %v %v", len(f.limbo), early.rejected, stray.rejected)
	}

	l := newL("localhost", 4000)
	f.settle(c, l, true) // one request still in flight: the stray waits
	if len(l.queue) != 1 || len(f.limbo) != 1 || stray.rejected != 0 {
		t.Fatalf("after first reply: queued %d, limbo %d", len(l.queue), len(f.limbo))
	}
	a := <-l.queue
	if ra := a.raddr.(*net.TCPAddr); ra.Port != 5555 || ra.IP.String() != "10.0.0.1" {
		t.Errorf("origin = %v", a.raddr)
	}
	f.settle(c, nil, false) // the other request failed: the stray is refused
	if stray.rejected != xssh.Prohibited || len(f.limbo) != 0 || f.inflight != 0 {
		t.Fatalf("stray rejected = %v, limbo %d", stray.rejected, len(f.limbo))
	}

	// Matching: exact address first, then the only listener on the port.
	other := newL("127.0.0.1", 4000) // same port, different address
	f.list = append(f.list, other)
	byAddr := forwardedTCP("127.0.0.1", 4000)
	f.route(c, byAddr)
	if len(other.queue) != 1 {
		t.Fatal("exact address match failed")
	}
	ambiguous := forwardedTCP("::1", 4000)
	f.route(c, ambiguous)
	if ambiguous.rejected != xssh.Prohibited {
		t.Fatal("two listeners on the port: want a refusal")
	}
	single := forwardedTCP("0.0.0.0", 4000)
	f.list = []*remoteListener{l}
	f.route(c, single)
	if len(l.queue) != 1 {
		t.Fatal("port-only match failed")
	}

	// Full queue and malformed payloads are refused.
	full := forwardedTCP("localhost", 4000)
	f.route(c, full)
	if full.rejected != xssh.ResourceShortage {
		t.Fatalf("full backlog: %v", full.rejected)
	}
	for _, kind := range []string{"forwarded-tcpip", "forwarded-streamlocal@openssh.com"} {
		bad := &fakeNewChannel{kind: kind, extra: []byte{1}}
		f.route(c, bad)
		if bad.rejected != xssh.ConnectionFailed {
			t.Errorf("%s malformed: %v", kind, bad.rejected)
		}
	}
	unix := &fakeNewChannel{kind: "forwarded-streamlocal@openssh.com", extra: xssh.Marshal(struct {
		Path, Reserved string
	}{"/nope", ""})}
	f.route(c, unix)
	if unix.rejected != xssh.Prohibited {
		t.Errorf("unknown socket: %v", unix.rejected)
	}
}

func TestChannelOpenErrorText(t *testing.T) {
	for r, want := range map[ChannelRejection]string{
		Prohibited: "administratively prohibited", ConnectionFailed: "connect failed",
		UnknownChannelType: "unknown channel type", ResourceShortage: "resource shortage", 9: "reason 9",
	} {
		if r.String() != want {
			t.Errorf("%d: %q", r, r.String())
		}
	}
	e := &ChannelOpenError{Reason: Prohibited}
	if e.Error() != "ssh: channel open refused: administratively prohibited" {
		t.Errorf("Error() = %q", e.Error())
	}
	if openError(&xssh.OpenChannelError{Reason: xssh.ConnectionFailed, Message: "no"}).(*ChannelOpenError).Reason != ConnectionFailed {
		t.Error("openError")
	}
	if tcpAddr("example.com", 22).String() != "example.com:22" || tcpAddr("", 1).(*net.TCPAddr).Port != 1 {
		t.Error("tcpAddr")
	}
}
