package testserver

import (
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
)

// serverForwards implements the server side of remote forwarding for one
// connection: tcpip-forward and streamlocal-forward@openssh.com with their
// cancel requests.
type serverForwards struct {
	conn *xssh.ServerConn
	s    *Server

	mu        sync.Mutex
	listeners map[string]net.Listener // "tcp host:port" or "unix path"
	conns     map[net.Conn]struct{}
	closed    bool
	wg        sync.WaitGroup
}

// request handles a forwarding global request; it reports whether r was one.
func (f *serverForwards) request(r *xssh.Request) bool {
	switch r.Type {
	case "tcpip-forward", "cancel-tcpip-forward":
		var m struct {
			Host string
			Port uint32
		}
		if xssh.Unmarshal(r.Payload, &m) != nil {
			r.Reply(false, nil)
			return true
		}
		key := "tcp " + net.JoinHostPort(m.Host, strconv.Itoa(int(m.Port)))
		if r.Type == "cancel-tcpip-forward" {
			r.Reply(f.cancel(key), nil)
			return true
		}
		time.Sleep(f.s.cfg.ForwardReplyDelay)
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(m.Port))))
		if err != nil {
			r.Reply(false, nil)
			return true
		}
		port := uint32(l.Addr().(*net.TCPAddr).Port)
		if m.Port == 0 {
			key = "tcp " + net.JoinHostPort(m.Host, strconv.Itoa(int(port)))
		}
		reported := m.Host
		if f.s.cfg.ReportBoundAddr {
			reported = "127.0.0.1"
		}
		f.add(key, l, func(c net.Conn) (string, []byte) {
			ra := c.RemoteAddr().(*net.TCPAddr)
			return "forwarded-tcpip", xssh.Marshal(struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}{reported, port, ra.IP.String(), uint32(ra.Port)})
		})
		var reply []byte
		if m.Port == 0 {
			reply = xssh.Marshal(struct{ Port uint32 }{port})
		}
		r.Reply(true, reply)
	case "streamlocal-forward@openssh.com", "cancel-streamlocal-forward@openssh.com":
		var m struct{ Path string }
		if xssh.Unmarshal(r.Payload, &m) != nil {
			r.Reply(false, nil)
			return true
		}
		key := "unix " + m.Path
		if r.Type == "cancel-streamlocal-forward@openssh.com" {
			r.Reply(f.cancel(key), nil)
			return true
		}
		l, err := net.Listen("unix", m.Path)
		if err != nil {
			r.Reply(false, nil)
			return true
		}
		f.add(key, l, func(net.Conn) (string, []byte) {
			return "forwarded-streamlocal@openssh.com", xssh.Marshal(struct {
				Path      string
				Reserved0 string
			}{Path: m.Path})
		})
		r.Reply(true, nil)
	default:
		return false
	}
	return true
}

func (f *serverForwards) add(key string, l net.Listener, open func(net.Conn) (string, []byte)) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		l.Close()
		return
	}
	if f.listeners == nil {
		f.listeners = map[string]net.Listener{}
	}
	f.listeners[key] = l
	f.mu.Unlock()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			untrack := f.track(c)
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				defer untrack()
				kind, payload := open(c)
				ch, reqs, err := f.conn.OpenChannel(kind, payload)
				if err != nil {
					return
				}
				go xssh.DiscardRequests(reqs)
				pipe(ch, c)
			}()
		}
	}()
}

// track registers c to be closed with the connection; the returned
// function closes and unregisters it.
func (f *serverForwards) track(c net.Conn) func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conns == nil {
		f.conns = map[net.Conn]struct{}{}
	}
	if f.closed {
		c.Close()
	}
	f.conns[c] = struct{}{}
	return func() {
		c.Close()
		f.mu.Lock()
		delete(f.conns, c)
		f.mu.Unlock()
	}
}

// direct serves a direct-tcpip or direct-streamlocal channel.
func (f *serverForwards) direct(nc xssh.NewChannel, serve func(xssh.NewChannel, func(net.Conn) func())) {
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		serve(nc, f.track)
	}()
}

func (f *serverForwards) cancel(key string) bool {
	f.mu.Lock()
	l, ok := f.listeners[key]
	delete(f.listeners, key)
	f.mu.Unlock()
	if ok {
		l.Close()
	}
	return ok
}

func (f *serverForwards) closeAll() {
	f.mu.Lock()
	f.closed = true
	for k, l := range f.listeners {
		l.Close()
		delete(f.listeners, k)
	}
	for c := range f.conns {
		c.Close()
	}
	f.mu.Unlock()
	f.wg.Wait()
}

// pipe copies both ways with half-close and returns when both are done.
func pipe(ch xssh.Channel, c net.Conn) {
	done := make(chan struct{})
	go func() {
		io.Copy(ch, c)
		ch.CloseWrite()
		close(done)
	}()
	io.Copy(c, ch)
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	<-done
	ch.Close()
}

func directStreamLocal(nc xssh.NewChannel, track func(net.Conn) func()) {
	var p struct {
		Path      string
		Reserved0 string
		Reserved1 uint32
	}
	if err := xssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		nc.Reject(xssh.ConnectionFailed, "bad payload")
		return
	}
	target, err := net.Dial("unix", p.Path)
	if err != nil {
		nc.Reject(xssh.ConnectionFailed, err.Error())
		return
	}
	defer track(target)()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go xssh.DiscardRequests(reqs)
	pipe(ch, target)
}
