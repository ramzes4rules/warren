package sftp

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// reply is a server response, without its length, type and id.
type reply struct {
	typ  byte
	data []byte
	buf  *[]byte // pooled backing array of data, if any
}

// release returns a pooled buffer; the reply's data must not be used
// afterwards. Only readers of large DATA replies bother to call it.
func (r *reply) release() {
	if r.buf != nil {
		bufPool.Put(r.buf)
		r.buf = nil
		r.data = nil
	}
}

// bufPool holds receive buffers large enough for the biggest read reply.
var bufPool = sync.Pool{New: func() any {
	b := make([]byte, maxChunk+1024)
	return &b
}}

type pending struct {
	ch chan reply // buffered: the reader never blocks on it
	// drop, once set, receives the reply instead of ch: the caller gave
	// up (context ended) and drop releases what the reply holds, such as
	// a handle that must be closed.
	drop func(reply)
}

// conn multiplexes requests over one SFTP stream. Requests carry ids; one
// goroutine reads replies and hands each to its waiter, so any number of
// requests can be in flight.
type conn struct {
	w io.WriteCloser
	r *bufio.Reader

	wmu sync.Mutex

	mu      sync.Mutex
	nextID  uint32
	pending map[uint32]*pending
	err     error // why the conn ended; set once
	done    chan struct{}
	readEnd chan struct{}
}

func newConn(r io.Reader, w io.WriteCloser) *conn {
	return &conn{
		w:       w,
		r:       bufio.NewReaderSize(r, 64<<10),
		pending: map[uint32]*pending{},
		done:    make(chan struct{}),
		readEnd: make(chan struct{}),
	}
}

// handshake sends INIT and reads VERSION; it runs before the read loop.
func (c *conn) handshake() ([]Extension, error) {
	init := builder(make([]byte, 4, 9)).u8(fxpInit).u32(protocolVersion)
	if err := c.write(init); err != nil {
		return nil, err
	}
	typ, body, err := c.readPacket(nil)
	if err != nil {
		return nil, err
	}
	if typ != fxpVersion {
		return nil, fmt.Errorf("sftp: expected VERSION, got packet type %d", typ)
	}
	p := parser{b: body}
	if v := p.u32(); p.err == nil && v != protocolVersion {
		return nil, fmt.Errorf("sftp: server speaks protocol version %d, want %d", v, protocolVersion)
	}
	var exts []Extension
	for p.err == nil && !p.empty() {
		exts = append(exts, Extension{p.str(), p.str()})
	}
	if p.err != nil {
		return nil, p.err
	}
	return exts, nil
}

// readPacket reads one packet. With a pool buffer it reads into it when
// the packet fits.
func (c *conn) readPacket(pb *[]byte) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = io.EOF
		}
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 1 || n > maxPacket {
		return 0, nil, fmt.Errorf("sftp: server sent a packet of %d bytes", n)
	}
	var body []byte
	if pb != nil && int(n-1) <= len(*pb) {
		body = (*pb)[:n-1]
	} else {
		body = make([]byte, n-1)
	}
	if _, err := io.ReadFull(c.r, body); err != nil {
		return 0, nil, io.EOF
	}
	return hdr[4], body, nil
}

func (c *conn) start() { go c.readLoop() }

func (c *conn) readLoop() {
	defer close(c.readEnd)
	for {
		pb := bufPool.Get().(*[]byte)
		typ, body, err := c.readPacket(pb)
		if err != nil {
			bufPool.Put(pb)
			c.fail(err)
			return
		}
		if len(body) < 4 {
			bufPool.Put(pb)
			c.fail(errShortPacket)
			return
		}
		r := reply{typ: typ, data: body[4:]}
		if len(body) <= len(*pb) && &body[0] == &(*pb)[0] {
			r.buf = pb
		} else {
			bufPool.Put(pb)
		}
		id := binary.BigEndian.Uint32(body)
		c.mu.Lock()
		p, ok := c.pending[id]
		delete(c.pending, id)
		c.mu.Unlock()
		switch {
		case !ok:
			// Not ours: a confused server. Ignore it, as OpenSSH's
			// client does not; stopping would lose every other request.
			r.release()
		case p.drop != nil:
			go p.drop(r)
		default:
			p.ch <- r
		}
	}
}

// fail ends the conn: waiters get ErrClosed.
func (c *conn) fail(err error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	close(c.done)
	// Abandoned requests hold nothing once the stream is gone: their
	// handles die with the server's sftp process.
	clear(c.pending)
	c.mu.Unlock()
	_ = c.w.Close()
}

func (c *conn) write(b builder) error {
	binary.BigEndian.PutUint32(b, uint32(len(b)-4)) // #nosec G115 -- packets are far below 4 GiB
	c.wmu.Lock()
	_, err := c.w.Write(b)
	c.wmu.Unlock()
	return err
}

// call is one request in flight.
type call struct {
	c  *conn
	id uint32
	p  *pending
}

// send starts a request. body appends the fields after the id.
func (c *conn) send(typ byte, size int, body func(builder) builder) (*call, error) {
	p := &pending{ch: make(chan reply, 1)}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	id := c.nextID
	c.nextID++
	c.pending[id] = p
	c.mu.Unlock()

	var pb *[]byte
	var b builder
	if size > 4096 {
		pb = bufPool.Get().(*[]byte)
		b = builder((*pb)[:4])
	} else {
		b = builder(make([]byte, 4, 9+size))
	}
	b = b.u8(typ).u32(id)
	if body != nil {
		b = body(b)
	}
	err := c.write(b)
	if pb != nil {
		bufPool.Put(pb)
	}
	if err != nil {
		c.fail(err)
		return nil, ErrClosed
	}
	return &call{c: c, id: id, p: p}, nil
}

// wait returns the reply, or gives up when ctx ends. drop then receives
// the late reply (nil: discard it).
func (cl *call) wait(ctx context.Context, drop func(reply)) (reply, error) {
	select {
	case r := <-cl.p.ch:
		return r, nil
	case <-ctx.Done():
		cl.abandon(drop)
		return reply{}, ctx.Err()
	case <-cl.c.done:
		select {
		case r := <-cl.p.ch:
			return r, nil
		default:
			return reply{}, ErrClosed
		}
	}
}

func (cl *call) abandon(drop func(reply)) {
	if drop == nil {
		drop = func(r reply) { r.release() }
	}
	cl.c.mu.Lock()
	if _, ok := cl.c.pending[cl.id]; ok {
		cl.p.drop = drop
		cl.c.mu.Unlock()
		return
	}
	cl.c.mu.Unlock()
	// Already delivered (or the conn is gone).
	select {
	case r := <-cl.p.ch:
		go drop(r)
	default:
	}
}

// request sends a request and waits for its reply.
func (c *conn) request(ctx context.Context, typ byte, size int, body func(builder) builder) (reply, error) {
	if err := ctx.Err(); err != nil {
		return reply{}, err
	}
	cl, err := c.send(typ, size, body)
	if err != nil {
		return reply{}, err
	}
	return cl.wait(ctx, nil)
}

// status interprets a STATUS reply: nil for OK, io.EOF for EOF, else a
// *StatusError.
func status(r reply) error {
	if r.typ != fxpStatus {
		return unexpected(r)
	}
	p := parser{b: r.data}
	code := Status(p.u32())
	msg := p.str() // v3 servers older than draft-02 may omit it
	if code == StatusOK {
		return nil
	}
	if code == StatusEOF {
		return io.EOF
	}
	return &StatusError{Code: code, Msg: msg}
}

// expect returns r if it has type typ; a STATUS becomes its error.
func expect(r reply, typ byte) (parser, error) {
	if r.typ == typ {
		return parser{b: r.data}, nil
	}
	if r.typ == fxpStatus {
		if err := status(r); err != nil {
			return parser{}, err
		}
	}
	return parser{}, unexpected(r)
}

func unexpected(r reply) error {
	return fmt.Errorf("sftp: unexpected reply type %d", r.typ)
}
