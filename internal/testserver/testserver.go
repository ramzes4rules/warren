// Package testserver is an in-process SSH server for tests, built on the
// server side of internal/xssh. It is not a general-purpose server: it
// implements just enough to exercise the client.
//
// Commands understood by exec requests:
//
//	echo ARGS...     print ARGS to stdout
//	stderr TEXT      print TEXT to stderr, exit 1
//	exit N           exit with status N
//	env NAME         print the value set by an env request
//	whoami           print the authenticated user
//	sleep            block until the session is closed or signalled
//	cat              copy stdin to stdout until EOF
//	agentkeys        print the number of keys in the forwarded agent
//
// Config.Exec runs before these, and Config.Subsystems serves subsystem
// requests (the SFTP tests plug in pkg/sftp's server there).
//
// A shell request behaves like cat. pty-req and window-change requests
// are recorded (Server.PTY, Server.WindowChanges); no real terminal is
// allocated.
package testserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	xagent "github.com/ramzes4rules/warren/internal/xssh/agent"
	"github.com/ramzes4rules/warren/ssh/keys"
)

// Config describes the server's users and behaviour.
type Config struct {
	User     string // default "alice"
	Password string // enables password auth when set
	// AuthorizedKeys enables public key auth for these keys.
	AuthorizedKeys []keys.PublicKey
	// UserCA enables certificate auth for certificates signed by it.
	UserCA keys.PublicKey
	// KeyboardInteractive enables keyboard-interactive with one question
	// per map entry (question -> expected answer, asked in sorted order).
	KeyboardInteractive map[string]string
	// RequireTwoFactor: public key first, then keyboard-interactive.
	RequireTwoFactor bool
	// Banner is sent before authentication.
	Banner string

	// Algorithms restrict what the server offers (nil: defaults).
	KeyExchanges, Ciphers, MACs []string
	// HostKeyRSA uses an RSA host key instead of Ed25519.
	HostKey keys.Signer

	// AllowTCPForwarding enables port forwarding: direct-tcpip,
	// tcpip-forward and the OpenSSH streamlocal (Unix socket) variants.
	// Remote listeners bind 127.0.0.1 whatever host was requested.
	AllowTCPForwarding bool
	// ReportBoundAddr makes forwarded-tcpip carry the bound address
	// ("127.0.0.1") instead of the requested one, as some servers do.
	ReportBoundAddr bool
	// ForwardReplyDelay delays the replies to tcpip-forward requests.
	ForwardReplyDelay time.Duration

	// AcceptEnv lists the env request names the server accepts, with
	// shell patterns like sshd's AcceptEnv (nil: accept everything).
	AcceptEnv []string

	// Subsystems serve subsystem requests by name: the handler gets the
	// channel (stdin/stdout) and returns the exit status.
	Subsystems map[string]func(ch io.ReadWriteCloser) int
	// Exec runs exec commands before the built-in ones; ok false falls
	// through to them.
	Exec func(cmd string, stdin io.Reader, stdout, stderr io.Writer) (status int, ok bool)
}

// PTY is a recorded pty-req (RFC 4254 §6.2).
type PTY struct {
	Term                          string
	Cols, Rows, WidthPx, HeightPx uint32
	Modes                         map[uint8]uint32
}

// WindowChange is a recorded window-change request (RFC 4254 §6.7).
type WindowChange struct {
	Cols, Rows, WidthPx, HeightPx uint32
}

// Server is a running test server.
type Server struct {
	Addr    string
	HostKey keys.PublicKey

	cfg      Config
	l        net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    []net.Conn
	freeze   atomic.Bool
	sessions atomic.Int64

	ptyMu   sync.Mutex
	pty     *PTY
	winches []WindowChange
}

// PTY returns the last pty-req the server received.
func (s *Server) PTY() (PTY, bool) {
	s.ptyMu.Lock()
	defer s.ptyMu.Unlock()
	if s.pty == nil {
		return PTY{}, false
	}
	return *s.pty, true
}

// WindowChanges returns the window-change requests received so far.
func (s *Server) WindowChanges() []WindowChange {
	s.ptyMu.Lock()
	defer s.ptyMu.Unlock()
	return slices.Clone(s.winches)
}

func (s *Server) acceptEnv(name string) bool {
	if s.cfg.AcceptEnv == nil {
		return true
	}
	for _, p := range s.cfg.AcceptEnv {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// parsePTY decodes a pty-req payload, including the encoded terminal
// modes (RFC 4254 §8).
func parsePTY(payload []byte) (*PTY, bool) {
	var req struct {
		Term                          string
		Cols, Rows, WidthPx, HeightPx uint32
		Modes                         string
	}
	if xssh.Unmarshal(payload, &req) != nil {
		return nil, false
	}
	p := &PTY{Term: req.Term, Cols: req.Cols, Rows: req.Rows, WidthPx: req.WidthPx, HeightPx: req.HeightPx, Modes: map[uint8]uint32{}}
	m := []byte(req.Modes)
	for len(m) > 0 {
		op := m[0]
		if op == 0 {
			return p, true
		}
		if op >= 160 || len(m) < 5 {
			return nil, false
		}
		p.Modes[op] = binary.BigEndian.Uint32(m[1:5])
		m = m[5:]
	}
	return nil, false // TTY_OP_END missing
}

// sessionRequest handles the requests valid at any time in a session.
// It reports whether it handled r.
func (s *Server) sessionRequest(r *xssh.Request, signals chan string) bool {
	switch r.Type {
	case "signal":
		var sig struct{ Name string }
		xssh.Unmarshal(r.Payload, &sig)
		select {
		case signals <- sig.Name:
		default:
		}
	case "window-change":
		var wc WindowChange
		if xssh.Unmarshal(r.Payload, &wc) == nil {
			s.ptyMu.Lock()
			s.winches = append(s.winches, wc)
			s.ptyMu.Unlock()
		}
	default:
		return false
	}
	return true
}

// Start starts a server on 127.0.0.1 and stops it when the test ends.
func Start(t testing.TB, cfg Config) *Server {
	t.Helper()
	if cfg.User == "" {
		cfg.User = "alice"
	}
	hostSigner := cfg.HostKey
	if hostSigner.IsZero() {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		hostSigner, err = keys.NewSigner(priv)
		if err != nil {
			t.Fatal(err)
		}
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: l.Addr().String(), HostKey: hostSigner.PublicKey(), cfg: cfg, l: l}
	sc := s.serverConfig()
	sc.AddHostKey(bridge.SignerToX(hostSigner))

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(c, sc)
			}()
		}
	}()
	t.Cleanup(s.Close)
	return s
}

// Close stops the server and drops all connections.
func (s *Server) Close() {
	s.l.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// DropConnections closes every client connection; the server keeps
// accepting new ones (simulates a network failure).
func (s *Server) DropConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

// Freeze makes the server stop answering anything (simulates a dead peer
// behind a black-holing network): keepalives go unanswered.
func (s *Server) Freeze() { s.freeze.Store(true) }

// Sessions returns the number of currently open session channels.
func (s *Server) Sessions() int { return int(s.sessions.Load()) }

func (s *Server) serverConfig() *xssh.ServerConfig {
	cfg := s.cfg
	sc := &xssh.ServerConfig{
		Config: xssh.Config{KeyExchanges: cfg.KeyExchanges, Ciphers: cfg.Ciphers, MACs: cfg.MACs},
	}
	if cfg.Banner != "" {
		sc.BannerCallback = func(xssh.ConnMetadata) string { return cfg.Banner }
	}
	if cfg.Password != "" {
		sc.PasswordCallback = func(m xssh.ConnMetadata, pw []byte) (*xssh.Permissions, error) {
			if m.User() == cfg.User && string(pw) == cfg.Password {
				return &xssh.Permissions{}, nil
			}
			return nil, errors.New("wrong password")
		}
	}

	checker := &xssh.CertChecker{
		IsUserAuthority: func(auth xssh.PublicKey) bool {
			return !cfg.UserCA.IsZero() && bridge.PublicKeyToX(cfg.UserCA).Type() == auth.Type() &&
				string(bridge.PublicKeyToX(cfg.UserCA).Marshal()) == string(auth.Marshal())
		},
		UserKeyFallback: func(m xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			if m.User() != cfg.User {
				return nil, errors.New("unknown user")
			}
			for _, k := range cfg.AuthorizedKeys {
				if string(bridge.PublicKeyToX(k).Marshal()) == string(key.Marshal()) {
					return &xssh.Permissions{}, nil
				}
			}
			return nil, errors.New("key not authorized")
		},
	}
	if len(cfg.AuthorizedKeys) > 0 || !cfg.UserCA.IsZero() {
		sc.PublicKeyCallback = func(m xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			perms, err := checker.Authenticate(m, key)
			if err != nil {
				return nil, err
			}
			if cfg.RequireTwoFactor {
				return nil, &xssh.PartialSuccessError{Next: xssh.ServerAuthCallbacks{
					KeyboardInteractiveCallback: s.kbdInteractive,
				}}
			}
			return perms, nil
		}
	}
	if len(cfg.KeyboardInteractive) > 0 && !cfg.RequireTwoFactor {
		sc.KeyboardInteractiveCallback = s.kbdInteractive
	}
	return sc
}

func (s *Server) kbdInteractive(m xssh.ConnMetadata, client xssh.KeyboardInteractiveChallenge) (*xssh.Permissions, error) {
	var questions []string
	for q := range s.cfg.KeyboardInteractive {
		questions = append(questions, q)
	}
	slices.Sort(questions)
	echos := make([]bool, len(questions))
	answers, err := client(m.User(), "Two-factor authentication", questions, echos)
	if err != nil {
		return nil, err
	}
	for i, q := range questions {
		if i >= len(answers) || answers[i] != s.cfg.KeyboardInteractive[q] {
			return nil, errors.New("wrong answer")
		}
	}
	return &xssh.Permissions{}, nil
}

func (s *Server) serve(c net.Conn, sc *xssh.ServerConfig) {
	defer c.Close()
	conn, chans, reqs, err := xssh.NewServerConn(c, sc)
	if err != nil {
		return
	}
	fw := &serverForwards{conn: conn, s: s}
	reqsDone := make(chan struct{})
	defer func() {
		conn.Close()
		<-reqsDone // a forward request in progress must not outlive closeAll
		fw.closeAll()
	}()
	go func() {
		defer close(reqsDone)
		for r := range reqs {
			if s.freeze.Load() {
				continue // never answer
			}
			if s.cfg.AllowTCPForwarding && fw.request(r) {
				continue
			}
			if r.WantReply {
				r.Reply(false, nil) // like OpenSSH for keepalive@openssh.com
			}
		}
	}()
	for nc := range chans {
		if s.freeze.Load() {
			continue
		}
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			s.sessions.Add(1)
			go func() {
				defer s.sessions.Add(-1)
				s.session(conn, ch, creqs)
			}()
		case "direct-tcpip":
			if !s.cfg.AllowTCPForwarding {
				nc.Reject(xssh.Prohibited, "forwarding disabled")
				continue
			}
			fw.direct(nc, directTCPIP)
		case "direct-streamlocal@openssh.com":
			if !s.cfg.AllowTCPForwarding {
				nc.Reject(xssh.Prohibited, "forwarding disabled")
				continue
			}
			fw.direct(nc, directStreamLocal)
		default:
			nc.Reject(xssh.UnknownChannelType, "unsupported")
		}
	}
}

func directTCPIP(nc xssh.NewChannel, track func(net.Conn) func()) {
	var p struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := xssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		nc.Reject(xssh.ConnectionFailed, "bad payload")
		return
	}
	target, err := net.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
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

func (s *Server) session(conn *xssh.ServerConn, ch xssh.Channel, reqs <-chan *xssh.Request) {
	defer ch.Close()
	user := conn.User()
	agentFwd := false
	env := map[string]string{}
	signals := make(chan string, 1)
	for r := range reqs {
		if s.sessionRequest(r, signals) {
			continue
		}
		switch r.Type {
		case "env":
			var kv struct{ Name, Value string }
			ok := xssh.Unmarshal(r.Payload, &kv) == nil && s.acceptEnv(kv.Name)
			if ok {
				env[kv.Name] = kv.Value
			}
			r.Reply(ok, nil)
		case "pty-req":
			p, ok := parsePTY(r.Payload)
			if ok {
				s.ptyMu.Lock()
				s.pty = p
				s.ptyMu.Unlock()
			}
			r.Reply(ok, nil)
		case "auth-agent-req@openssh.com":
			agentFwd = true
			if r.WantReply {
				r.Reply(true, nil)
			}
		case "exec", "shell", "subsystem":
			var cmd struct{ Command string }
			if r.Type == "shell" {
				cmd.Command = "cat"
			} else if err := xssh.Unmarshal(r.Payload, &cmd); err != nil {
				r.Reply(false, nil)
				return
			}
			var sub func(io.ReadWriteCloser) int
			if r.Type == "subsystem" {
				if sub = s.cfg.Subsystems[cmd.Command]; sub == nil {
					r.Reply(false, nil)
					continue
				}
			}
			r.Reply(true, nil)
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				for r := range reqs {
					if s.sessionRequest(r, signals) {
						continue
					}
					if r.WantReply {
						r.Reply(false, nil)
					}
				}
			}()
			var status int
			var sig string
			if sub != nil {
				status = sub(ch)
			} else if st, ok := s.exec(cmd.Command, ch); ok {
				status = st
			} else if cmd.Command == "agentkeys" {
				status = agentKeys(conn, agentFwd, ch)
			} else {
				status, sig = s.run(cmd.Command, user, env, ch, signals, closed)
			}
			if sig != "" {
				ch.SendRequest("exit-signal", false, xssh.Marshal(struct {
					Signal     string
					CoreDumped bool
					Msg, Lang  string
				}{Signal: sig}))
			} else {
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], uint32(status))
				ch.SendRequest("exit-status", false, b[:])
			}
			return
		default:
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
	}
}

func (s *Server) exec(cmd string, ch xssh.Channel) (int, bool) {
	if s.cfg.Exec == nil {
		return 0, false
	}
	return s.cfg.Exec(cmd, ch, ch, ch.Stderr())
}

// agentKeys lists the client's forwarded agent through an
// auth-agent@openssh.com channel, as sshd does for SSH_AUTH_SOCK users.
func agentKeys(conn *xssh.ServerConn, requested bool, out xssh.Channel) int {
	if !requested {
		fmt.Fprintln(out.Stderr(), "agent forwarding not requested")
		return 1
	}
	ch, reqs, err := conn.OpenChannel("auth-agent@openssh.com", nil)
	if err != nil {
		fmt.Fprintln(out.Stderr(), err)
		return 1
	}
	defer ch.Close()
	go xssh.DiscardRequests(reqs)
	list, err := xagent.NewClient(ch).List()
	if err != nil {
		fmt.Fprintln(out.Stderr(), err)
		return 1
	}
	fmt.Fprintln(out, len(list))
	return 0
}

func (s *Server) run(cmdline, user string, env map[string]string, ch xssh.Channel, signals <-chan string, closed <-chan struct{}) (status int, signal string) {
	name, arg, _ := strings.Cut(cmdline, " ")
	switch name {
	case "echo":
		fmt.Fprintln(ch, arg)
	case "stderr":
		fmt.Fprintln(ch.Stderr(), arg)
		return 1, ""
	case "exit":
		n, _ := strconv.Atoi(arg)
		return n, ""
	case "env":
		fmt.Fprintln(ch, env[arg])
	case "whoami":
		fmt.Fprintln(ch, user)
	case "sleep":
		select {
		case sig := <-signals:
			return 0, sig
		case <-closed:
			return 0, ""
		}
	case "cat":
		io.Copy(ch, ch)
	default:
		fmt.Fprintf(ch.Stderr(), "unknown command %q\n", name)
		return 127, ""
	}
	return 0, ""
}
