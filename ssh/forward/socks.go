package forward

import (
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"

	"github.com/ramzes4rules/warren/ssh"
)

// SOCKS5 (RFC 1928), CONNECT only, no authentication: the listener is
// expected to be local (localhost), like ssh -D.
const (
	socksVersion = 5

	socksNoAuth       = 0x00
	socksNoAcceptable = 0xff

	socksConnect = 0x01

	socksIPv4   = 0x01
	socksDomain = 0x03
	socksIPv6   = 0x04

	repSucceeded           = 0x00
	repGeneralFailure      = 0x01
	repNotAllowed          = 0x02
	repNetworkUnreachable  = 0x03
	repHostUnreachable     = 0x04
	repConnectionRefused   = 0x05
	repCommandNotSupported = 0x07
	repAddressNotSupported = 0x08
)

// errSOCKS marks a client that does not speak the subset we support.
var errSOCKS = errors.New("forward: SOCKS handshake failed")

type socksError struct {
	msg string
	rep byte // reply to send before closing, 0: none
}

func (e *socksError) Error() string { return "forward: SOCKS: " + e.msg }
func (e *socksError) Is(t error) bool {
	return t == errSOCKS
}

// socksRequest runs the greeting and reads a CONNECT request. It returns
// the destination as host:port; domain names are not resolved here (the
// remote side resolves them, as with ssh -D).
func socksRequest(c io.ReadWriter) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", &socksError{msg: "greeting: " + err.Error()}
	}
	if hdr[0] != socksVersion {
		return "", &socksError{msg: "unsupported version " + strconv.Itoa(int(hdr[0]))}
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", &socksError{msg: "greeting: " + err.Error()}
	}
	if !contains(methods, socksNoAuth) {
		_, _ = c.Write([]byte{socksVersion, socksNoAcceptable})
		return "", &socksError{msg: "the client requires authentication"}
	}
	if _, err := c.Write([]byte{socksVersion, socksNoAuth}); err != nil {
		return "", &socksError{msg: err.Error()}
	}

	var req [4]byte // VER CMD RSV ATYP
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", &socksError{msg: "request: " + err.Error()}
	}
	if req[0] != socksVersion {
		return "", &socksError{msg: "bad request version", rep: repGeneralFailure}
	}
	var host string
	switch req[3] {
	case socksIPv4, socksIPv6:
		ip := make(net.IP, 4)
		if req[3] == socksIPv6 {
			ip = make(net.IP, 16)
		}
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", &socksError{msg: "request: " + err.Error()}
		}
		host = ip.String()
	case socksDomain:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", &socksError{msg: "request: " + err.Error()}
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", &socksError{msg: "request: " + err.Error()}
		}
		host = string(name)
		if !validDomain(host) {
			return "", &socksError{msg: "invalid domain name", rep: repAddressNotSupported}
		}
	default:
		return "", &socksError{msg: "unsupported address type", rep: repAddressNotSupported}
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return "", &socksError{msg: "request: " + err.Error()}
	}
	if req[1] != socksConnect {
		return "", &socksError{msg: "unsupported command " + strconv.Itoa(int(req[1])), rep: repCommandNotSupported}
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))), nil
}

// validDomain accepts what can travel as a host name in a direct-tcpip
// request: no brackets or colons (they would change how host:port is
// split), separators, spaces or control characters.
func validDomain(h string) bool {
	if h == "" || strings.ContainsAny(h, "/\\[]:%") {
		return false
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; c <= ' ' || c == 0x7f {
			return false
		}
	}
	return true
}

// socksReply sends a reply. The bound address is always 0.0.0.0:0, as in
// OpenSSH: it is on the other side of the tunnel and meaningless here.
func socksReply(w io.Writer, rep byte) error {
	_, err := w.Write([]byte{socksVersion, rep, 0, socksIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// socksCode maps a dial error to a SOCKS reply code.
func socksCode(err error) byte {
	var oe *ssh.ChannelOpenError
	if errors.As(err, &oe) {
		if oe.Reason == ssh.Prohibited {
			return repNotAllowed
		}
		return textCode(oe.Message)
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, errConnRefused):
		return repConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, errNetUnreach):
		return repNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, errHostUnreach):
		return repHostUnreachable
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return repHostUnreachable
	}
	return repGeneralFailure
}

// textCode reads the reason from a server's message, which is all a
// direct-tcpip refusal carries ("Connection refused", ...).
func textCode(msg string) byte {
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, "refused"):
		return repConnectionRefused
	case strings.Contains(m, "network is unreachable"):
		return repNetworkUnreachable
	default:
		return repHostUnreachable
	}
}

func contains(b []byte, v byte) bool {
	for _, x := range b {
		if x == v {
			return true
		}
	}
	return false
}
