package forward

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Endpoint is one end of a forward: a TCP address (host:port) or a Unix
// socket path.
type Endpoint struct {
	Network string // "tcp" or "unix"
	Address string
}

// TCP returns a TCP endpoint, "host:port". An empty host means all
// interfaces.
func TCP(address string) Endpoint { return Endpoint{"tcp", address} }

// Unix returns a Unix socket endpoint.
func Unix(path string) Endpoint { return Endpoint{"unix", path} }

func (e Endpoint) String() string { return e.Address }

// IsZero reports an unset endpoint.
func (e Endpoint) IsZero() bool { return e == Endpoint{} }

func (e Endpoint) valid() error {
	switch e.Network {
	case "tcp":
		if _, p, err := net.SplitHostPort(e.Address); err != nil || !isPort(p) {
			return fmt.Errorf("forward: invalid TCP address %q", e.Address)
		}
	case "unix":
		if e.Address == "" {
			return fmt.Errorf("forward: empty socket path")
		}
	default:
		return fmt.Errorf("forward: unsupported network %q", e.Network)
	}
	return nil
}

// ParseLocal parses an OpenSSH -L argument or LocalForward value:
//
//	[bind_address:]port:host:hostport
//	[bind_address:]port:remote_socket
//	local_socket:host:hostport
//	local_socket:remote_socket
//
// The ssh_config form with a space ("8080 db:5432") is accepted too. IPv6
// addresses go in brackets. Without bind_address the forward listens on
// "localhost"; an empty bind_address or "*" means all interfaces. A field
// containing "/" is a socket path.
func ParseLocal(spec string) (listen, target Endpoint, err error) {
	listen, target, err = parse(spec, false)
	if err == nil && target.IsZero() {
		err = fmt.Errorf("forward: %q: no target (use ParseDynamic for -D)", spec)
	}
	return listen, target, err
}

// ParseRemote parses an OpenSSH -R argument or RemoteForward value: the
// forms of ParseLocal with the listening side on the server, plus
// "[bind_address:]port" alone, a remote dynamic (SOCKS) forward, for which
// target is the zero Endpoint.
func ParseRemote(spec string) (listen, target Endpoint, err error) {
	return parse(spec, true)
}

// ParseDynamic parses an OpenSSH -D argument or DynamicForward value:
// [bind_address:]port.
func ParseDynamic(spec string) (Endpoint, error) {
	listen, target, err := parse(spec, true)
	if err == nil && !target.IsZero() {
		err = fmt.Errorf("forward: %q: a dynamic forward has no target", spec)
	}
	return listen, err
}

func parse(spec string, dynamicOK bool) (listen, target Endpoint, err error) {
	f, err := fields(strings.Join(strings.Fields(spec), ":"))
	if err != nil {
		return Endpoint{}, Endpoint{}, fmt.Errorf("forward: %q: %w", spec, err)
	}
	bad := fmt.Errorf("forward: %q: invalid forward specification", spec)
	switch len(f) {
	case 1: // port
		if !dynamicOK || !isPort(f[0]) {
			return Endpoint{}, Endpoint{}, bad
		}
		listen = TCP(bindAddr(nil, f[0]))
	case 2:
		switch {
		case isPath(f[0]) && isPath(f[1]): // socket:socket
			listen, target = Unix(f[0]), Unix(f[1])
		case isPort(f[0]) && isPath(f[1]): // port:socket
			listen, target = TCP(bindAddr(nil, f[0])), Unix(f[1])
		case dynamicOK && isPort(f[1]) && !isPath(f[0]): // bind:port
			listen = TCP(bindAddr(&f[0], f[1]))
		default:
			return Endpoint{}, Endpoint{}, bad
		}
	case 3:
		switch {
		case isPath(f[0]) && isPort(f[2]): // socket:host:hostport
			listen, target = Unix(f[0]), TCP(net.JoinHostPort(f[1], f[2]))
		case isPath(f[2]) && isPort(f[1]): // bind:port:socket
			listen, target = TCP(bindAddr(&f[0], f[1])), Unix(f[2])
		case isPort(f[0]) && isPort(f[2]): // port:host:hostport
			listen, target = TCP(bindAddr(nil, f[0])), TCP(net.JoinHostPort(f[1], f[2]))
		default:
			return Endpoint{}, Endpoint{}, bad
		}
	case 4: // bind:port:host:hostport
		if !isPort(f[1]) || !isPort(f[3]) || isPath(f[0]) || isPath(f[2]) {
			return Endpoint{}, Endpoint{}, bad
		}
		listen, target = TCP(bindAddr(&f[0], f[1])), TCP(net.JoinHostPort(f[2], f[3]))
	default:
		return Endpoint{}, Endpoint{}, bad
	}
	if target.Network == "tcp" {
		if h, _, _ := net.SplitHostPort(target.Address); h == "" {
			return Endpoint{}, Endpoint{}, bad
		}
	}
	return listen, target, nil
}

// fields splits on ':' outside square brackets and strips the brackets.
func fields(s string) ([]string, error) {
	var (
		out []string
		cur strings.Builder
		br  bool
	)
	for _, r := range s {
		switch {
		case r == '[' && !br:
			br = true
		case r == ']' && br:
			br = false
		case r == ':' && !br:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if br {
		return nil, fmt.Errorf("unbalanced brackets")
	}
	return append(out, cur.String()), nil
}

// bindAddr applies OpenSSH's bind address rules: none means localhost,
// empty or "*" means all interfaces.
func bindAddr(bind *string, port string) string {
	host := "localhost"
	if bind != nil {
		host = *bind
		if host == "*" {
			host = ""
		}
	}
	return net.JoinHostPort(host, port)
}

func isPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n <= 65535 && s != "" && s[0] != '+'
}

func isPath(s string) bool { return strings.Contains(s, "/") }
