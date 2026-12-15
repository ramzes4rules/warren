package observe

import (
	"context"
	"log/slog"
	"time"
)

// Event is an audit event. The concrete types are listed below; switch on
// them with a type switch. Events never contain secrets (passwords, private
// keys, keyboard-interactive answers).
type Event interface {
	// Kind is a stable short name, used as the log message.
	Kind() string
}

// Observer receives events. Observe is called synchronously on the
// connection's goroutine: it must be fast and must not block.
type Observer interface {
	Observe(ctx context.Context, e Event)
}

// ObserverFunc adapts a function to Observer.
type ObserverFunc func(ctx context.Context, e Event)

// Observe calls f.
func (f ObserverFunc) Observe(ctx context.Context, e Event) { f(ctx, e) }

// Multi sends every event to each non-nil observer in order.
func Multi(observers ...Observer) Observer {
	var list []Observer
	for _, o := range observers {
		if o != nil {
			list = append(list, o)
		}
	}
	return ObserverFunc(func(ctx context.Context, e Event) {
		for _, o := range list {
			o.Observe(ctx, e)
		}
	})
}

// ConnectEvent: a connection attempt finished (successfully or not).
type ConnectEvent struct {
	Addr          string
	User          string
	Profile       string
	ServerVersion string
	KeyExchange   string
	HostKeyAlgo   string
	Cipher        string // client to server
	MAC           string // client to server; empty for AEAD ciphers
	Duration      time.Duration
	Err           error
}

// HostKeyEvent: a host key was checked.
type HostKeyEvent struct {
	Host        string
	KeyType     string
	Fingerprint string
	Accepted    bool
	Err         error
}

// AuthEvent: user authentication finished.
type AuthEvent struct {
	Addr    string
	User    string
	Tried   []string // methods attempted, in order (failures and partial successes)
	Success bool
	Err     error
}

// LegacyAlgorithmEvent: the connection negotiated algorithms that only the
// compat profile allows (SHA-1, CBC, ...). Emitted after ConnectEvent.
type LegacyAlgorithmEvent struct {
	Addr       string
	Algorithms []string
}

// DisconnectEvent: an established connection ended. Err is nil after a
// local Close.
type DisconnectEvent struct {
	Addr string
	Err  error
}

// ForwardEvent: a port forward (package ssh/forward) started listening,
// failed to re-establish its listener after a reconnect (Err set, Stopped
// false), or stopped (Stopped, with Err nil after Close).
type ForwardEvent struct {
	Type    string // "local", "remote", "dynamic", "remote-dynamic"
	Listen  string // listening address
	Target  string // empty for dynamic forwards
	Stopped bool
	Err     error
}

// ForwardConnEvent: a forwarded connection opened (Closed false; Err set
// when the target could not be reached) or closed (Closed true, with the
// byte counts and why it ended: nil for a normal close).
type ForwardConnEvent struct {
	Type     string
	Listen   string
	Target   string // the target; for dynamic forwards the requested destination
	Origin   string // the connecting peer
	Closed   bool
	BytesOut int64 // towards the target
	BytesIn  int64 // from the target
	Duration time.Duration
	Err      error
}

// Kind names the event type, as in slog output and metrics.
func (ConnectEvent) Kind() string         { return "ssh.connect" }
func (HostKeyEvent) Kind() string         { return "ssh.hostkey" }
func (AuthEvent) Kind() string            { return "ssh.auth" }
func (LegacyAlgorithmEvent) Kind() string { return "ssh.legacy_algorithm" }
func (DisconnectEvent) Kind() string      { return "ssh.disconnect" }
func (ForwardEvent) Kind() string         { return "ssh.forward" }
func (ForwardConnEvent) Kind() string     { return "ssh.forward.conn" }

// Slog returns an observer that logs events: failures at Warn, legacy
// algorithms at Warn, forwarded connections at Debug, everything else at
// Info.
func Slog(l *slog.Logger) Observer {
	return ObserverFunc(func(ctx context.Context, e Event) {
		level, attrs := slog.LevelInfo, attrsOf(e)
		if errOf(e) != nil {
			level = slog.LevelWarn
		}
		switch e.(type) {
		case LegacyAlgorithmEvent:
			level = slog.LevelWarn
		case ForwardConnEvent:
			if level == slog.LevelInfo {
				level = slog.LevelDebug
			}
		}
		l.LogAttrs(ctx, level, e.Kind(), attrs...)
	})
}

func errOf(e Event) error {
	switch e := e.(type) {
	case ConnectEvent:
		return e.Err
	case HostKeyEvent:
		return e.Err
	case AuthEvent:
		return e.Err
	case DisconnectEvent:
		return e.Err
	case ForwardEvent:
		return e.Err
	case ForwardConnEvent:
		return e.Err
	}
	return nil
}

func attrsOf(e Event) []slog.Attr {
	var a []slog.Attr
	switch e := e.(type) {
	case ConnectEvent:
		a = []slog.Attr{
			slog.String("addr", e.Addr), slog.String("user", e.User), slog.String("profile", e.Profile),
			slog.String("server", e.ServerVersion), slog.String("kex", e.KeyExchange),
			slog.String("hostkey_algo", e.HostKeyAlgo), slog.String("cipher", e.Cipher),
			slog.Duration("duration", e.Duration),
		}
		if e.MAC != "" {
			a = append(a, slog.String("mac", e.MAC))
		}
	case HostKeyEvent:
		a = []slog.Attr{
			slog.String("host", e.Host), slog.String("type", e.KeyType),
			slog.String("fingerprint", e.Fingerprint), slog.Bool("accepted", e.Accepted),
		}
	case AuthEvent:
		a = []slog.Attr{
			slog.String("addr", e.Addr), slog.String("user", e.User),
			slog.Any("tried", e.Tried), slog.Bool("success", e.Success),
		}
	case LegacyAlgorithmEvent:
		a = []slog.Attr{slog.String("addr", e.Addr), slog.Any("algorithms", e.Algorithms)}
	case DisconnectEvent:
		a = []slog.Attr{slog.String("addr", e.Addr)}
	case ForwardEvent:
		a = []slog.Attr{
			slog.String("type", e.Type), slog.String("listen", e.Listen),
			slog.String("target", e.Target), slog.Bool("stopped", e.Stopped),
		}
	case ForwardConnEvent:
		a = []slog.Attr{
			slog.String("type", e.Type), slog.String("listen", e.Listen),
			slog.String("target", e.Target), slog.String("origin", e.Origin),
			slog.Bool("closed", e.Closed),
		}
		if e.Closed {
			a = append(a, slog.Int64("bytes_out", e.BytesOut), slog.Int64("bytes_in", e.BytesIn),
				slog.Duration("duration", e.Duration))
		}
	}
	if err := errOf(e); err != nil {
		a = append(a, slog.String("error", err.Error()))
	}
	return a
}
