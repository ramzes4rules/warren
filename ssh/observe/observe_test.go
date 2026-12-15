package observe

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestSlogLevels(t *testing.T) {
	var buf bytes.Buffer
	o := Slog(slog.New(slog.NewTextHandler(&buf, nil)))
	ctx := context.Background()

	o.Observe(ctx, ConnectEvent{Addr: "h:22", KeyExchange: "mlkem768x25519-sha256", Cipher: "aes256-gcm@openssh.com"})
	o.Observe(ctx, AuthEvent{User: "u", Tried: []string{"publickey"}, Err: errors.New("denied")})
	o.Observe(ctx, LegacyAlgorithmEvent{Addr: "h:22", Algorithms: []string{"ssh-rsa"}})
	o.Observe(ctx, HostKeyEvent{Host: "h:22", Accepted: true})
	o.Observe(ctx, DisconnectEvent{Addr: "h:22"})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	want := []string{
		"level=INFO msg=ssh.connect",
		"level=WARN msg=ssh.auth",
		"level=WARN msg=ssh.legacy_algorithm",
		"level=INFO msg=ssh.hostkey",
		"level=INFO msg=ssh.disconnect",
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines:\n%s", len(lines), buf.String())
	}
	for i, w := range want {
		if !strings.Contains(lines[i], w) {
			t.Errorf("line %d = %q, want %q", i, lines[i], w)
		}
	}
	if !strings.Contains(lines[1], "error=denied") {
		t.Errorf("error not logged: %q", lines[1])
	}
	if strings.Contains(lines[0], "mac=") {
		t.Errorf("empty MAC must be omitted: %q", lines[0])
	}
}

func TestMulti(t *testing.T) {
	var got []string
	rec := func(name string) Observer {
		return ObserverFunc(func(_ context.Context, e Event) { got = append(got, name+":"+e.Kind()) })
	}
	Multi(rec("a"), nil, rec("b")).Observe(context.Background(), DisconnectEvent{})
	if strings.Join(got, ",") != "a:ssh.disconnect,b:ssh.disconnect" {
		t.Fatalf("got %v", got)
	}
}
