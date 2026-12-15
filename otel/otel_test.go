package warrenotel_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	warrenotel "github.com/ramzes4rules/warren/otel"
	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/forward"
	"github.com/ramzes4rules/warren/ssh/observe"
)

// collect returns metric name -> "attr=value,..." -> value (sums, or the
// histogram count).
func collect(t *testing.T, r *sdkmetric.ManualReader) map[string]map[string]float64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]float64{}
	key := func(s attribute.Set) string {
		k := ""
		for _, kv := range s.ToSlice() {
			k += fmt.Sprintf("%s=%s,", kv.Key, kv.Value.String())
		}
		return k
	}
	for _, sm := range rm.ScopeMetrics {
		if sm.Scope.Name != warrenotel.ScopeName {
			t.Errorf("scope = %q", sm.Scope.Name)
		}
		for _, m := range sm.Metrics {
			vals := map[string]float64{}
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, p := range d.DataPoints {
					vals[key(p.Attributes)] = float64(p.Value)
				}
			case metricdata.Histogram[float64]:
				for _, p := range d.DataPoints {
					vals[key(p.Attributes)] = float64(p.Count)
				}
			}
			out[m.Name] = vals
		}
	}
	return out
}

func TestObserver(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	obs, err := warrenotel.Observer(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	obs.Observe(ctx, observe.ConnectEvent{Addr: "h:22", Duration: time.Second})
	obs.Observe(ctx, observe.ConnectEvent{Addr: "h:22", Err: &ssh.AuthError{User: "u"}})
	obs.Observe(ctx, observe.ConnectEvent{Addr: "h:22", Err: context.DeadlineExceeded})
	obs.Observe(ctx, observe.DisconnectEvent{Addr: "h:22"})
	obs.Observe(ctx, observe.ConnectEvent{Addr: "h:22"})

	fw := func(e observe.ForwardConnEvent) {
		e.Type, e.Listen, e.Target = forward.TypeLocal, "127.0.0.1:8080", "db:5432"
		obs.Observe(ctx, e)
	}
	fw(observe.ForwardConnEvent{})
	fw(observe.ForwardConnEvent{})
	fw(observe.ForwardConnEvent{Closed: true, BytesOut: 10, BytesIn: 100, Duration: time.Second})
	fw(observe.ForwardConnEvent{Closed: true, BytesOut: 1, BytesIn: 2, Err: forward.ErrIdleTimeout})
	fw(observe.ForwardConnEvent{Err: &ssh.ChannelOpenError{Reason: ssh.ConnectionFailed}})
	obs.Observe(ctx, observe.ForwardEvent{Type: forward.TypeRemote, Listen: ":80", Err: errors.New("busy")})
	obs.Observe(ctx, observe.HostKeyEvent{}) // ignored

	m := collect(t, reader)
	const (
		addr = "server.address=h:22,"
		lt   = "forward.listen=127.0.0.1:8080,forward.type=local,"
	)
	for _, c := range []struct {
		metric, attrs string
		want          float64
	}{
		{"warren.ssh.connections", "result=ok," + addr, 2},
		{"warren.ssh.connections", "error.type=auth,result=error," + addr, 1},
		{"warren.ssh.connections", "error.type=timeout,result=error," + addr, 1},
		{"warren.ssh.connections.active", addr, 1},
		{"warren.ssh.handshake.duration", "result=ok," + addr, 2},
		{"warren.forward.connections", lt + "result=ok,", 2},
		{"warren.forward.connections", "error.type=rejected," + lt + "result=error,", 1},
		{"warren.forward.connections.active", lt, 0},
		{"warren.forward.bytes", "direction=out," + lt, 11},
		{"warren.forward.bytes", "direction=in," + lt, 102},
		{"warren.forward.connection.duration", lt, 2},
		{"warren.forward.errors", "error.type=idle_timeout," + lt + "stage=io,", 1},
		{"warren.forward.errors", "error.type=rejected," + lt + "stage=open,", 1},
		{"warren.forward.errors", "error.type=other,forward.listen=:80,forward.type=remote,stage=listen,", 1},
	} {
		got, ok := m[c.metric][c.attrs]
		if !ok || got != c.want {
			t.Errorf("%s{%s} = %v (present %v), want %v; have %v", c.metric, c.attrs, got, ok, c.want, m[c.metric])
		}
	}
}

func TestErrorType(t *testing.T) {
	for err, want := range map[error]string{
		context.Canceled:                      "canceled",
		ssh.ErrClosed:                         "closed",
		ssh.ErrKeepaliveTimeout:               "keepalive_timeout",
		&ssh.HostKeyError{}:                   "host_key",
		&ssh.AlgorithmError{}:                 "algorithm",
		fmt.Errorf("x: %w", ssh.ErrHandshake): "handshake",
		errors.New("x"):                       "other",
	} {
		if got := warrenotel.ErrorType(err); got != want {
			t.Errorf("ErrorType(%v) = %q, want %q", err, got, want)
		}
	}
}
