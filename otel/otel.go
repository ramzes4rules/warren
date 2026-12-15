package warrenotel

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/forward"
	"github.com/ramzes4rules/warren/ssh/observe"
)

// ScopeName is the instrumentation scope of the metrics.
const ScopeName = "github.com/ramzes4rules/warren"

type recorder struct {
	conns       metric.Int64Counter
	connsActive metric.Int64UpDownCounter
	handshake   metric.Float64Histogram
	fwConns     metric.Int64Counter
	fwActive    metric.Int64UpDownCounter
	fwBytes     metric.Int64Counter
	fwDuration  metric.Float64Histogram
	fwErrors    metric.Int64Counter
}

// Observer returns an observer that records metrics with mp. Pass it to
// ssh.WithObserver and forward.WithObserver; combine it with other
// observers using observe.Multi.
func Observer(mp metric.MeterProvider) (observe.Observer, error) {
	m := mp.Meter(ScopeName)
	r := &recorder{}
	var err error
	join := func(e error) { err = errors.Join(err, e) }
	var e error
	r.conns, e = m.Int64Counter("warren.ssh.connections",
		metric.WithDescription("SSH connection attempts"), metric.WithUnit("{connection}"))
	join(e)
	r.connsActive, e = m.Int64UpDownCounter("warren.ssh.connections.active",
		metric.WithDescription("Established SSH connections"), metric.WithUnit("{connection}"))
	join(e)
	r.handshake, e = m.Float64Histogram("warren.ssh.handshake.duration",
		metric.WithDescription("Time to connect, exchange keys and authenticate"), metric.WithUnit("s"))
	join(e)
	r.fwConns, e = m.Int64Counter("warren.forward.connections",
		metric.WithDescription("Forwarded connections opened"), metric.WithUnit("{connection}"))
	join(e)
	r.fwActive, e = m.Int64UpDownCounter("warren.forward.connections.active",
		metric.WithDescription("Forwarded connections open now"), metric.WithUnit("{connection}"))
	join(e)
	r.fwBytes, e = m.Int64Counter("warren.forward.bytes",
		metric.WithDescription("Bytes carried by forwarded connections"), metric.WithUnit("By"))
	join(e)
	r.fwDuration, e = m.Float64Histogram("warren.forward.connection.duration",
		metric.WithDescription("Lifetime of forwarded connections"), metric.WithUnit("s"))
	join(e)
	r.fwErrors, e = m.Int64Counter("warren.forward.errors",
		metric.WithDescription("Forwarding errors"), metric.WithUnit("{error}"))
	join(e)
	if err != nil {
		return nil, err
	}
	return observe.ObserverFunc(r.observe), nil
}

func (r *recorder) observe(ctx context.Context, e observe.Event) {
	switch e := e.(type) {
	case observe.ConnectEvent:
		addr := attribute.String("server.address", e.Addr)
		res := result(e.Err)
		attrs := []attribute.KeyValue{addr, res}
		if e.Err != nil {
			attrs = append(attrs, attribute.String("error.type", ErrorType(e.Err)))
		} else {
			r.connsActive.Add(ctx, 1, metric.WithAttributes(addr))
		}
		r.conns.Add(ctx, 1, metric.WithAttributes(attrs...))
		r.handshake.Record(ctx, e.Duration.Seconds(), metric.WithAttributes(addr, res))
	case observe.DisconnectEvent:
		r.connsActive.Add(ctx, -1, metric.WithAttributes(attribute.String("server.address", e.Addr)))
	case observe.ForwardConnEvent:
		base := []attribute.KeyValue{attribute.String("forward.type", e.Type), attribute.String("forward.listen", e.Listen)}
		set := metric.WithAttributes(base...)
		switch {
		case !e.Closed:
			attrs := append(base[:2:2], result(e.Err))
			if e.Err != nil {
				attrs = append(attrs, attribute.String("error.type", ErrorType(e.Err)))
				r.fwErrors.Add(ctx, 1, metric.WithAttributes(append(base[:2:2],
					attribute.String("stage", "open"), attribute.String("error.type", ErrorType(e.Err)))...))
			} else {
				r.fwActive.Add(ctx, 1, set)
			}
			r.fwConns.Add(ctx, 1, metric.WithAttributes(attrs...))
		default:
			r.fwActive.Add(ctx, -1, set)
			r.fwBytes.Add(ctx, e.BytesOut, metric.WithAttributes(append(base[:2:2], attribute.String("direction", "out"))...))
			r.fwBytes.Add(ctx, e.BytesIn, metric.WithAttributes(append(base[:2:2], attribute.String("direction", "in"))...))
			r.fwDuration.Record(ctx, e.Duration.Seconds(), set)
			if e.Err != nil {
				r.fwErrors.Add(ctx, 1, metric.WithAttributes(append(base[:2:2],
					attribute.String("stage", "io"), attribute.String("error.type", ErrorType(e.Err)))...))
			}
		}
	case observe.ForwardEvent:
		if e.Err != nil {
			r.fwErrors.Add(ctx, 1, metric.WithAttributes(
				attribute.String("forward.type", e.Type), attribute.String("forward.listen", e.Listen),
				attribute.String("stage", "listen"), attribute.String("error.type", ErrorType(e.Err))))
		}
	}
}

func result(err error) attribute.KeyValue {
	if err != nil {
		return attribute.String("result", "error")
	}
	return attribute.String("result", "ok")
}

// ErrorType classifies err into a short, low-cardinality name for the
// error.type attribute.
func ErrorType(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, forward.ErrIdleTimeout):
		return "idle_timeout"
	case errors.Is(err, ssh.ErrClosed):
		return "closed"
	case errors.Is(err, ssh.ErrKeepaliveTimeout):
		return "keepalive_timeout"
	case errors.As(err, new(*ssh.ChannelOpenError)):
		return "rejected"
	case errors.As(err, new(*ssh.HostKeyError)):
		return "host_key"
	case errors.As(err, new(*ssh.AuthError)):
		return "auth"
	case errors.As(err, new(*ssh.AlgorithmError)):
		return "algorithm"
	case errors.Is(err, ssh.ErrHandshake):
		return "handshake"
	}
	return "other"
}
