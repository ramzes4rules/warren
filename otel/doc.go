// Package warrenotel records OpenTelemetry metrics from warren's events
// (package ssh/observe): connections, forwarded connections, bytes and
// errors.
//
// It is a separate module so that programs that do not use OpenTelemetry
// do not depend on it.
//
//	obs, err := warrenotel.Observer(otel.GetMeterProvider())
//	c, err := ssh.Dial(ctx, addr, ssh.WithObserver(obs), ...)
//	f, err := forward.Local(ctx, c, listen, target, forward.WithObserver(obs))
//
// Metrics (instrumentation scope github.com/ramzes4rules/warren):
//
//	warren.ssh.connections               counter        connection attempts: server.address, result, error.type
//	warren.ssh.connections.active        up-down        established connections: server.address
//	warren.ssh.handshake.duration        histogram (s)  connection setup: server.address, result
//	warren.forward.connections           counter        forwarded connections opened: forward.type, forward.listen, result, error.type
//	warren.forward.connections.active    up-down        forwarded connections open now: forward.type, forward.listen
//	warren.forward.bytes                 counter (By)   bytes carried: forward.type, forward.listen, direction (out: to the target, in: from it)
//	warren.forward.connection.duration   histogram (s)  lifetime of forwarded connections: forward.type, forward.listen
//	warren.forward.errors                counter        errors: forward.type, forward.listen, stage (open, io, listen), error.type
//
// result is "ok" or "error"; error.type is a short class such as "timeout",
// "rejected", "auth" or "closed". Target addresses are never attributes:
// with dynamic forwards they are unbounded.
package warrenotel
