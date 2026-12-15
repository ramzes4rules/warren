// Package forward implements port forwarding over SSH: local (Local, ssh
// -L), remote (Remote, ssh -R), dynamic SOCKS5 (Dynamic, ssh -D; and
// RemoteDynamic), with TCP and Unix socket endpoints. ParseLocal,
// ParseRemote and ParseDynamic read OpenSSH's -L/-R/-D syntax.
//
// A Forward runs until Close or until its SSH connection ends (Wait tells
// why). Over a *pool.Conn instead of an *ssh.Client, forwards survive
// reconnections: new connections use the new SSH connection and remote
// listeners are re-established.
//
// Flow control is end to end: each forwarded connection copies through
// 32 KiB buffers, and a side that stops reading stops the other side by
// the SSH channel window (2 MiB, as OpenSSH) or the TCP window. One slow
// connection does not hold up the others on the same SSH connection.
//
// Limits: WithMaxConns per forward, ssh.Limits.MaxChannels per SSH
// connection, WithIdleTimeout per forwarded connection, WithDialTimeout
// for opening targets. Stats and the observe events (WithObserver) report
// connections, bytes and errors; module github.com/ramzes4rules/warren/otel
// turns the events into OpenTelemetry metrics.
package forward
