// Package pool shares one connection between sessions and tunnels and keeps
// it alive: keepalive@openssh.com, broken connection detection and automatic
// reconnect with backoff.
package pool
