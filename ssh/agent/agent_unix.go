//go:build !windows

package agent

import (
	"context"
	"io"
	"net"
)

func dialAddr(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}

func dialDefault(context.Context) (*Agent, error) {
	return nil, ErrNoAgent
}
