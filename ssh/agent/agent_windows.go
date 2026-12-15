//go:build windows

package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// openSSHPipe is where the Win32-OpenSSH agent (ssh-agent service) listens.
const openSSHPipe = `\\.\pipe\openssh-ssh-agent`

func dialAddr(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
	if strings.HasPrefix(addr, `\\.\pipe\`) {
		return openPipe(ctx, addr)
	}
	// Windows 10 1803+ supports AF_UNIX (e.g. agents from WSL bridges, gpg).
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}

func dialDefault(ctx context.Context) (*Agent, error) {
	conn, err := openPipe(ctx, openSSHPipe)
	if err == nil {
		return newClient(conn), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if pageantRunning() {
		return newClient(newPageantConn()), nil
	}
	return nil, ErrNoAgent
}

// openPipe opens a named pipe client end. All pipe instances may be busy;
// then it retries until the context ends.
func openPipe(ctx context.Context, path string) (io.ReadWriteCloser, error) {
	for {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
