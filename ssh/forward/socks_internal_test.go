package forward

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/ramzes4rules/warren/ssh"
)

func TestSOCKSCodes(t *testing.T) {
	open := func(r ssh.ChannelRejection, msg string) error {
		return fmt.Errorf("dial: %w", &ssh.ChannelOpenError{Reason: r, Message: msg})
	}
	sysErr := func(e syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", e)}
	}
	for _, tc := range []struct {
		err  error
		want byte
	}{
		{open(ssh.Prohibited, ""), repNotAllowed},
		{open(ssh.ConnectionFailed, "Connection refused"), repConnectionRefused},
		{open(ssh.ConnectionFailed, "Network is unreachable"), repNetworkUnreachable},
		{open(ssh.ConnectionFailed, "Name or service not known"), repHostUnreachable},
		{sysErr(syscall.ECONNREFUSED), repConnectionRefused},
		{sysErr(syscall.ENETUNREACH), repNetworkUnreachable},
		{sysErr(syscall.EHOSTUNREACH), repHostUnreachable},
		{&net.DNSError{Err: "no such host", Name: "x"}, repHostUnreachable},
		{errors.New("other"), repGeneralFailure},
	} {
		if got := socksCode(tc.err); got != tc.want {
			t.Errorf("socksCode(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
	if !errors.Is(&socksError{msg: "x"}, errSOCKS) || (&socksError{msg: "x"}).Error() != "forward: SOCKS: x" {
		t.Error("socksError")
	}
}
