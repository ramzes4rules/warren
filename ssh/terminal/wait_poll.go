//go:build unix && !darwin

package terminal

import "golang.org/x/sys/unix"

// waitReadable blocks until fd has input (or hang-up) or cancelFd becomes
// readable (its write end was closed).
func waitReadable(fd, cancelFd int) (ready, cancelled bool, err error) {
	fds := []unix.PollFd{
		{Fd: int32(fd), Events: unix.POLLIN},       // #nosec G115 -- small fds
		{Fd: int32(cancelFd), Events: unix.POLLIN}, // #nosec G115 -- small fds
	}
	if _, err := unix.Poll(fds, -1); err != nil {
		return false, false, err
	}
	if fds[1].Revents != 0 {
		return false, true, nil
	}
	return fds[0].Revents != 0, false, nil
}
