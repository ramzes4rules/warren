//go:build darwin

package terminal

import "golang.org/x/sys/unix"

// waitReadable blocks until fd has input or cancelFd becomes readable.
// macOS poll(2) does not support terminal devices, select(2) does.
func waitReadable(fd, cancelFd int) (ready, cancelled bool, err error) {
	if fd >= unix.FD_SETSIZE || cancelFd >= unix.FD_SETSIZE {
		return true, false, nil // fall back to a plain blocking read
	}
	var set unix.FdSet
	set.Set(fd)
	set.Set(cancelFd)
	if _, err := unix.Select(max(fd, cancelFd)+1, &set, nil, nil, nil); err != nil {
		return false, false, err
	}
	if set.IsSet(cancelFd) {
		return false, true, nil
	}
	return set.IsSet(fd), false, nil
}
