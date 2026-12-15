package sftp

import (
	"errors"
	"fmt"
	"io/fs"
)

// ErrClosed: the client was closed, or its SSH connection or channel
// ended. Open files fail with it too; open a new Client to continue.
var ErrClosed = errors.New("sftp: client closed")

// Status is an SSH_FX_* status code.
type Status uint32

// Codes of SFTP v3 (§7) and, since some servers send them anyway, the
// most common later ones.
const (
	StatusOK                Status = 0
	StatusEOF               Status = 1
	StatusNoSuchFile        Status = 2
	StatusPermissionDenied  Status = 3
	StatusFailure           Status = 4
	StatusBadMessage        Status = 5
	StatusNoConnection      Status = 6
	StatusConnectionLost    Status = 7
	StatusOpUnsupported     Status = 8
	StatusInvalidHandle     Status = 9
	StatusNoSuchPath        Status = 10
	StatusFileAlreadyExists Status = 11
	StatusWriteProtect      Status = 12
	StatusNoMedia           Status = 13
	StatusNoSpaceOnFS       Status = 14
	StatusQuotaExceeded     Status = 15
	StatusDirNotEmpty       Status = 18
	StatusNotADirectory     Status = 19
	StatusInvalidFilename   Status = 20
	StatusFileIsADirectory  Status = 24
)

var statusNames = map[Status]string{
	StatusOK: "ok", StatusEOF: "end of file", StatusNoSuchFile: "no such file",
	StatusPermissionDenied: "permission denied", StatusFailure: "failure",
	StatusBadMessage: "bad message", StatusNoConnection: "no connection",
	StatusConnectionLost: "connection lost", StatusOpUnsupported: "operation unsupported",
	StatusInvalidHandle: "invalid handle", StatusNoSuchPath: "no such path",
	StatusFileAlreadyExists: "file already exists", StatusWriteProtect: "write protected",
	StatusNoMedia: "no media", StatusNoSpaceOnFS: "no space on filesystem",
	StatusQuotaExceeded: "quota exceeded", StatusDirNotEmpty: "directory not empty",
	StatusNotADirectory: "not a directory", StatusInvalidFilename: "invalid filename",
	StatusFileIsADirectory: "is a directory",
}

func (s Status) String() string {
	if n, ok := statusNames[s]; ok {
		return n
	}
	return fmt.Sprintf("status %d", uint32(s))
}

// StatusError is a failure reported by the server. Operations on paths
// return it inside an *fs.PathError, so errors.Is(err, fs.ErrNotExist)
// and fs.ErrPermission, fs.ErrExist and errors.ErrUnsupported work.
type StatusError struct {
	Code Status
	// Msg is the server's text; OpenSSH sends the strerror of the failed
	// call, other servers send nothing or their own words.
	Msg string
}

func (e *StatusError) Error() string {
	if e.Msg == "" || e.Msg == e.Code.String() {
		return "sftp: " + e.Code.String()
	}
	return fmt.Sprintf("sftp: %s (%s)", e.Code, e.Msg)
}

func (e *StatusError) Is(target error) bool {
	switch target {
	case fs.ErrNotExist:
		return e.Code == StatusNoSuchFile || e.Code == StatusNoSuchPath
	case fs.ErrPermission:
		return e.Code == StatusPermissionDenied || e.Code == StatusWriteProtect
	case fs.ErrExist:
		return e.Code == StatusFileAlreadyExists
	case errors.ErrUnsupported:
		return e.Code == StatusOpUnsupported
	}
	return false
}

// unsupported is returned for an OpenSSH extension the server did not
// announce.
func unsupported(ext string) error {
	return fmt.Errorf("sftp: server does not support %s: %w", ext, errors.ErrUnsupported)
}

func pathErr(op, p string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrClosed) {
		return err
	}
	return &fs.PathError{Op: op, Path: p, Err: err}
}
