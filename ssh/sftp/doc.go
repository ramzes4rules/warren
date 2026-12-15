// Package sftp is an SFTP version 3 client (draft-ietf-secsh-filexfer-02,
// the version every common server speaks) with the OpenSSH extensions:
// posix-rename, statvfs, fstatvfs, hardlink, fsync, lsetstat, limits,
// expand-path, copy-data, home-directory and users-groups-by-id.
//
// Every call that talks to the server takes a context. Requests are
// pipelined: one channel carries any number of them, and large reads and
// writes are split into chunks kept in flight together (WithConcurrency,
// WithChunkSize), which is what makes transfers fast on links with delay.
//
//	c, err := sftp.NewClient(ctx, sshClient)
//	defer c.Close()
//	res, err := c.Upload(ctx, "build.tar", "/srv/in/build.tar",
//		sftp.WithResume(), sftp.WithVerify(sftp.VerifyAuto))
//
// Upload and Download (and UploadDir, DownloadDir) resume interrupted
// transfers, check SHA-256 checksums and report progress. File behaves
// like *os.File and works with io.Copy; FS exposes the remote tree as an
// fs.FS. Errors from the server are *StatusError inside *fs.PathError, so
// errors.Is(err, fs.ErrNotExist) works.
//
// Remote paths use "/" on every server. Win32-OpenSSH shows drives as
// "/C:/…"; FromWindows, Clean, Join, Dir and Base handle drive and UNC
// roots.
//
// The client is the module's own implementation, not pkg/sftp (decision
// in this repository): pkg/sftp has no context support and lacks several OpenSSH
// extensions. pkg/sftp's server is used in the tests as an independent
// implementation.
package sftp
