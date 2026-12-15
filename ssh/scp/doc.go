// Package scp copies files with the legacy SCP protocol (the remote side
// runs "scp -t" or "scp -f"), for hosts without SFTP: old network
// equipment, embedded systems, servers with the SFTP subsystem disabled.
// Prefer package sftp where it works: it resumes, verifies and is faster.
//
// The server is not trusted. Every name it sends must be one safe path
// element; files are written through os.Root, so neither names nor
// symbolic links already in the destination lead outside it; and only the
// requested file or directory is accepted (the class of CVE-2019-6111 and
// CVE-2018-20685). Remote paths are quoted for a POSIX shell, or for
// cmd.exe with WithWindowsServer.
package scp
