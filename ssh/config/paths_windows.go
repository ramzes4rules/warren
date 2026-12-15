//go:build windows

package config

import (
	"os"
	"path/filepath"
)

// Win32-OpenSSH keeps system-wide files in %ProgramData%\ssh.
func programDataSSH() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "ssh")
}

func systemConfig() string { return filepath.Join(programDataSSH(), "ssh_config") }

func defaultGlobalKnownHosts() []string {
	return []string{
		filepath.Join(programDataSSH(), "ssh_known_hosts"),
		filepath.Join(programDataSSH(), "ssh_known_hosts2"),
	}
}
