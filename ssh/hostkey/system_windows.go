//go:build windows

package hostkey

import (
	"os"
	"path/filepath"
)

// Win32-OpenSSH keeps system-wide files in %ProgramData%\ssh.
func systemKnownHosts() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "ssh", "ssh_known_hosts")
}
