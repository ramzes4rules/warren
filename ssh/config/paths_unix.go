//go:build !windows

package config

func systemConfig() string { return "/etc/ssh/ssh_config" }

func defaultGlobalKnownHosts() []string {
	return []string{"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"}
}
