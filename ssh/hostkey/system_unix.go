//go:build !windows

package hostkey

func systemKnownHosts() string { return "/etc/ssh/ssh_known_hosts" }
