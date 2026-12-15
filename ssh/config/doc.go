// Package config parses OpenSSH client configuration (~/.ssh/config):
// Host, Match, Include, ProxyJump, IdentityFile, algorithm lists, with the
// same precedence rules as OpenSSH (checked against `ssh -G`).
package config
