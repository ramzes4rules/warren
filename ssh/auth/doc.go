// Package auth provides client authentication methods: password,
// keyboard-interactive (2FA), public keys in OpenSSH and PEM formats,
// OpenSSH certificates, SSH agent and FIDO/sk keys.
//
// GSSAPI/Kerberos lives in the subpackage auth/gssapi so that its
// dependencies are linked only by applications that use it.
package auth
