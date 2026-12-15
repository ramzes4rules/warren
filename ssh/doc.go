// Package ssh is the public facade of the library: Client, Session, Dial with
// context.Context, functional options and typed errors.
//
// It is built on an internal fork of golang.org/x/crypto/ssh (internal/xssh)
// and never exposes its raw callbacks: host key, permission, certificate and
// source-address checks are always done by this package.
//
// The API is described in docs/api.md.
package ssh
