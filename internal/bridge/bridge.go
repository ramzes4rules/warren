// Package bridge lets the public packages hand each other values that wrap
// internal/xssh types, without any internal type appearing in a public API.
//
// Each public package owns its types and registers converters here from its
// init function. The variables are written once, during package
// initialisation, and only read afterwards. Go initialises an imported
// package before the importer, so a converter is always registered before
// any package that can reach it runs.
package bridge

import (
	"context"

	xssh "github.com/ramzes4rules/warren/internal/xssh"
	xagent "github.com/ramzes4rules/warren/internal/xssh/agent"
)

// Registered by ssh/keys. The any values are keys.PublicKey and keys.Signer.
var (
	PublicKeyToX   func(any) xssh.PublicKey
	PublicKeyFromX func(xssh.PublicKey) any
	SignerToX      func(any) xssh.Signer
	SignerFromX    func(xssh.Signer) any
)

// AuthEnv is what an authentication method may need at dial time.
type AuthEnv struct {
	Ctx  context.Context
	User string
	// Host is the host name the caller dialled, without port; used for
	// prompts and as the default GSSAPI service principal host.
	Host string
}

// AuthBuilder turns a configured method into xssh methods when a connection
// authenticates. It may return several (an agent yields one per key source).
type AuthBuilder func(env *AuthEnv) ([]xssh.AuthMethod, error)

// Registered by ssh/auth. The any value is auth.Method.
var (
	MethodBuild func(any) (name string, build AuthBuilder)
	NewMethod   func(name string, build AuthBuilder) any
)

// Registered by ssh/agent. The any value is *agent.Agent.
var AgentToX func(any) xagent.Agent
