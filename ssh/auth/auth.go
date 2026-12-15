package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/ramzes4rules/warren/internal/bridge"
	xssh "github.com/ramzes4rules/warren/internal/xssh"
	"github.com/ramzes4rules/warren/ssh/agent"
	"github.com/ramzes4rules/warren/ssh/keys"
)

func init() {
	bridge.MethodBuild = func(v any) (string, bridge.AuthBuilder) {
		m := v.(Method)
		return m.name, m.build
	}
	bridge.NewMethod = func(name string, build bridge.AuthBuilder) any {
		return Method{name: name, build: build}
	}
}

// Method is one way to authenticate. Methods are tried in the order given to
// ssh.WithAuth; the server decides which are acceptable. Create them with
// the functions in this package or in ssh/auth/gssapi.
type Method struct {
	name  string
	build bridge.AuthBuilder
}

// Name returns the protocol method name: "password", "publickey",
// "keyboard-interactive" or "gssapi-with-mic".
func (m Method) Name() string { return m.name }

// IsZero reports whether m is the zero Method, which ssh.WithAuth rejects.
func (m Method) IsZero() bool { return m.build == nil }

func one(name string, f func(env *bridge.AuthEnv) xssh.AuthMethod) Method {
	return Method{name: name, build: func(env *bridge.AuthEnv) ([]xssh.AuthMethod, error) {
		return []xssh.AuthMethod{f(env)}, nil
	}}
}

// Password authenticates with a fixed password.
func Password(password string) Method {
	return one("password", func(*bridge.AuthEnv) xssh.AuthMethod { return xssh.Password(password) })
}

// PasswordCallback asks for the password only if the server accepts
// password authentication. ctx is the context passed to ssh.Dial.
func PasswordCallback(f func(ctx context.Context) (string, error)) Method {
	return one("password", func(env *bridge.AuthEnv) xssh.AuthMethod {
		return xssh.PasswordCallback(func() (string, error) { return f(env.Ctx) })
	})
}

// Question is one prompt of a keyboard-interactive round.
type Question struct {
	Text string
	// Echo: the answer may be shown while typed (false for passwords, OTPs).
	Echo bool
}

// Challenge answers one keyboard-interactive round (RFC 4256). It may be
// called several times (password, then OTP). It must return exactly one
// answer per question. Rounds with no questions carry only instructions.
type Challenge func(ctx context.Context, user, instruction string, questions []Question) ([]string, error)

// KeyboardInteractive authenticates with server-driven prompts: one-time
// passwords, 2FA, PAM conversations.
func KeyboardInteractive(f Challenge) Method {
	return one("keyboard-interactive", func(env *bridge.AuthEnv) xssh.AuthMethod {
		return xssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			qs := make([]Question, len(questions))
			for i := range questions {
				qs[i] = Question{Text: questions[i], Echo: i < len(echos) && echos[i]}
			}
			answers, err := f(env.Ctx, name, instruction, qs)
			if err != nil {
				return nil, err
			}
			if len(answers) != len(questions) {
				return nil, fmt.Errorf("auth: keyboard-interactive: %d answers for %d questions", len(answers), len(questions))
			}
			return answers, nil
		})
	})
}

// PublicKeys authenticates with private keys or certificates. The server
// is asked about each key before it is used to sign.
func PublicKeys(signers ...keys.Signer) Method {
	return PublicKeysCallback(func(context.Context) ([]keys.Signer, error) { return signers, nil })
}

// PublicKeysCallback loads keys only when the server accepts public key
// authentication, e.g. to ask for a passphrase lazily.
func PublicKeysCallback(f func(ctx context.Context) ([]keys.Signer, error)) Method {
	return one("publickey", func(env *bridge.AuthEnv) xssh.AuthMethod {
		return xssh.PublicKeysCallback(func() ([]xssh.Signer, error) {
			signers, err := f(env.Ctx)
			if err != nil {
				return nil, err
			}
			out := make([]xssh.Signer, 0, len(signers))
			for _, s := range signers {
				if s.IsZero() {
					return nil, errors.New("auth: empty signer")
				}
				out = append(out, bridge.SignerToX(s))
			}
			return out, nil
		})
	})
}

// Agent authenticates with the keys of an SSH agent, including FIDO/sk keys
// and certificates the agent holds.
func Agent(a *agent.Agent) Method {
	return PublicKeysCallback(a.Signers)
}

// Certificate authenticates with an OpenSSH user certificate and its key.
func Certificate(cert keys.PublicKey, key keys.Signer) (Method, error) {
	s, err := keys.NewCertSigner(cert, key)
	if err != nil {
		return Method{}, err
	}
	return PublicKeys(s), nil
}
