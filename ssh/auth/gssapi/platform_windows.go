//go:build windows

package gssapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/alexbrainman/sspi"
	"github.com/alexbrainman/sspi/kerberos"
)

// sspiContext uses the Windows Kerberos SSP with the logged-in user's
// credentials (no password, no ccache).
type sspiContext struct {
	cred *sspi.Credentials
	ctx  *kerberos.ClientContext
	spn  string
}

func newPlatformContext(_ context.Context, spn string) (secContext, bool, error) {
	cred, err := kerberos.AcquireCurrentUserCredentials()
	if err != nil {
		return nil, true, fmt.Errorf("gssapi: SSPI credentials: %w", err)
	}
	return &sspiContext{cred: cred, spn: spn}, true, nil
}

func (s *sspiContext) InitSecContext(_ string, token []byte, _ bool) ([]byte, bool, error) {
	if s.ctx == nil {
		flags := uint32(sspi.ISC_REQ_MUTUAL_AUTH | sspi.ISC_REQ_INTEGRITY)
		c, done, out, err := kerberos.NewClientContextWithFlags(s.cred, s.spn, flags)
		if err != nil {
			return nil, false, fmt.Errorf("gssapi: SSPI: %w", err)
		}
		s.ctx = c
		return out, !done, nil
	}
	done, out, err := s.ctx.Update(token)
	if err != nil {
		return nil, false, fmt.Errorf("gssapi: SSPI: %w", err)
	}
	return out, !done, nil
}

func (s *sspiContext) GetMIC(data []byte) ([]byte, error) {
	if s.ctx == nil {
		return nil, errors.New("gssapi: context not established")
	}
	return s.ctx.MakeSignature(data, 0, 0)
}

func (s *sspiContext) DeleteSecContext() error {
	if s.ctx != nil {
		s.ctx.Release()
	}
	return s.cred.Release()
}

// MIT Kerberos for Windows keeps krb5.ini in %ProgramData%\MIT\Kerberos5.
func defaultKrb5Conf() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "MIT", "Kerberos5", "krb5.ini")
}

func defaultCCache() string {
	return filepath.Join(os.TempDir(), "krb5cc_"+os.Getenv("USERNAME"))
}
