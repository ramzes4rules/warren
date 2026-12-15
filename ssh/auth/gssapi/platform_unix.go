//go:build !windows

package gssapi

import (
	"context"
	"fmt"
	"os"
)

func newPlatformContext(context.Context, string) (secContext, bool, error) { return nil, false, nil }

func defaultKrb5Conf() string { return "/etc/krb5.conf" }

func defaultCCache() string { return fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid()) }
