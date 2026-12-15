package gssapi_test

import (
	"context"
	"log"

	"github.com/ramzes4rules/warren/ssh"
	"github.com/ramzes4rules/warren/ssh/auth/gssapi"
)

// Kerberos single sign-on with the ticket from kinit (or the Windows
// logon session), as OpenSSH's GSSAPIAuthentication.
func Example() {
	c, err := ssh.Dial(context.Background(), "host.corp.example",
		ssh.WithUser("me"),
		ssh.WithAuth(gssapi.Method(gssapi.WithCredentials(gssapi.CurrentUser()))))
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
}

// A service account with a keytab; the SPN is set when the host name in
// DNS differs from the one in the host's Kerberos principal.
func ExampleKeytab() {
	m := gssapi.Method(
		gssapi.WithCredentials(gssapi.Keytab("/etc/svc.keytab", "svc-deploy", "CORP.EXAMPLE")),
		gssapi.WithSPN("host/build01.corp.example"),
	)
	_, err := ssh.Dial(context.Background(), "10.0.0.5:22", ssh.WithUser("deploy"), ssh.WithAuth(m))
	if err != nil {
		log.Fatal(err)
	}
}
