package config_test

import (
	"fmt"
	"log"
	"strings"

	"github.com/ramzes4rules/warren/ssh/config"
)

func ExampleParse() {
	c, err := config.Parse(strings.NewReader(`
Host db
    HostName db.internal.example
    User postgres
    ProxyJump bastion
Host *
    Port 2222
`), "example")
	if err != nil {
		log.Fatal(err)
	}
	h, err := c.Resolve("db", config.WithHome("/home/me"), config.WithLocalUser("me"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(h.Hostname, h.Port, h.User, h.ProxyJump)
	// Output:
	// db.internal.example 2222 postgres [bastion]
}
