package warrenotel_test

import (
	"context"
	"log"

	"go.opentelemetry.io/otel"

	warrenotel "github.com/ramzes4rules/warren/otel"
	"github.com/ramzes4rules/warren/ssh"
)

// Metrics from the global MeterProvider configured by the application.
func ExampleObserver() {
	obs, err := warrenotel.Observer(otel.GetMeterProvider())
	if err != nil {
		log.Fatal(err)
	}
	c, err := ssh.Dial(context.Background(), "host.example", ssh.WithObserver(obs))
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
}
