package vt_test

import (
	"fmt"

	"github.com/ramzes4rules/warren/vt"
)

func Example() {
	s := vt.New(20, 3)
	defer s.Close()
	// What a program writes: text, a cursor move, colors.
	fmt.Fprint(s, "hello\x1b[2;3H\x1b[1;31mworld\x1b[0m")
	for _, line := range s.Lines() {
		fmt.Printf("%q\n", line)
	}
	// Output:
	// "hello"
	// "  world"
	// ""
}
