package main

import (
	"fmt"
	"os"

	"github.com/webappsgo/tachyonci/src/swagger"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: generate <openapi-output>")
		os.Exit(2)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	return swagger.WriteGeneratedSpec(os.Args[1])
}
