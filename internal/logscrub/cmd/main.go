package main

import (
	"fmt"
	"io"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
)

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not read failure log")
		os.Exit(1)
	}
	if _, err := io.WriteString(os.Stdout, logscrub.Scrub(string(data))); err != nil {
		fmt.Fprintln(os.Stderr, "could not write failure log")
		os.Exit(1)
	}
}
