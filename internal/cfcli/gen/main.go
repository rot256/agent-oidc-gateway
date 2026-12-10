// Command gen writes internal/cfcli/commands_gen.go from an installed cf
// package (the directory holding cf's package.json, for example
// node_modules/cf). Run it from the repository root:
//
//	go run ./internal/cfcli/gen <cf package dir>
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/rot256/agent-oidc-gateway/internal/cfcli"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./internal/cfcli/gen <cf package dir>")
		os.Exit(2)
	}
	src, err := cfcli.Generate(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join("internal", "cfcli", cfcli.GeneratedFile), src, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
