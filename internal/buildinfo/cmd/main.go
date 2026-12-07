// Command buildinfo validates a release tag with buildinfo.ValidReleaseTag.
package main

import (
	"fmt"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
)

func main() {
	if len(os.Args) != 2 || !buildinfo.ValidReleaseTag(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "release tag must be a v-prefixed full semantic version accepted by buildinfo.Semver")
		os.Exit(1)
	}
}
