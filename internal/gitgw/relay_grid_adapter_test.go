package gitgw

import (
	"context"
	"io"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/relaygrid"
)

// relayForGrid relays up's output the way the git handler's fetch path
// does.
func relayForGrid(ctx context.Context, up *upstreamSession, stdout, stderr io.Writer) uint32 {
	return up.WaitExit(ctx, relayUpstreamOutput(up, stdout, stderr))
}

// knownGridFailures lists the grid cases the relay gets wrong, and why:
// none.
func knownGridFailures(relaygrid.Case) (relaygrid.Known, bool) {
	return relaygrid.Known{}, false
}
