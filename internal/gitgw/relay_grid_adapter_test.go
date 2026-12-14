package gitgw

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/relaygrid"
)

// relayForGrid relays up's output the way the git handler's fetch path
// does: copy each stream to the agent, then report WaitExit's status.
func relayForGrid(ctx context.Context, up *upstreamSession, stdout, stderr io.Writer) uint32 {
	var (
		wg                 sync.WaitGroup
		outClean, errClean atomic.Bool
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(stdout, up.ch); err == nil {
			outClean.Store(true)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(stderr, up.ch.Stderr()); err == nil {
			errClean.Store(true)
		}
	}()
	wg.Wait()
	return up.WaitExit(ctx, outClean.Load() && errClean.Load())
}

// knownGridFailures lists the grid cases the relay gets wrong, and why.
func knownGridFailures(c relaygrid.Case) (relaygrid.Known, bool) {
	switch {
	case c.End == relaygrid.Corrupt:
		return relaygrid.Known{Reason: "R1/B2: when x/crypto/ssh ends the connection itself (here a MAC failure; also an SSH disconnect or a failed pong write) it synthesizes the channel's EOF and close, and WaitExit may trust them and report the upstream's status for output it never confirmed", Racy: true}, true
	case c.End == relaygrid.Wait && !c.Has(relaygrid.Close) && (c.Has(relaygrid.EOF) || c.Sink == relaygrid.Fail):
		return relaygrid.Known{Reason: "B3/B4: WaitExit waits for the upstream's channel close, which a server that keeps the session until the client disconnects does not send; a relay whose agent copy failed waits for it too"}, true
	}
	return relaygrid.Known{}, false
}
