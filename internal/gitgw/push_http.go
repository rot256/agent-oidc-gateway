package gitgw

import (
	"fmt"
	"io"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// ReadPushTargets reads and verifies the receive-pack command prefix, leaving
// the following pack bytes unread. It returns the exact prefix to replay and
// the ref targets (without repository identity) to authorize before replay.
func ReadPushTargets(r io.Reader) ([]byte, []grants.Target, error) {
	cmds, err := parsePushCommands(r)
	if err != nil {
		return nil, nil, err
	}
	targets, _, _, allowed := evaluatePushCommandList(cmds)
	if !allowed || len(targets) == 0 {
		return nil, nil, fmt.Errorf("%w: no valid push target", ErrPushMalformedCommand)
	}
	return cmds.RawBytes, targets, nil
}
