package gwclient

import (
	"context"
	"io"

	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

const sshExitTransportError = int(sshwire.ExitTransportError)

var ErrSSHConnectionClosed = safeError("connection closed by remote host")

// SSHExecOptions holds the Git pipe and its optional protocol version.
type SSHExecOptions struct {
	Network        string
	SendEnv        map[string]string
	Command        string
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// OpenSSHSession loads the catalog used to route a box name or hostname.
func OpenSSHSession(ctx context.Context, opts SessionOptions) (*GatewaySession, CapabilitiesResponse, error) {
	opts.Mode = CallModeWrapper
	opts.Warnings = nil
	sess, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return nil, CapabilitiesResponse{}, err
	}
	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		sess.Close()
		return nil, CapabilitiesResponse{}, err
	}
	return sess, caps, nil
}
