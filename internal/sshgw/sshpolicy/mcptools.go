package sshpolicy

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// SSHCertificateArgs are the input arguments to the ssh_certificate tool (§3a).
type SSHCertificateArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	PublicKey  string `json:"public_key" jsonschema:"OpenSSH public key (e.g. ssh-ed25519 AAAA...) to certify for this session"`
}

// SSHCertificateOutput is the structured output of ssh_certificate (§3a).
type SSHCertificateOutput struct {
	Certificate string `json:"certificate"`
	KeyID       string `json:"key_id"`
	Principal   string `json:"principal"`
	ValidAfter  string `json:"valid_after"`
	ValidBefore string `json:"valid_before"`
}

// RegisterTools registers the ssh_certificate MCP tool on srv. locked
// returns the core's locked error while the gateway is locked (returned
// unmapped, before anything else), issue issues the certificate through the
// credential service, mapErr maps its errors to tool errors, and clientName
// resolves the authenticated MCP client name of a request.
func RegisterTools(
	srv *mcp.Server,
	locked func() error,
	issue func(ctx context.Context, client, sessionKey, publicKey string) (*SSHCertificateResult, error),
	mapErr func(error) error,
	clientName func(ctx context.Context, req *mcp.CallToolRequest) string,
) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ssh_certificate",
		Description: "Issue a short-lived OpenSSH user certificate signed by the gateway's SSH CA and bound to your live session. Save it to CertificateFile to authenticate to the gateway's direct SSH listener. It is valid for the session idle timeout (60 minutes by default; see ssh_certificate_lifetime in capabilities()) and valid_before in the result is the exact deadline; open SSH connections close then, so request a fresh certificate before reconnecting.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SSHCertificateArgs) (*mcp.CallToolResult, SSHCertificateOutput, error) {
		if err := locked(); err != nil {
			return nil, SSHCertificateOutput{}, err
		}
		clientName := clientName(ctx, req)
		res, err := issue(ctx, clientName, in.SessionKey, in.PublicKey)
		if err != nil {
			return nil, SSHCertificateOutput{}, mapErr(err)
		}
		out := SSHCertificateOutput{
			Certificate: res.Certificate,
			KeyID:       res.KeyID,
			Principal:   res.Principal,
			ValidAfter:  res.ValidAfter.UTC().Format(time.RFC3339),
			ValidBefore: res.ValidBefore.UTC().Format(time.RFC3339),
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: res.Certificate},
			},
		}, out, nil
	})
}

// MapToolError maps the SSH sentinel errors to their MCP tool error text,
// dropping any wrapped detail, and reports whether err was one of them.
func MapToolError(err error) (mapped error, ok bool) {
	switch {
	case errors.Is(err, ErrSSHNotConfigured):
		return errors.New("ssh is not configured"), true
	case errors.Is(err, ErrInvalidPublicKey):
		return errors.New("invalid ssh public key"), true
	}
	return nil, false
}
