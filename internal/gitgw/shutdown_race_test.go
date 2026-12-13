package gitgw

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

// raceAuth hands out its authorization result while the handler shuts
// down: the shutdown callbacks run concurrently with the handler using its
// copy of the request.
type raceAuth struct {
	*concAuth
	h func() *Handler
}

func (a *raceAuth) AuthorizeSession(ctx context.Context, id string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	res, err := a.concAuth.AuthorizeSession(ctx, id, pair)
	if res != nil {
		res.Client = "agent-client"
	}
	go func() { _ = a.h().Close() }()
	return res, err
}

// TestShutdownDuringAuthorizationNoRace shuts the handler down while the
// initial authorization returns. The shutdown callback closes the agent's
// transport while the handler records the client from the authorization in
// its request; run under -race, the callback must not read the request.
func TestShutdownDuringAuthorizationNoRace(t *testing.T) {
	var e *concEnv
	auth := &raceAuth{concAuth: newConcAuth(t, "alice"), h: func() *Handler { return e.h }}
	e = newConcEnvWithAuthorizer(t, auth)
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.h.HandleExec(context.Background(), sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-upload-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   &frameChannel{conn: server},
			Transport: server,
		})
	}()
	go func() { _, _ = io.Copy(io.Discard, client) }()
	waitOrFatal(t, done, "HandleExec to return after shutdown")
	_ = client.Close()
}
