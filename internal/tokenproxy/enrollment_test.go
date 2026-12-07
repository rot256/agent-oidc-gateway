package tokenproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type fixtureGrant struct {
	identity credservice.Identity
	pair     grants.Pair
}

type fixtureAuthority struct {
	svc    *credservice.Manager
	mu     sync.Mutex
	grants map[string]fixtureGrant
}

func (a *fixtureAuthority) admit(t *testing.T) credservice.Identity {
	t.Helper()
	req, _ := enrolled.Request(t, a.svc.AgentHandler(), enrolled.Origin, enrolled.Token, "proxy")
	identity, err := a.svc.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func (a *fixtureAuthority) bind(identity credservice.Identity, secret, origin string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.grants == nil {
		a.grants = make(map[string]fixtureGrant)
	}
	token := fmt.Sprintf("gwd_%043d", len(a.grants))
	a.grants[token] = fixtureGrant{identity: identity, pair: grants.Pair{
		Permission: "token:use",
		Target:     grants.Target{Kind: grants.TargetDestination, Secret: secret, Destination: origin},
	}}
	return token
}

func (a *fixtureAuthority) AuthorizeToken(ctx context.Context, token, destination string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	a.mu.Lock()
	grant, ok := a.grants[token]
	a.mu.Unlock()
	if !ok {
		return nil, credservice.ErrInvalidToken
	}
	if destination != grant.pair.Target.Destination {
		return &credservice.TokenAuthResult{Destination: grant.pair.Target.Destination}, credservice.ErrDestinationMismatch
	}
	grantID := ""
	if selected != nil {
		grantID = selected.GrantID
	}
	auth, err := a.svc.AuthorizeForwardingGrant(ctx, grant.identity, grant.pair, grantID)
	if err != nil {
		return nil, credservice.ErrInvalidToken
	}
	secret := a.svc.Config().Secrets[grant.pair.Target.Secret]
	return &credservice.TokenAuthResult{
		SessionID: auth.SessionID, GrantID: auth.GrantID, Ctx: auth.Ctx, Done: auth.Done, ExpiresAt: auth.ExpiresAt,
		SecretName: grant.pair.Target.Secret, SecretValue: secret.Value,
		ConfirmUse: func(ctx context.Context) (time.Time, error) {
			res, err := a.svc.AuthorizeForwardingGrant(ctx, grant.identity, grant.pair, auth.GrantID)
			if err != nil {
				return time.Time{}, err
			}
			return res.ExpiresAt, nil
		},
		Destination: destination, UpstreamCA: secret.DestinationCAs[destination], Upgrade: secret.Upgrade, Inject: secret.Inject,
	}, nil
}

func (a *fixtureAuthority) IsLocked() bool { return a.svc.IsLocked() }

// Supply the inbound TLS metadata in tests that exercise the handler over
// a recorder or use raw HTTP to control the transport.
func withTestTLSPeer(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			r.TLS = &tls.ConnectionState{}
		}
		if r.RemoteAddr == "" {
			r.RemoteAddr = "127.0.0.1:12345"
		}
		next.ServeHTTP(w, r)
	}
}
