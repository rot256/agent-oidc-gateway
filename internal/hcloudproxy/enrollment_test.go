package hcloudproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type testBinding struct {
	identity credservice.Identity
	project  string
}

// testAuthorizer binds fixture credentials to an enrollment and project.
type testAuthorizer struct {
	svc      *credservice.Manager
	mu       sync.Mutex
	bindings map[string]testBinding
}

func (a *testAuthorizer) admit(t testing.TB) credservice.Identity {
	t.Helper()
	req, _ := enrolled.Request(t, a.svc.AgentHandler(), enrolled.Origin, enrolled.Token, "hetzner")
	identity, err := a.svc.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func (a *testAuthorizer) bind(identity credservice.Identity, pair credservice.PairInput) string {
	project, _, _ := strings.Cut(pair.Target, "[")
	project, _, _ = strings.Cut(project, "/")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bindings == nil {
		a.bindings = make(map[string]testBinding)
	}
	token := fmt.Sprintf("gwh_%060d", len(a.bindings))
	a.bindings[token] = testBinding{identity: identity, project: project}
	return token
}

func (a *testAuthorizer) AuthorizeHetznerToken(_ context.Context, token, project string) (*hetznerpolicy.HetznerAuthResult, error) {
	a.mu.Lock()
	binding, exists := a.bindings[token]
	a.mu.Unlock()
	if !exists {
		return nil, credservice.ErrInvalidToken
	}
	if strings.HasPrefix(binding.project, "https:") || strings.HasSuffix(binding.project, "@https:") {
		return nil, credservice.ErrInvalidToken
	}
	if binding.project != project {
		return &hetznerpolicy.HetznerAuthResult{Project: binding.project}, credservice.ErrDestinationMismatch
	}
	result, err := a.svc.AuthorizeHetzner(binding.identity, project)
	if errors.Is(err, credservice.ErrInvalidSession) || (result == nil && errors.Is(err, credservice.ErrAccessDenied)) {
		return nil, credservice.ErrInvalidToken
	}
	return result, err
}

func (a *testAuthorizer) IsLocked() bool { return a.svc.IsLocked() }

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
