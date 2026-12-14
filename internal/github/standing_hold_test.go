package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// A GitHub API write in flight under a standing record keeps that record:
// newer standing uses at the limit replace other records, never cancel the
// write, and the completed write is reported as such.
func TestStandingEvictionKeepsInFlightAPICall(t *testing.T) {
	cfg := &config.Config{
		Instance:  "test-gw",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		CredentialGroups: map[string][]string{
			"standing": {"github:contents:read acme/*", "github:issues:write acme/*"},
		},
		Access: map[string]*config.AccessEntry{"standing": {None: true}},
		GitHub: githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return 1001, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	id := enrollGitHub(t, mgr)

	arrived := make(chan struct{})
	aborted := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	doRelease := func() { releaseOnce.Do(func() { close(release) }) }
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/repositories/1001/issues" {
			close(arrived)
			select {
			case <-r.Context().Done():
				close(aborted)
				return
			case <-release:
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "title": "x", "state": "open"})
			return
		}
		t.Errorf("unexpected upstream route: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	// Answer the upstream request before closing the server.
	defer doRelease()
	svc := NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))

	done := make(chan error, 1)
	go func() {
		_, err := svc.IssueCreate(context.Background(), IssueCreateInput{Identity: id, Repo: "acme/widgets", Title: "x"})
		done <- err
	}()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never saw the issue create")
	}

	// Enough other standing uses by the same identity to replace every
	// record while the write is in flight.
	uses := make(chan error, 1)
	go func() {
		for i := range 512 {
			pair := grants.Pair{Permission: githubpolicy.PermContentsRead, Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: fmt.Sprintf("repo-%d", i)}}
			if _, err := mgr.Authorize(context.Background(), id, pair); err != nil {
				uses <- fmt.Errorf("standing use %d: %w", i, err)
				return
			}
		}
		uses <- nil
	}()
	select {
	case err := <-uses:
		if err != nil {
			t.Fatal(err)
		}
	case <-aborted:
		t.Fatal("the in-flight issue create was cancelled upstream")
	case <-time.After(30 * time.Second):
		t.Fatal("newer standing uses did not finish while the issue create was in flight")
	}
	select {
	case <-aborted:
		t.Fatal("the in-flight issue create was cancelled upstream")
	case err := <-done:
		t.Fatalf("the in-flight issue create returned before upstream answered: %v", err)
	case <-time.After(time.Second):
	}
	doRelease()
	if err := <-done; err != nil {
		t.Fatalf("issue create failed after upstream answered: %v", err)
	}
}
