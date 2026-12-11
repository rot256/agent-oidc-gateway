package github

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// The audit log names GitHub's error types and the paths of the gateway's
// own query, and nothing else from the error: no message, and no path
// element the query does not contain.
func TestGraphQLErrorAuditLog(t *testing.T) {
	const (
		message  = "Resource not accessible by personal access token"
		injected = "ghp_not_in_the_query"
	)
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
	var logBuf bytes.Buffer
	svc := reviewProvider(mgr, auditlog.New(&logBuf, 50), func(r *http.Request) (*http.Response, error) {
		data := graphViewResponse(testGraphRequest(r), 1)
		data["errors"] = []any{
			map[string]any{"type": "FORBIDDEN", "path": []any{"repository", "item", "reviewPage", "nodes", 0}, "message": message},
			map[string]any{"type": "lower case " + injected, "path": []any{"repository", injected, -1, 1.5}, "message": injected},
		}
		return jsonResponse(r, http.StatusOK, data), nil
	})
	_, err := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7})
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("PR view error %v, want an upstream error", err)
	}
	var entry map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(line), &e) == nil && e["msg"] == "github_graphql_error" {
			entry = e
		}
	}
	if entry == nil {
		t.Fatalf("no github_graphql_error entry:\n%s", logBuf.String())
	}
	if entry["tool"] != "pr_view" || entry["types"] != "FORBIDDEN,other" ||
		entry["paths"] != "repository.item.reviewPage.nodes.0,repository.other.other.other" {
		t.Fatalf("log entry %v", entry)
	}
	if strings.Contains(logBuf.String(), injected) || strings.Contains(logBuf.String(), message) {
		t.Fatalf("log carries GitHub error text:\n%s", logBuf.String())
	}
}
