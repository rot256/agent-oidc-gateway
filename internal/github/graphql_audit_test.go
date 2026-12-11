package github

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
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

// graphQLErrorLogEntries returns the github_graphql_error entries of log.
func graphQLErrorLogEntries(log string) []map[string]any {
	var entries []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(log), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(line), &e) == nil && e["msg"] == "github_graphql_error" {
			entries = append(entries, e)
		}
	}
	return entries
}

// A read whose response has an error per list item (pr list -L 100 with a
// token that cannot read checks) names each distinct error once, and at most
// ten of them; the rest are counted.
func TestGraphQLErrorAuditLogBounded(t *testing.T) {
	const named = 10
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
	var logBuf bytes.Buffer
	svc := reviewProvider(mgr, auditlog.New(&logBuf, 50), func(r *http.Request) (*http.Response, error) {
		data := graphViewResponse(testGraphRequest(r), 1)
		var errs []any
		for i := range 100 {
			entry := map[string]any{"type": "FORBIDDEN", "path": []any{"repository", "item", "reviewPage", "nodes", i}}
			errs = append(errs, entry, entry)
		}
		data["errors"] = errs
		return jsonResponse(r, http.StatusOK, data), nil
	})
	_, err := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7})
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("PR view error %v, want an upstream error", err)
	}
	entries := graphQLErrorLogEntries(logBuf.String())
	if len(entries) != 1 {
		t.Fatalf("%d github_graphql_error entries, want 1:\n%s", len(entries), logBuf.String())
	}
	var wantTypes, wantPaths []string
	for i := range named {
		wantTypes = append(wantTypes, "FORBIDDEN")
		wantPaths = append(wantPaths, "repository.item.reviewPage.nodes."+strconv.Itoa(i))
	}
	if e := entries[0]; e["types"] != strings.Join(wantTypes, ",") || e["paths"] != strings.Join(wantPaths, ",") || e["omitted"] != float64(100-named) {
		t.Fatalf("log entry %v, want %d distinct paths and %d omitted", e, named, 100-named)
	}
	if want := "github: GraphQL error (types " + strings.Join(wantTypes, ",") + ", paths " + strings.Join(wantPaths, ",") + ", 90 more)"; err.Error() != want {
		t.Fatalf("error %q, want %q", err, want)
	}
}

// A read of something that does not exist is an expected outcome, answered
// with 404 like GitHub's REST API; it is not logged as a GraphQL error.
func TestGraphQLNotFoundNotLogged(t *testing.T) {
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
	var logBuf bytes.Buffer
	svc := reviewProvider(mgr, auditlog.New(&logBuf, 50), func(r *http.Request) (*http.Response, error) {
		data := map[string]any{"data": map[string]any{"repository": map[string]any{"item": nil}}, "errors": []any{
			map[string]any{"type": "NOT_FOUND", "path": []any{"repository", "item"}},
		}}
		return jsonResponse(r, http.StatusOK, data), nil
	})
	_, err := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("PR view error %v, want a 404 APIError", err)
	}
	if entries := graphQLErrorLogEntries(logBuf.String()); len(entries) != 0 {
		t.Fatalf("not found logged as a GraphQL error:\n%s", logBuf.String())
	}
}

// GitHub's error paths can be arbitrarily deep; the log names at most
// sixteen elements of a path and counts the rest.
func TestGraphQLErrorAuditLogDeepPath(t *testing.T) {
	const depth = 200000
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
	var logBuf bytes.Buffer
	svc := reviewProvider(mgr, auditlog.New(&logBuf, 50), func(r *http.Request) (*http.Response, error) {
		data := graphViewResponse(testGraphRequest(r), 1)
		path := make([]any, depth)
		for i := range path {
			path[i] = "repository"
		}
		data["errors"] = []any{map[string]any{"type": "FORBIDDEN", "path": path}}
		return jsonResponse(r, http.StatusOK, data), nil
	})
	_, err := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7})
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("PR view error %v, want an upstream error", err)
	}
	entries := graphQLErrorLogEntries(logBuf.String())
	const named = 16
	want := strings.Repeat("repository.", named) + "+" + strconv.Itoa(depth-named)
	if len(entries) != 1 || entries[0]["types"] != "FORBIDDEN" || entries[0]["paths"] != want || entries[0]["omitted"] != float64(0) {
		t.Fatalf("log entries %v, want one naming path %q", entries, want)
	}
	if logBuf.Len() > 4096 {
		t.Fatalf("log of one deep-path error is %d bytes", logBuf.Len())
	}
}

// Types and paths together stay within 2 KiB; the errors that do not fit
// are counted.
func TestGraphQLErrorLogValuesSizeBound(t *testing.T) {
	const (
		entries  = 10
		depth    = 16
		maxBytes = 2048
	)
	name := strings.Repeat("n", 60)
	var gqlErr GraphQLError
	for i := range entries {
		path := make([]string, depth)
		for j := range path {
			path[j] = name
		}
		path[0] = strconv.Itoa(i)
		gqlErr.Errors = append(gqlErr.Errors, GraphQLErrorEntry{Type: "FORBIDDEN", Path: path})
	}
	types, paths, omitted := gqlErr.logValues()
	if len(types)+len(paths) > maxBytes || omitted == 0 || omitted+strings.Count(types, ",")+1 != entries {
		t.Fatalf("logValues: %d bytes of types and paths, %d named, %d omitted; want at most %d bytes and the rest counted",
			len(types)+len(paths), strings.Count(types, ",")+1, omitted, maxBytes)
	}
	if !strings.HasPrefix(paths, "0."+name) {
		t.Fatalf("paths %q do not start with the first error", paths)
	}
}

// Not found is only an expected outcome when it is GitHub's only error:
// mixed with another error, the read fails as an upstream error and is
// logged.
func TestGraphQLNotFoundMixedLogged(t *testing.T) {
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
	var logBuf bytes.Buffer
	svc := reviewProvider(mgr, auditlog.New(&logBuf, 50), func(r *http.Request) (*http.Response, error) {
		data := map[string]any{"data": map[string]any{"repository": map[string]any{"item": nil}}, "errors": []any{
			map[string]any{"type": "NOT_FOUND", "path": []any{"repository", "item"}},
			map[string]any{"type": "FORBIDDEN", "path": []any{"repository"}},
		}}
		return jsonResponse(r, http.StatusOK, data), nil
	})
	_, err := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7})
	var apiErr *APIError
	if !errors.Is(err, ErrUpstream) || errors.As(err, &apiErr) {
		t.Fatalf("PR view error %v, want an upstream error, not an APIError", err)
	}
	entries := graphQLErrorLogEntries(logBuf.String())
	if len(entries) != 1 || entries[0]["types"] != "NOT_FOUND,FORBIDDEN" || entries[0]["paths"] != "repository.item,repository" {
		t.Fatalf("log entries %v, want one naming both errors:\n%s", entries, logBuf.String())
	}
}
