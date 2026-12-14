package ghproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestGraphQLRepositoryBoundary(t *testing.T) {
	proxy := testGateway(t, fakeRepo, "REPO123", fakeToken, "https://api.github.com", "https://github.com",
		roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var got graphRequest
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Error(err)
			}
			if !strings.Contains(got.Query, "followRenames: false") || strings.Contains(got.Query, "parent {") {
				t.Errorf("unsafe forwarded GraphQL query %q", got.Query)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}))
	proxy.grants.replace(testGrants(t, fakeRepo, "agent/spike/*"))
	for _, test := range []struct {
		name, query string
		vars        map[string]any
		status      int
	}{
		{
			name: "same repo through fragment; parent edge removed",
			query: `query($name: String!) { x: repository(owner:"Acme", name:$name) {
				...ReadName parent { issues(first:10) { nodes { title } } }
			} } fragment ReadName on Repository { name }`,
			vars: map[string]any{"name": "Widgets"}, status: http.StatusOK,
		},
		{
			name: "foreign repository in variable and alias",
			query: `query($name: String!) { x: repository(owner:"Acme", name:$name) {
				...ReadName
			} } fragment ReadName on Repository { name }`,
			vars: map[string]any{"name": "other"}, status: http.StatusForbidden,
		},
		{
			name:   "global ID",
			query:  `{ node(id: "R_ungranted") { ... on Repository { nameWithOwner } } }`,
			status: http.StatusForbidden,
		},
		{
			name: "repo connection escape through fragment",
			query: `{ repository(owner:"Acme",name:"Widgets") { ...Side } }
				fragment Side on Repository { forks(first:10) { nodes { name } } }`,
			status: http.StatusForbidden,
		},
		{
			name: "second operation",
			query: `query A { repository(owner:"Acme",name:"Widgets") { name } }
				query B { repository(owner:"Acme",name:"other") { name } }`,
			status: http.StatusBadRequest,
		},
		{
			name:   "merge queue mutation",
			query:  `mutation { enqueuePullRequest(input: {pullRequestId:"PR42"}) { clientMutationId } }`,
			status: http.StatusForbidden,
		},
		{
			name:   "schema error",
			query:  `{ repository(owner:"Acme",name:"Widgets") { inventedField } }`,
			status: http.StatusBadRequest,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, err := json.Marshal(graphRequest{Query: test.query, Variables: test.vars})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			proxy.ServeHTTP(rec, callerRequest(http.MethodPost, "https://api.github.com/graphql", bytes.NewReader(b)))
			if rec.Code != test.status {
				t.Fatalf("status %d, want %d", rec.Code, test.status)
			}
		})
	}
}

func TestRevocationCancelsInFlightTransport(t *testing.T) {
	entered, finished := make(chan struct{}), make(chan struct{})
	proxy := testGateway(t, fakeRepo, "REPO123", fakeToken, "https://api.github.com", "https://github.com",
		roundTripFunc(func(r *http.Request) (*http.Response, error) {
			close(entered)
			<-r.Context().Done()
			if !errors.Is(r.Context().Err(), context.Canceled) {
				t.Errorf("expected revocation cancellation, got %v", r.Context().Err())
			}
			return nil, r.Context().Err()
		}))
	proxy.grants.replace(testGrants(t, fakeRepo, "agent/spike/*"))
	go func() {
		defer close(finished)
		proxy.ServeHTTP(httptest.NewRecorder(), callerRequest(http.MethodGet, "https://api.github.com/repos/"+fakeRepo, nil))
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy request did not reach upstream transport")
	}
	proxy.grants.replace(nil)
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("revocation left an upstream transport active")
	}
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, callerRequest(http.MethodGet, "https://api.github.com/repos/"+fakeRepo, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("same stand-in after revocation returned %d", rec.Code)
	}
}

func TestRejectRedirectWithoutDisclosingLocation(t *testing.T) {
	proxy := testGateway(t, fakeRepo, "REPO123", fakeToken, "https://api.github.com", "https://github.com",
		roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{
				"Location": []string{"https://storage.invalid/blob?signature=canary"},
			}, Body: http.NoBody}, nil
		}))
	proxy.grants.replace(testGrants(t, fakeRepo, "agent/spike/*"))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, callerRequest(http.MethodGet, "https://api.github.com/repos/"+fakeRepo, nil))
	if rec.Code != http.StatusBadGateway || rec.Header().Get("Location") != "" || strings.Contains(rec.Body.String(), "signature") {
		t.Fatalf("unexpected redirect response %d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
}

func callerRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.TLS.ServerName = r.Host
	r.Header.Set("Authorization", "Bearer "+standIn)
	return r
}
