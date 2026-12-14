package githubpolicy

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func TestRepoResolver(t *testing.T) {
	const token = "fixture-token"
	for _, tc := range []struct {
		name, body string
		slug       string // requested name; default Acme/Widgets
		status     int
		want       int64
		invalid    bool
	}{
		{name: "canonical spelling", body: `{"id":123,"full_name":"Acme/Widgets"}`, status: http.StatusOK, want: 123},
		// GitHub resolves names case-insensitively and answers with its
		// canonical spelling; grant targets are lowercased.
		{name: "lowercase request", slug: "acme/widgets", body: `{"id":123,"full_name":"Acme/Widgets"}`, status: http.StatusOK, want: 123},
		{name: "other case request", slug: "ACME/widgets", body: `{"id":123,"full_name":"Acme/Widgets"}`, status: http.StatusOK, want: 123},
		{name: "renamed", body: `{"id":123,"full_name":"Acme/Renamed"}`, status: http.StatusOK, invalid: true},
		{name: "redirect", status: http.StatusMovedPermanently, invalid: true},
		{name: "missing ID", body: `{"full_name":"Acme/Widgets"}`, status: http.StatusOK},
		{name: "not found", status: http.StatusNotFound, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || !strings.EqualFold(r.URL.Path, "/repos/Acme/Widgets") || r.Header.Get("Authorization") != "Bearer "+token {
					t.Errorf("unexpected lookup request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Location", "/should-not-follow")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer fake.Close()
			resolve := newRepoResolver(GitHubConfig{Token: secret.New(token), APIBaseURL: fake.URL}, fake.Client().Transport)
			slug := cmp.Or(tc.slug, "Acme/Widgets")
			id, err := resolve(t.Context(), slug)
			if id != tc.want || (err == nil) != (tc.want > 0) || errors.Is(err, ErrRepoNotFound) != tc.invalid {
				t.Fatalf("resolve = %d, %v, want ID %d", id, err, tc.want)
			}
		})
	}
}

func TestRepoIdentityResolverDefaultBranch(t *testing.T) {
	const token = "fixture-token"
	for _, tc := range []struct {
		name       string
		body       string
		wantID     int64
		wantBranch string
		wantWarn   bool
	}{
		{name: "with default branch", body: `{"id":123,"full_name":"Acme/Widgets","default_branch":"main"}`, wantID: 123, wantBranch: "main"},
		{name: "with hash in default branch", body: `{"id":123,"full_name":"Acme/Widgets","default_branch":"fix#42"}`, wantID: 123, wantBranch: "fix#42"},
		{name: "omitted default branch", body: `{"id":123,"full_name":"Acme/Widgets"}`, wantID: 123, wantBranch: ""},
		{name: "invalid default branch ignored", body: `{"id":123,"full_name":"Acme/Widgets","default_branch":"../bad"}`, wantID: 123, wantBranch: "", wantWarn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, tc.body)
			}))
			defer fake.Close()
			var logBuf bytes.Buffer
			resolve := NewRepoIdentityResolverTransport(GitHubConfig{Token: secret.New(token), APIBaseURL: fake.URL}, fake.Client().Transport, auditlog.New(&logBuf, 10))
			got, err := resolve(t.Context(), "Acme/Widgets")
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if got.ID != tc.wantID || got.DefaultBranch != tc.wantBranch {
				t.Fatalf("resolve = %+v, want {ID:%d DefaultBranch:%q}", got, tc.wantID, tc.wantBranch)
			}
			logged := strings.Contains(logBuf.String(), "github_invalid_default_branch")
			if logged != tc.wantWarn {
				t.Fatalf("github_invalid_default_branch logged = %v, want %v (%s)", logged, tc.wantWarn, logBuf.String())
			}
		})
	}
}

func TestRepoIdentityResolverRejectsMalformedUTF8AndSurrogates(t *testing.T) {
	const token = "fixture-token"
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "raw_invalid_utf8", body: "{\"id\":123,\"full_name\":\"Acme/Widgets\",\"default_branch\":\"main\xff\"}"},
		{name: "unpaired_surrogate", body: `{"id":123,"full_name":"Acme/Widgets","default_branch":"\ud800"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer fake.Close()
			resolve := NewRepoIdentityResolverTransport(GitHubConfig{Token: secret.New(token), APIBaseURL: fake.URL}, fake.Client().Transport, nil)
			_, err := resolve(t.Context(), "Acme/Widgets")
			if !errors.Is(err, ErrInvalidRepoResponse) {
				t.Fatalf("resolve(%s) = %v, want ErrInvalidRepoResponse", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("resolve(%s) = %v, want *jsontext.SyntacticError", tc.name, err)
			}
		})
	}
}
