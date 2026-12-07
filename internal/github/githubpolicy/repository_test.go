package githubpolicy

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepoResolver(t *testing.T) {
	const token = "fixture-token"
	for _, tc := range []struct {
		name, body string
		status     int
		want       int64
		invalid    bool
	}{
		{name: "canonical spelling", body: `{"id":123,"full_name":"Acme/Widgets"}`, status: http.StatusOK, want: 123},
		{name: "wrong case", body: `{"id":123,"full_name":"acme/widgets"}`, status: http.StatusOK, invalid: true},
		{name: "renamed", body: `{"id":123,"full_name":"Acme/Renamed"}`, status: http.StatusOK, invalid: true},
		{name: "redirect", status: http.StatusMovedPermanently, invalid: true},
		{name: "missing ID", body: `{"full_name":"Acme/Widgets"}`, status: http.StatusOK},
		{name: "not found", status: http.StatusNotFound, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/repos/Acme/Widgets" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Errorf("unexpected lookup request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Location", "/should-not-follow")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer fake.Close()
			resolve := newRepoResolver(GitHubConfig{Token: token, APIBaseURL: fake.URL}, fake.Client().Transport)
			id, err := resolve(t.Context(), "Acme/Widgets")
			if id != tc.want || (err == nil) != (tc.want > 0) || errors.Is(err, ErrRepoNotFound) != tc.invalid {
				t.Fatalf("resolve = %d, %v, want ID %d", id, err, tc.want)
			}
		})
	}
}
