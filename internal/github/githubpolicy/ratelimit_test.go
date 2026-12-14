package githubpolicy

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// The repository lookup runs before every GitHub operation, so it is often
// the first request GitHub rate limits. A rate-limited lookup is a typed
// rate limit carrying GitHub's wait, and a redirect (renamed or transferred
// repository) is a typed move, as GitHub answers them.
func TestRepoResolverRateLimitAndMove(t *testing.T) {
	const token = "fixture-token"
	reset := strconv.FormatInt(time.Now().Add(90*time.Second).Unix(), 10)
	for _, tc := range []struct {
		name         string
		status       int
		header       map[string]string
		body         string
		minWait      time.Duration
		maxWait      time.Duration
		limited      bool
		moved        bool
		notFound     bool
		lookupFailed bool
	}{
		{
			name: "primary limit 403", status: http.StatusForbidden,
			header:  map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset},
			body:    `{"message":"API rate limit exceeded for installation ID 1.","documentation_url":"https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"}`,
			limited: true, minWait: 80 * time.Second, maxWait: 91 * time.Second,
		},
		{
			name: "primary limit 429", status: http.StatusTooManyRequests,
			header:  map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset},
			limited: true, minWait: 80 * time.Second, maxWait: 91 * time.Second,
		},
		{
			name: "secondary limit with retry-after", status: http.StatusForbidden,
			header:  map[string]string{"Retry-After": "60", "X-RateLimit-Remaining": "4321"},
			body:    `{"message":"You have exceeded a secondary rate limit. Please wait a few minutes before you try again."}`,
			limited: true, minWait: time.Minute, maxWait: time.Minute,
		},
		{
			name: "429 without headers", status: http.StatusTooManyRequests,
			limited: true, minWait: time.Minute, maxWait: time.Minute,
		},
		{name: "plain 403", status: http.StatusForbidden, header: map[string]string{"X-RateLimit-Remaining": "4999"}},
		{name: "renamed or transferred", status: http.StatusMovedPermanently, header: map[string]string{"Location": "/repositories/123"}, moved: true, notFound: true},
		{name: "permanent redirect 308", status: http.StatusPermanentRedirect, header: map[string]string{"Location": "/repositories/123"}, moved: true, notFound: true},
		// A temporary redirect is for this request only: the repository
		// did not move, and the lookup could not confirm it.
		{name: "temporary redirect 307", status: http.StatusTemporaryRedirect, header: map[string]string{"Location": "/repositories/123"}, lookupFailed: true},
		{name: "found 302", status: http.StatusFound, header: map[string]string{"Location": "/repositories/123"}, lookupFailed: true},
		{name: "not found", status: http.StatusNotFound, notFound: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer fake.Close()
			resolve := newRepoResolver(GitHubConfig{Token: secret.New(token), APIBaseURL: fake.URL}, fake.Client().Transport)
			_, err := resolve(t.Context(), "Acme/Widgets")
			var limited *RateLimitError
			if errors.As(err, &limited) != tc.limited || errors.Is(err, ErrRepoMoved) != tc.moved || errors.Is(err, ErrRepoNotFound) != tc.notFound {
				t.Fatalf("resolve error = %v, want limited=%v moved=%v not found=%v", err, tc.limited, tc.moved, tc.notFound)
			}
			if tc.limited {
				if !errors.Is(err, ErrRepoLookupFailed) || limited.RetryAfter < tc.minWait || limited.RetryAfter > tc.maxWait {
					t.Fatalf("rate limit = %v (lookup failed %v), want wait in [%v, %v]", limited.RetryAfter, errors.Is(err, ErrRepoLookupFailed), tc.minWait, tc.maxWait)
				}
			}
			if tc.lookupFailed && !errors.Is(err, ErrRepoLookupFailed) {
				t.Fatalf("resolve error = %v, want a failed lookup", err)
			}
			var status *RepoLookupStatusError
			if tc.name == "plain 403" && (!errors.As(err, &status) || status.StatusCode != http.StatusForbidden || !errors.Is(err, ErrRepoLookupRefused)) {
				t.Fatalf("plain 403 = %v, want a refused lookup", err)
			}
			if tc.name != "plain 403" && errors.Is(err, ErrRepoLookupRefused) {
				t.Fatalf("%s = %v, not a refused lookup", tc.name, err)
			}
		})
	}
}

func TestRateLimitWait(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	header := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Set(kv[i], kv[i+1])
		}
		return h
	}
	for _, tc := range []struct {
		name    string
		status  int
		header  http.Header
		want    time.Duration
		limited bool
	}{
		{"reset in 31s", http.StatusForbidden, header("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1800000031"), 31 * time.Second, true},
		{"exhausted quota waits for its reset despite a shorter retry-after", http.StatusForbidden, header("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1800000031", "Retry-After", "5"), 31 * time.Second, true},
		{"longer retry-after outlasts the reset", http.StatusTooManyRequests, header("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1800000031", "Retry-After", "90"), 90 * time.Second, true},
		{"retry-after with quota left", http.StatusForbidden, header("X-RateLimit-Remaining", "12", "X-RateLimit-Reset", "1800000031", "Retry-After", "5"), 5 * time.Second, true},
		{"secondary retry-after beyond an hour", http.StatusForbidden, header("Retry-After", "5400"), 90 * time.Minute, true},
		{"reset already passed", http.StatusForbidden, header("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1799999000"), time.Second, true},
		{"reset beyond a day", http.StatusTooManyRequests, header("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1800999999"), 24 * time.Hour, true},
		{"unparsable retry-after on 429", http.StatusTooManyRequests, header("Retry-After", "soon"), time.Minute, true},
		{"reset without exhausted quota ignored", http.StatusTooManyRequests, header("X-RateLimit-Remaining", "10", "X-RateLimit-Reset", "1800000031"), time.Minute, true},
		{"403 with quota left", http.StatusForbidden, header("X-RateLimit-Remaining", "10"), 0, false},
		{"500", http.StatusInternalServerError, header("Retry-After", "5"), 0, false},
	} {
		got, limited := RateLimitWait(tc.status, tc.header, now)
		if got != tc.want || limited != tc.limited {
			t.Errorf("%s: RateLimitWait = %v, %v, want %v, %v", tc.name, got, limited, tc.want, tc.limited)
		}
	}
}
