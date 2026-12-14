//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
)

// TestEnsureCanaryIssueFindsOriginal runs ensureCanaryIssue against a fake
// of GitHub's issue list with more issues than ten pages hold. GitHub lists
// issues newest first unless asked otherwise (sort=created,
// direction=desc), so the original canary issue, created by the first run,
// is only found when listed oldest first; otherwise the test would create
// a second canary issue.
func TestEnsureCanaryIssueFindsOriginal(t *testing.T) {
	const total = 1250
	var created, reopened atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const base = "/repos/gw-test-user/GW-Canary/issues"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base:
			q := r.URL.Query()
			if s := q.Get("sort"); s != "" && s != "created" {
				http.Error(w, "unexpected sort "+s, http.StatusBadRequest)
				return
			}
			perPage, _ := strconv.Atoi(q.Get("per_page"))
			page, _ := strconv.Atoi(q.Get("page"))
			if perPage <= 0 || page <= 0 {
				http.Error(w, "bad page", http.StatusBadRequest)
				return
			}
			// Issue 1 is the canary issue (closed); every later number
			// is a per-run write probe issue or pull request.
			numbers := make([]int, total)
			for i := range numbers {
				numbers[i] = i + 1
			}
			if q.Get("direction") != "asc" {
				slices.Reverse(numbers)
			}
			var out []map[string]any
			for i := (page - 1) * perPage; i < page*perPage && i < total; i++ {
				n := numbers[i]
				is := map[string]any{"number": n, "title": fmt.Sprintf("gw-canary write probe %d", n), "body": "other", "state": "closed", "user": map[string]any{"login": "gw-test-user"}}
				if n == 1 {
					is["title"] = canaryIssueTitle
					is["body"] = canaryIssueBody
				}
				if n%2 == 0 {
					is["pull_request"] = map[string]any{}
				}
				out = append(out, is)
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodPatch && r.URL.Path == base+"/1":
			reopened.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 1, "state": "open"})
		case r.Method == http.MethodPost && r.URL.Path == base:
			created.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": total + 1, "title": canaryIssueTitle})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	n, err := ensureCanaryIssue(t.Context(), srv.Client(), srv.URL, "token", "gw-test-user/GW-Canary")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || created.Load() != 0 || reopened.Load() != 1 {
		t.Fatalf("ensureCanaryIssue = #%d (created %d, reopened %d), want the original #1 reopened and none created", n, created.Load(), reopened.Load())
	}
}
