package github

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestPRReviewActionsAndSelfApprovalTypedError(t *testing.T) {
	const repo = "acme/widgets"
	repoID := githubrepo.ID(repo)
	mgr := newLiveManager(t)
	peer, id := reviewAgent(t, mgr)

	var (
		gotEvent  string
		gotBody   string
		gotAuth   string
		reviewRes func(w http.ResponseWriter, req struct {
			Event string `json:"event"`
			Body  string `json:"body"`
		})
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath+"/pulls/7":
			repoObj := map[string]any{"id": repoID, "full_name": repo}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 7, "title": "PR", "state": "open",
				"head": map[string]any{"ref": "other/branch", "sha": concHeadSHA, "repo": repoObj},
				"base": map[string]any{"ref": "main", "sha": concHeadSHA, "repo": repoObj},
			})
		case r.Method == http.MethodPost && r.URL.Path == concRepoPath+"/pulls/7/reviews":
			var req struct {
				Event string `json:"event"`
				Body  string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotEvent, gotBody = req.Event, req.Body
			if reviewRes != nil {
				reviewRes(w, req)
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       9001,
				"state":    "APPROVED",
				"html_url": "https://github.com/acme/widgets/pull/7#pullrequestreview-9001",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
	h := mgr.AgentHandler(svc.AgentOperations())

	// 1. Without grant -> HTTP 403 grant_missing requiring github:pull-requests:write.
	w := reviewCall(t, h, peer, api.PRReview, `{"repo":"acme/widgets","number":7,"event":"APPROVE"}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"permission":"github:pull-requests:write"`) {
		t.Fatalf("pr-review without grant = %d %s", w.Code, w.Body)
	}

	// Grant github:pull-requests:write on acme/widgets.
	grantLive(t, mgr, id, [2]string{"github:pull-requests:write", repo})

	// 2. Invalid event and blank body for COMMENT / REQUEST_CHANGES -> 400 invalid_input.
	for _, body := range []string{
		`{"repo":"acme/widgets","number":7,"event":"DISMISS"}`,
		`{"repo":"acme/widgets","number":7,"event":"COMMENT"}`,
		`{"repo":"acme/widgets","number":7,"event":"COMMENT","body":"   "}`,
		`{"repo":"acme/widgets","number":7,"event":"REQUEST_CHANGES","body":""}`,
		`{"repo":"acme/widgets","number":0,"event":"APPROVE"}`,
	} {
		w := reviewCall(t, h, peer, api.PRReview, body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"invalid_input"`) {
			t.Errorf("invalid payload %s = %d %s", body, w.Code, w.Body)
		}
	}

	// 3. APPROVE without body succeeds using the main GitHub token.
	w = reviewCall(t, h, peer, api.PRReview, `{"repo":"acme/widgets","number":7,"event":"APPROVE"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("APPROVE without body = %d %s", w.Code, w.Body)
	}
	if gotEvent != api.PRReviewEventApprove || gotBody != "" || !strings.HasPrefix(gotAuth, "Bearer ") {
		t.Fatalf("unexpected upstream APPROVE call: event=%q body=%q auth=%q", gotEvent, gotBody, gotAuth)
	}

	// 4. COMMENT and REQUEST_CHANGES with body succeed.
	reviewRes = func(w http.ResponseWriter, req struct {
		Event string `json:"event"`
		Body  string `json:"body"`
	}) {
		state := "COMMENTED"
		if req.Event == api.PRReviewEventRequestChanges {
			state = "CHANGES_REQUESTED"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":       9002,
			"state":    state,
			"html_url": "https://github.com/acme/widgets/pull/7#pullrequestreview-9002",
		})
	}
	for _, tc := range []struct {
		event, body, wantState string
	}{
		{api.PRReviewEventComment, "Looks reasonable", "COMMENTED"},
		{api.PRReviewEventRequestChanges, "Please add a test", "CHANGES_REQUESTED"},
	} {
		payload, _ := json.Marshal(api.PRReviewInput{Repo: repo, Number: 7, Event: tc.event, Body: tc.body})
		w = reviewCall(t, h, peer, api.PRReview, string(payload))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"`+tc.wantState+`"`) {
			t.Fatalf("%s = %d %s", tc.event, w.Code, w.Body)
		}
		if gotEvent != tc.event || gotBody != tc.body {
			t.Fatalf("upstream %s got event=%q body=%q", tc.event, gotEvent, gotBody)
		}
	}

	// 5. GitHub 422 "Can not approve your own pull request" (string and object errors array)
	//    returns typed ErrSelfApprovalNotAllowed and HTTP 422 self_approval_not_allowed.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{
			name: "string errors array",
			body: map[string]any{
				"message": "Unprocessable Entity",
				"errors":  []string{"Can not approve your own pull request"},
			},
		},
		{
			name: "object errors array",
			body: map[string]any{
				"message": "Validation Failed",
				"errors":  []map[string]any{{"message": "Cannot approve your own pull request"}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reviewRes = func(w http.ResponseWriter, _ struct {
				Event string `json:"event"`
				Body  string `json:"body"`
			}) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(tc.body)
			}
			_, err := svc.PRReview(t.Context(), PRReviewInput{
				Identity: id,
				Repo:     repo,
				Number:   7,
				Event:    api.PRReviewEventApprove,
			})
			if !errors.Is(err, ErrSelfApprovalNotAllowed) {
				t.Fatalf("PRReview err = %v, want ErrSelfApprovalNotAllowed", err)
			}
			w := reviewCall(t, h, peer, api.PRReview, `{"repo":"acme/widgets","number":7,"event":"APPROVE"}`)
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"code":"self_approval_not_allowed"`) {
				t.Fatalf("HTTP self-approval = %d %s", w.Code, w.Body)
			}
		})
	}

	// 6. Other GitHub 422 validation errors map to 400 upstream_rejected, not self_approval_not_allowed.
	reviewRes = func(w http.ResponseWriter, _ struct {
		Event string `json:"event"`
		Body  string `json:"body"`
	}) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": "Unprocessable Entity",
			"errors":  []string{"User can only have one pending review per pull request"},
		})
	}
	w = reviewCall(t, h, peer, api.PRReview, `{"repo":"acme/widgets","number":7,"event":"APPROVE"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"upstream_rejected"`) {
		t.Fatalf("other 422 = %d %s", w.Code, w.Body)
	}
	_ = credservice.ErrAccessDenied
}
