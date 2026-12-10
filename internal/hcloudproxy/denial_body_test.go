package hcloudproxy

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// Policy denials use Hetzner's JSON error shape so hcloud prints the
// message (a plain-text body is shown only as a status code). A missing
// grant uses grant_missing, names the pair in need and ends the message
// with the gw add command; other denials keep a code for their status.
func TestPolicyDenialBody(t *testing.T) {
	h := newTestHarness(t)
	readTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	writeTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})

	type body struct {
		Error struct {
			Code    string                  `json:"code"`
			Message string                  `json:"message"`
			Need    []credservice.GrantNeed `json:"need"`
		} `json:"error"`
	}
	for _, tc := range []struct {
		name, method, path, tok, req string
		status                       int
		code, message, perm          string
	}{
		{
			name: "write", method: http.MethodPost, path: "/hcloud/staging/v1/servers/10/actions/poweroff", tok: readTok,
			status: http.StatusForbidden, code: "grant_missing", perm: "hcloud:write",
			message: "write operation requires hcloud:write grant; run: gw add 'hcloud:write=staging'",
		},
		{
			name: "dangerous", method: http.MethodPost, path: "/hcloud/staging/v1/images/10/actions/change_protection", tok: writeTok,
			req: `{"delete":false}`, status: http.StatusForbidden, code: "grant_missing", perm: "hcloud:dangerous",
			message: "dangerous operation requires hcloud:dangerous grant matching write scope; run: gw add 'hcloud:dangerous=staging'",
		},
		{
			name: "storage_read", method: http.MethodGet, path: "/hetzner/staging/v1/storage_boxes", tok: writeTok,
			status: http.StatusForbidden, code: "grant_missing", perm: "hetzner:storage:read",
			message: "grant does not permit read operations; run: gw add 'hetzner:storage:read=staging'",
		},
		{
			name: "refused", method: http.MethodGet, path: "/hcloud/staging/v1/servers", tok: readTok, req: `{"x":1}`,
			status: http.StatusBadRequest, code: "invalid_request", message: "request body is not allowed for this method",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := h.do(tc.method, tc.path, tc.tok, tc.req)
			var got body
			if rec.Code != tc.status || rec.Header().Get("Content-Type") != "application/json" ||
				json.Unmarshal(rec.Body.Bytes(), &got) != nil {
				t.Fatalf("%s %s = %d %q %s", tc.method, tc.path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
			}
			if got.Error.Code != tc.code || got.Error.Message != tc.message {
				t.Fatalf("error = %+v, want code %s message %q", got.Error, tc.code, tc.message)
			}
			if tc.perm == "" {
				if len(got.Error.Need) != 0 {
					t.Fatalf("need = %+v, want none", got.Error.Need)
				}
				return
			}
			if len(got.Error.Need) != 1 || got.Error.Need[0] != (credservice.GrantNeed{Permission: tc.perm, Target: "staging"}) {
				t.Fatalf("need = %+v, want %s=staging", got.Error.Need, tc.perm)
			}
		})
	}
}
