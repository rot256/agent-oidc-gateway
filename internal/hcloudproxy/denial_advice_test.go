package hcloudproxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// denialBody is a Bastion instance denial as the agent receives it.
type denialBody struct {
	Error struct {
		Code    string     `json:"code"`
		Message string     `json:"message"`
		Need    []wireNeed `json:"need"`
	} `json:"error"`
}

func decodeDenial(t *testing.T, rec *httptest.ResponseRecorder, status int) denialBody {
	t.Helper()
	var got denialBody
	if rec.Code != status || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("response = %d %q, want a %d JSON denial", rec.Code, rec.Body.String(), status)
	}
	return got
}

// A resource outside a label-scoped grant is a scope denial: policy would
// grant the pair the agent holds, so the message does not tell it to ask
// the human.
func TestScopeDenialDoesNotSayAskTheHuman(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/12/actions/poweroff", tok, "")
	got := decodeDenial(t, rec, http.StatusForbidden)
	if got.Error.Code != "permission_denied" || len(got.Error.Need) != 0 || strings.Contains(got.Error.Message, "ask the human") {
		t.Fatalf("env=prod server under env=dev grant: error = %+v, want permission_denied without ask the human", got.Error)
	}
}

// A zone named in the path outside the agent's DNS grant is a missing
// zone-wide DNS grant on that zone, with the gw add command.
func TestDNSZoneOutsideGrantNamesZone(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/hcloud/staging/v1/zones/other.org/actions/change_ttl", `{"ttl":600}`},
		{http.MethodGet, "/hcloud/staging/v1/zones/other.org", ""},
	} {
		rec := h.do(tc.method, tc.path, tok, tc.body)
		got := decodeDenial(t, rec, http.StatusForbidden)
		want := wireNeed{Permission: "hcloud:dns", Target: "staging/other.org"}
		if got.Error.Code != "grant_missing" || len(got.Error.Need) != 1 || got.Error.Need[0] != want ||
			!strings.HasSuffix(got.Error.Message, "; run: gw add 'hcloud:dns=staging/other.org'") {
			t.Fatalf("%s %s: error = %+v, want grant_missing naming %+v", tc.method, tc.path, got.Error, want)
		}
	}
}

// A request no grant can allow (a body field outside the reviewed
// allowlist) says to ask the human.
func TestRefusedRequestSaysAskTheHuman(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, `{"bogus":1}`)
	got := decodeDenial(t, rec, http.StatusForbidden)
	if got.Error.Code != "permission_denied" || !strings.HasSuffix(got.Error.Message, policyRefusedAdvice) {
		t.Fatalf("unknown body field: error = %+v, want permission_denied ending %q", got.Error, policyRefusedAdvice)
	}
}

// A Hetzner API operation Bastion does not support says so; a human
// cannot lift it either.
func TestUnsupportedRouteSaysNotSupported(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	rec := h.do(http.MethodGet, "/hcloud/staging/v1/no_such_collection", tok, "")
	got := decodeDenial(t, rec, http.StatusForbidden)
	if !strings.Contains(got.Error.Message, "does not support") || strings.Contains(got.Error.Message, "ask the human") {
		t.Fatalf("unsupported route: message = %q, want not supported without ask the human", got.Error.Message)
	}
}

// A Storage Box denial names the Storage Box permission it needs, the same
// one need carries.
func TestStorageBoxDenialNamesStoragePermission(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging"})
	rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes", tok,
		`{"name":"b","location":"fsn1","storage_box_type":"bx11","password":"ExamplePassword123!"}`)
	got := decodeDenial(t, rec, http.StatusForbidden)
	if len(got.Error.Need) != 1 || got.Error.Need[0].Permission != "hetzner:storage:dangerous" ||
		!strings.Contains(got.Error.Message, "requires hetzner:storage:dangerous") || strings.Contains(got.Error.Message, "hcloud:") {
		t.Fatalf("storage box create without dangerous: error = %+v, want hetzner:storage:dangerous in message and need", got.Error)
	}
}
