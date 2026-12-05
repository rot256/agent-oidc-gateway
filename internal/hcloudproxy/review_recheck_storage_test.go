package hcloudproxy

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

const hz = "/hetzner/staging/v1"

func TestRecheckStorageBox(t *testing.T) {
	h := newTestHarness(t)
	w, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging[env=dev]"})
	runProbes(t, h, w, []probe{
		{"F5b subaccount create", "POST", hz + "/storage_boxes/300/subaccounts", `{"home_directory":"/","password":"Attacker-Chosen-1!"}`, "deny"},
		{"box create", "POST", hz + "/storage_boxes", `{"name":"b","storage_box_type":"bx11","location":"fsn1","password":"x"}`, "deny"},
		{"reset_password", "POST", hz + "/storage_boxes/300/actions/reset_password", `{"password":"x"}`, "deny"},
		{"access settings", "POST", hz + "/storage_boxes/300/actions/update_access_settings", `{"reachable_externally":true}`, "deny"},
		{"subaccount home dir", "POST", hz + "/storage_boxes/300/subaccounts/1/actions/change_home_directory", `{"home_directory":"/"}`, "deny"},
		{"subaccount access", "POST", hz + "/storage_boxes/300/subaccounts/1/actions/update_access_settings", `{"readonly":false}`, "deny"},
		{"box extra label", "PUT", hz + "/storage_boxes/300", `{"labels":{"env":"dev","app":"x"}}`, "deny"},
		{"box unknown key", "PUT", hz + "/storage_boxes/300", `{"Password":"x"}`, "deny"},
		{"snapshot on prod box", "POST", hz + "/storage_boxes/302/snapshots", `{}`, "deny"},
		{"snapshot ok", "POST", hz + "/storage_boxes/300/snapshots", `{}`, "allow"},
	})
	mixed, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging[env=dev]"},
		credservice.PairInput{Permission: "hetzner:storage:dangerous", Target: "staging"})
	runProbes(t, h, mixed, []probe{
		{"F9 storage dangerous prod", "POST", hz + "/storage_boxes/302/actions/reset_password", `{"password":"x"}`, "deny"},
		{"F9 subaccount on prod box", "POST", hz + "/storage_boxes/302/subaccounts", `{"home_directory":"/","password":"x"}`, "deny"},
		{"subaccount dev", "POST", hz + "/storage_boxes/300/subaccounts", `{"home_directory":"/","password":"x"}`, "allow"},
	})
	// A Cloud dangerous grant must not unlock Storage Box dangerous routes.
	cross, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging"},
		credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})
	runProbes(t, h, cross, []probe{
		{"cross-api dangerous", "POST", hz + "/storage_boxes/300/actions/reset_password", `{"password":"x"}`, "deny"},
	})
}

// N4: PUT on a Storage Box snapshot or subaccount compares the new labels
// with the child's own labels, and still requires the parent box in scope.
func TestRecheckStorageChildLabels(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/storage_boxes", 303, "dev-box-2", map[string]string{"env": "dev", "owner": "ops"}, nil)
	h.api.seed("staging", "/storage_boxes/303/snapshots", 7, "snap", map[string]string{"env": "dev", "retention": "legal-hold"}, nil)
	h.api.seed("staging", "/storage_boxes/303/subaccounts", 9, "sub", map[string]string{"team": "a"}, nil)
	h.api.seed("staging", "/storage_boxes/302/snapshots", 8, "prod-snap", map[string]string{"env": "dev"}, nil)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging[env=dev]"})

	runProbes(t, h, tok, []probe{
		// Replacing the child's labels with the parent's drops a label set by someone else.
		{"snapshot: parent labels", "PUT", hz + "/storage_boxes/303/snapshots/7", `{"labels":{"env":"dev","owner":"ops"}}`, "deny"},
		{"snapshot: drop foreign label", "PUT", hz + "/storage_boxes/303/snapshots/7", `{"labels":{"env":"dev"}}`, "deny"},
		{"snapshot: drop ownership label", "PUT", hz + "/storage_boxes/303/snapshots/7", `{"labels":{"retention":"legal-hold"}}`, "deny"},
		{"snapshot: own labels unchanged", "PUT", hz + "/storage_boxes/303/snapshots/7", `{"labels":{"env":"dev","retention":"legal-hold"},"description":"d"}`, "allow"},
		{"snapshot: description only", "PUT", hz + "/storage_boxes/303/snapshots/7", `{"description":"d"}`, "allow"},
		// A child without an ownership label is scoped by its parent.
		{"subaccount: keep labels", "PUT", hz + "/storage_boxes/303/subaccounts/9", `{"labels":{"team":"a"},"name":"n"}`, "allow"},
		{"subaccount: add ownership label", "PUT", hz + "/storage_boxes/303/subaccounts/9", `{"labels":{"team":"a","env":"dev"}}`, "allow"},
		{"subaccount: parent labels", "PUT", hz + "/storage_boxes/303/subaccounts/9", `{"labels":{"env":"dev","owner":"ops"}}`, "deny"},
		{"subaccount: change foreign label", "PUT", hz + "/storage_boxes/303/subaccounts/9", `{"labels":{"team":"b"}}`, "deny"},
		// The parent must still be in scope, and the child must belong to it.
		{"snapshot under prod box", "PUT", hz + "/storage_boxes/302/snapshots/8", `{"labels":{"env":"dev"}}`, "deny"},
		{"snapshot of another box", "PUT", hz + "/storage_boxes/300/snapshots/7", `{"description":"d"}`, "deny"},
	})
}

// Astra recheck 5: label injection on scoped dangerous subaccount requests is
// limited to the collection create route, and every forwarded body matches
// the route allowlist.
func TestRecheckSubaccountActionBodiesNotRewritten(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:dangerous", Target: "staging[env=dev]"})
	for _, tc := range []struct{ path, body string }{
		{"/storage_boxes/300/subaccounts/1/actions/change_home_directory", `{"home_directory":"/data"}`},
		{"/storage_boxes/300/subaccounts/1/actions/reset_subaccount_password", `{"password":"Example-Password-1!"}`},
		{"/storage_boxes/300/subaccounts/1/actions/update_access_settings", `{"readonly":true}`},
	} {
		w := mustForward(t, h, "POST", hz+tc.path, tok, tc.body)
		if strings.Contains(w.Body, "labels") {
			t.Errorf("%s: labels injected into an action body: %s", tc.path, w.Body)
		}
	}
	w := mustForward(t, h, "POST", hz+"/storage_boxes/300/subaccounts", tok, `{"home_directory":"/","password":"Example-Password-1!"}`)
	if !strings.Contains(w.Body, `"labels":{"env":"dev"}`) {
		t.Errorf("subaccount create lost its ownership label: %s", w.Body)
	}
}
