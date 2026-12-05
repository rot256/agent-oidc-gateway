package hcloudproxy

import (
	"strings"
	"testing"
)

// (c) (was TestR3Hole_StorageChildParentNotChecked): every child route checks
// that the child belongs to the box in the path.
func TestR3StorageChildMustBelongToBox(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hetzner:storage:write", "staging[env=dev]"), pi("hetzner:storage:dangerous", "staging[env=dev]"))
	all, _, _ := h.grantToken(pi("hetzner:storage:write", "staging"), pi("hetzner:storage:dangerous", "staging"))
	h.api.seed("staging", "/storage_boxes/300/snapshots", 56, "s", map[string]string{}, map[string]any{"storage_box": int64(302)})
	h.api.seed("staging", "/storage_boxes/300/subaccounts", 67, "s", map[string]string{}, map[string]any{"storage_box": int64(302)})
	h.api.seed("staging", "/storage_boxes/300/snapshots", 57, "s", map[string]string{}, map[string]any{"storage_box": nil})
	for _, tk := range []string{tok, all} {
		// Children that do not exist under box 300.
		mustDeny(t, h, "DELETE", hz+"/storage_boxes/300/snapshots/55", tk, "")
		mustDeny(t, h, "DELETE", hz+"/storage_boxes/300/subaccounts/66", tk, "")
		mustDeny(t, h, "POST", hz+"/storage_boxes/300/subaccounts/66/actions/reset_subaccount_password", tk, `{"password":"Example-Password-1!"}`)
		mustDeny(t, h, "POST", hz+"/storage_boxes/300/actions/rollback_snapshot", tk, `{"snapshot":"55"}`)
		// Children that report another box, or none.
		mustDeny(t, h, "PUT", hz+"/storage_boxes/300/snapshots/56", tk, `{"description":"d"}`)
		mustDeny(t, h, "DELETE", hz+"/storage_boxes/300/snapshots/56", tk, "")
		mustDeny(t, h, "POST", hz+"/storage_boxes/300/actions/rollback_snapshot", tk, `{"snapshot":"56"}`)
		mustDeny(t, h, "POST", hz+"/storage_boxes/300/subaccounts/67/actions/update_access_settings", tk, `{"readonly":true}`)
		mustDeny(t, h, "PUT", hz+"/storage_boxes/300/snapshots/57", tk, `{"description":"d"}`)
		// Rollback references a snapshot by numeric ID only.
		mustDeny(t, h, "POST", hz+"/storage_boxes/300/actions/rollback_snapshot", tk, `{"snapshot":"my-snapshot"}`)
		mustDeny(t, h, "POST", hz+"/storage_boxes/300/actions/rollback_snapshot", tk, `{"snapshot":"05"}`)
		// Real children work.
		mustForward(t, h, "POST", hz+"/storage_boxes/300/actions/rollback_snapshot", tk, `{"snapshot":"5"}`)
		mustForward(t, h, "POST", hz+"/storage_boxes/300/subaccounts/1/actions/update_access_settings", tk, `{"readonly":true}`)
		mustForward(t, h, "PUT", hz+"/storage_boxes/300/snapshots/5", tk, `{"description":"d"}`)
	}
}

// A child whose labels field is null or missing is not evidence of "no labels".
func TestR3StorageChildLabelsMustBeAMap(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hetzner:storage:write", "staging[env=dev]"))
	h.api.seed("staging", "/storage_boxes/300/snapshots", 58, "s", nil, map[string]any{"labels": nil})
	mustDeny(t, h, "PUT", hz+"/storage_boxes/300/snapshots/58", tok, `{"labels":{"env":"dev"}}`)
	h.api.seed("staging", "/storage_boxes/300/snapshots", 58, "s", map[string]string{}, nil)
	mustForward(t, h, "PUT", hz+"/storage_boxes/300/snapshots/58", tok, `{"labels":{}}`)
}

// R1 for Storage Boxes (was part of TestR3Hole_WriteAllRelabelsIntoScopedDangerous).
func TestR3StorageWriteAllCannotRelabelIntoScopedDangerous(t *testing.T) {
	h := newTestHarnessWithConfig(t, nil, reserveTeamLabel)
	st, _, _ := h.grantToken(pi("hetzner:storage:write", "staging"), pi("hetzner:storage:dangerous", "staging[env=dev]"))
	mustDeny(t, h, "POST", hz+"/storage_boxes/302/actions/reset_password", st, `{"password":"Example-Password-1!"}`)
	mustDeny(t, h, "PUT", hz+"/storage_boxes/302", st, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "PUT", hz+"/storage_boxes/301", st, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "PUT", hz+"/storage_boxes/302/snapshots/5", st, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "POST", hz+"/storage_boxes/302/actions/reset_password", st, `{"password":"Example-Password-1!"}`)
	mustForward(t, h, "PUT", hz+"/storage_boxes/302", st, `{"labels":{"env":"prod","app":"a"}}`)
	// Both APIs share the configured reserved label keys.
	mixed, _, _ := h.grantToken(pi("hetzner:storage:write", "staging"), pi("hcloud:dangerous", "staging[team=a]"))
	mustDeny(t, h, "PUT", hz+"/storage_boxes/301", mixed, `{"labels":{"team":"a"}}`)
	// Scoped dangerous injecting its own label on subaccount creation is allowed.
	d, _, _ := h.grantToken(pi("hetzner:storage:dangerous", "staging[env=dev]"))
	w := mustForward(t, h, "POST", hz+"/storage_boxes/300/subaccounts", d, `{"home_directory":"/","password":"Example-Password-1!"}`)
	if !strings.Contains(w.Body, `"env":"dev"`) {
		t.Errorf("ownership label not injected: %s", w.Body)
	}
}

func TestR3PostCheckNoFalseAlertsStorage(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/storage_boxes/300/snapshots", 7, "snap", map[string]string{}, nil)
	st, _, _ := h.grantToken(pi("hetzner:storage:write", "staging[env=dev]"), pi("hetzner:storage:dangerous", "staging[env=dev]"))
	for _, c := range []postCheckCase{
		{st, "POST", hz + "/storage_boxes/300/snapshots", `{"description":"d"}`},
		{st, "PUT", hz + "/storage_boxes/300/snapshots/7", `{"description":"d"}`},
		{st, "POST", hz + "/storage_boxes/300/actions/rollback_snapshot", `{"snapshot":"7"}`},
		{st, "DELETE", hz + "/storage_boxes/300/snapshots/7", ``},
		{st, "POST", hz + "/storage_boxes/300/subaccounts", `{"home_directory":"/","password":"Example-Password-1!"}`},
		{st, "POST", hz + "/storage_boxes", `{"name":"b","storage_box_type":"bx11","location":"fsn1","password":"Example-Password-1!"}`},
	} {
		h.logBuf.Reset()
		w, code, resp := h.forwarded(c.m, c.p, c.tok, c.b)
		if w == nil {
			t.Errorf("%s %s denied: %d %s", c.m, c.p, code, resp)
			continue
		}
		if l := h.logBuf.String(); strings.Contains(l, "hcloud_post_dispatch_scope_mismatch") {
			t.Errorf("%s %s: false alert: %s", c.m, c.p, l)
		}
	}
}
