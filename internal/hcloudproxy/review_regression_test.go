package hcloudproxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func (h *testHarness) assertDenied(t *testing.T, method, path, tok, body string, wantCode int) {
	t.Helper()
	h.api.resetRequests()
	rec := h.do(method, path, tok, body)
	if rec.Code != wantCode {
		t.Fatalf("%s %s body=%s: got status %d (%s), want %d", method, path, body, rec.Code, rec.Body.String(), wantCode)
	}
	if writes := h.api.nonPreflightRequests(); len(writes) != 0 {
		t.Fatalf("%s %s denied (%d) but forwarded upstream writes: %+v", method, path, rec.Code, writes)
	}
}

// TestSecurityReviewRegressionsCloud turns every Cloud API finding from the
// Mythos (F1–F6, F8–F10, F13) and Astra (1–3, 5, 7, 9) security reviews into
// strict regression tests.
func TestSecurityReviewRegressionsCloud(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	writeAllTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	dangerDevTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})
	dangerAllTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})

	// F1 / Astra 1: Server create & rebuild image scope + SSH keys.
	t.Run("F1_and_Astra1_images_and_ssh_keys", func(t *testing.T) {
		// Out-of-scope snapshot by ID (81) or name ("other-img") denied.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"clone","server_type":"cx22","image":81}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"clone2","server_type":"cx22","image":"other-img"}`, http.StatusForbidden)
		// Out-of-scope backup (84, bound_to prod server 12) denied.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"clone3","server_type":"cx22","image":84}`, http.StatusForbidden)
		// Unknown image name denied.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"clone4","server_type":"cx22","image":"does-not-exist"}`, http.StatusForbidden)

		// Public system image ("ubuntu-24.04" or ID 82) allowed.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"sys","server_type":"cx22","image":"ubuntu-24.04"}`); rec.Code != http.StatusCreated {
			t.Fatalf("create with public system image = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"sys2","server_type":"cx22","image":82}`); rec.Code != http.StatusCreated {
			t.Fatalf("create with public system image ID = %d (%s), want 201", rec.Code, rec.Body.String())
		}

		// N1: booting from an in-scope snapshot or backup reads disk contents and
		// needs hcloud:dangerous in addition to write.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"snap","server_type":"cx22","image":"dev-img"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"bak","server_type":"cx22","image":83}`, http.StatusForbidden)

		// With write + dangerous on the same label: in-scope snapshot (80, by
		// name "dev-img") allowed and rewritten to immutable ID 80.
		writeDangerTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})
		h.api.resetRequests()
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", writeDangerTok,
			`{"name":"snap","server_type":"cx22","image":"dev-img"}`); rec.Code != http.StatusCreated {
			t.Fatalf("create with in-scope snapshot by name = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		writes := h.api.nonPreflightRequests()
		if len(writes) != 1 || !strings.Contains(writes[0].Body, `"image":80`) {
			t.Fatalf("expected private snapshot name rewritten to immutable ID 80, got %+v", writes)
		}

		// In-scope backup (83, bound_to dev server 10) allowed with dangerous.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", writeDangerTok,
			`{"name":"bak","server_type":"cx22","image":83}`); rec.Code != http.StatusCreated {
			t.Fatalf("create with in-scope backup = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		// ...but never an out-of-scope one, even with dangerous.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", writeDangerTok,
			`{"name":"bak","server_type":"cx22","image":84}`, http.StatusForbidden)

		// F1b: Labeled dangerous rebuild from out-of-scope snapshot (81) or prod backup (84) denied.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/rebuild", dangerDevTok,
			`{"image":81}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/rebuild", dangerDevTok,
			`{"image":"other-img"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/rebuild", dangerDevTok,
			`{"image":84}`, http.StatusForbidden)
		// Rebuild with public system image or in-scope snapshot allowed.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/rebuild", dangerDevTok,
			`{"image":"ubuntu-24.04"}`); rec.Code != http.StatusCreated {
			t.Fatalf("rebuild with system image = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/rebuild", dangerDevTok,
			`{"image":80}`); rec.Code != http.StatusCreated {
			t.Fatalf("rebuild with in-scope snapshot = %d (%s), want 201", rec.Code, rec.Body.String())
		}

		// Astra 1: SSH keys on POST /servers and enable_rescue must be in scope (by ID or name).
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"s","image":"ubuntu-24.04","ssh_keys":["other-key"]}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"s","image":"ubuntu-24.04","ssh_keys":[91]}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/enable_rescue", dangerDevTok,
			`{"type":"linux64","ssh_keys":[91]}`, http.StatusForbidden)
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"s","image":"ubuntu-24.04","ssh_keys":["dev-key",90]}`); rec.Code != http.StatusCreated {
			t.Fatalf("create with in-scope ssh_keys = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/enable_rescue", dangerDevTok,
			`{"type":"linux64","ssh_keys":[90]}`); rec.Code != http.StatusCreated {
			t.Fatalf("enable_rescue with in-scope ssh_key = %d (%s), want 201", rec.Code, rec.Body.String())
		}
	})

	// F2 & Astra 3: Load balancers (public_net IPs, IP targets, existing targets on service changes & delete).
	t.Run("F2_and_Astra3_load_balancers", func(t *testing.T) {
		// F2: out-of-scope Primary IP in public_net on POST /load_balancers denied.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/load_balancers", tok,
			`{"name":"lb","load_balancer_type":"lb11","location":"fsn1","public_net":{"ipv4":41,"ipv6":41}}`, http.StatusForbidden)
		// In-scope Primary IP allowed.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/load_balancers", tok,
			`{"name":"lb","load_balancer_type":"lb11","location":"fsn1","public_net":{"ipv4":40}}`); rec.Code != http.StatusCreated {
			t.Fatalf("LB create with in-scope Primary IP = %d (%s), want 201", rec.Code, rec.Body.String())
		}

		// Astra 3: IP targets refused under label-scoped grant (create, add_target, remove_target).
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/load_balancers", tok,
			`{"name":"lb","load_balancer_type":"lb11","location":"fsn1","targets":[{"type":"ip","ip":{"ip":"203.0.113.10"}}]}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_target", tok,
			`{"type":"ip","ip":{"ip":"203.0.113.10"}}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/remove_target", tok,
			`{"type":"ip","ip":{"ip":"203.0.113.10"}}`, http.StatusForbidden)

		// Unscoped write grant may still use IP targets.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_target", writeAllTok,
			`{"type":"ip","ip":{"ip":"203.0.113.10"}}`); rec.Code != http.StatusCreated {
			t.Fatalf("unscoped write LB IP target = %d (%s), want 201", rec.Code, rec.Body.String())
		}

		// Astra 3 & 2: shared LB with out-of-scope target cannot have services changed or be deleted.
		h.api.seed("staging", "/load_balancers", 72, "shared-lb", map[string]string{"env": "dev"}, map[string]any{
			"targets": []any{
				map[string]any{"type": "server", "server": map[string]any{"id": int64(12)}},
			},
		})
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/load_balancers/72/actions/add_service", tok,
			`{"protocol":"http","listen_port":80,"destination_port":80}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/load_balancers/72/actions/delete_service", tok,
			`{"listen_port":80}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/load_balancers/72", tok, "", http.StatusForbidden)
	})

	// F3 & Astra 2: Networks (vswitch_id / expose_routes_to_vswitch dangerous; shared networks checked).
	t.Run("F3_and_Astra2_networks", func(t *testing.T) {
		vswitchCreateBody := `{"name":"n","ip_range":"10.0.0.0/8","subnets":[{"type":"vswitch","ip_range":"10.1.0.0/24","network_zone":"eu-central","vswitch_id":4711}],"expose_routes_to_vswitch":true}`
		vswitchSubnetBody := `{"type":"vswitch","ip_range":"10.1.0.0/24","network_zone":"eu-central","vswitch_id":4711}`

		// Denied under label-scoped write, project-wide write, and label-scoped write+dangerous.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks", tok, vswitchCreateBody, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks/60/actions/add_subnet", tok, vswitchSubnetBody, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks", writeAllTok, vswitchCreateBody, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks/60/actions/add_subnet", writeAllTok, vswitchSubnetBody, http.StatusForbidden)
		h.assertDenied(t, http.MethodPut, "/hcloud/staging/v1/networks/60", writeAllTok, `{"expose_routes_to_vswitch":true}`, http.StatusForbidden)

		writeAndDangerDevTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"},
		)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks", writeAndDangerDevTok, vswitchCreateBody, http.StatusForbidden)

		// Allowed with unscoped write + unscoped dangerous.
		writeAndDangerAllTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
		)
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/networks", writeAndDangerAllTok, vswitchCreateBody); rec.Code != http.StatusCreated {
			t.Fatalf("unscoped write+dangerous vswitch create = %d (%s), want 201", rec.Code, rec.Body.String())
		}

		// Normal cloud subnet without vswitch allowed under label-scoped write.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/networks/60/actions/add_subnet", tok,
			`{"type":"cloud","ip_range":"10.1.0.0/24","network_zone":"eu-central"}`); rec.Code != http.StatusCreated {
			t.Fatalf("normal cloud subnet on dev network = %d (%s), want 201", rec.Code, rec.Body.String())
		}

		// Astra 2: shared network with out-of-scope server (12) attached refuses route/subnet/ip_range/delete changes.
		h.api.seed("staging", "/networks", 62, "shared-net", map[string]string{"env": "dev"}, map[string]any{
			"servers": []any{int64(10), int64(12)},
		})
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks/62/actions/add_route", tok,
			`{"destination":"10.2.0.0/24","gateway":"10.0.0.1"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks/62/actions/delete_route", tok,
			`{"destination":"10.2.0.0/24","gateway":"10.0.0.1"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks/62/actions/add_subnet", tok,
			`{"type":"cloud","ip_range":"10.3.0.0/24","network_zone":"eu-central"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks/62/actions/delete_subnet", tok,
			`{"ip_range":"10.3.0.0/24"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/networks/62/actions/change_ip_range", tok,
			`{"ip_range":"10.0.0.0/16"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/networks/62", tok, "", http.StatusForbidden)

		// Network with only in-scope server (10) allows route/subnet/delete changes.
		h.api.seed("staging", "/networks", 63, "dev-only-net", map[string]string{"env": "dev"}, map[string]any{
			"servers": []any{int64(10)},
		})
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/networks/63/actions/add_route", tok,
			`{"destination":"10.2.0.0/24","gateway":"10.0.0.1"}`); rec.Code != http.StatusCreated {
			t.Fatalf("add_route on dev-only network = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		if rec := h.do(http.MethodDelete, "/hcloud/staging/v1/networks/63", tok, ""); rec.Code != http.StatusOK {
			t.Fatalf("DELETE dev-only network = %d (%s), want 200", rec.Code, rec.Body.String())
		}
	})

	// F4 & Astra 9: Label allowlist (agent_label_keys) and immutability of other principals' labels.
	t.Run("F4_and_Astra9_labels_restricted", func(t *testing.T) {
		// F4 PoC: cannot add foreign selector labels on create or PUT.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"mitm","labels":{"env":"dev","app":"web","tier":"prod"}}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPut, "/hcloud/staging/v1/servers/10", tok,
			`{"labels":{"env":"dev","app":"web","tier":"prod"}}`, http.StatusForbidden)

		// Astra 9: pre-existing label from another principal on an in-scope server cannot be removed or modified.
		h.api.seed("staging", "/servers", 13, "shared-lbl-srv", map[string]string{"env": "dev", "owner": "team-b"}, nil)
		h.assertDenied(t, http.MethodPut, "/hcloud/staging/v1/servers/13", tok,
			`{"labels":{"env":"dev"}}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPut, "/hcloud/staging/v1/servers/13", tok,
			`{"labels":{"env":"dev","owner":"team-a"}}`, http.StatusForbidden)
		// Preserving pre-existing labels unchanged succeeds.
		if rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/13", tok,
			`{"labels":{"env":"dev","owner":"team-b"}}`); rec.Code != http.StatusOK {
			t.Fatalf("PUT preserving existing non-allowed label = %d (%s), want 200", rec.Code, rec.Body.String())
		}
	})

	// F5: create_image is dangerous (denied under hcloud:write).
	t.Run("F5_create_image_requires_dangerous", func(t *testing.T) {
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/create_image", tok,
			`{"type":"snapshot"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/create_image", writeAllTok,
			`{"type":"snapshot"}`, http.StatusForbidden)
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/create_image", dangerDevTok,
			`{"type":"snapshot"}`); rec.Code != http.StatusCreated {
			t.Fatalf("create_image with dangerous = %d (%s), want 201", rec.Code, rec.Body.String())
		}
	})

	// F6: Unknown and case-variant body keys refused at top-level and nested levels.
	t.Run("F6_unknown_and_case_variant_body_keys_refused", func(t *testing.T) {
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"s","volumes":[20],"Volumes":[21],"Labels":{"env":"prod"},"NETWORKS":[61]}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPut, "/hcloud/staging/v1/servers/10", tok,
			`{"Labels":{}}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/volumes/20/actions/attach", tok,
			`{"server":10,"future_server_ref":12}`, http.StatusForbidden)
		// Also refused for project-wide write and dangerous grants.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", writeAllTok,
			`{"name":"s","unknown_field":true}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/rebuild", dangerAllTok,
			`{"image":"ubuntu-24.04","Extra":1}`, http.StatusForbidden)
		// Nested unknown key refused.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok,
			`{"name":"s","public_net":{"Ipv4":41}}`, http.StatusForbidden)
	})

	// F8 & Astra 5: Managed certificates require covering hcloud:dns grant (refused without DNS).
	t.Run("F8_and_Astra5_managed_certificate_requires_dns", func(t *testing.T) {
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates", tok,
			`{"name":"c","type":"managed","domain_names":["login.example.com"]}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates", writeAllTok,
			`{"name":"c","type":"managed","domain_names":["login.example.com"]}`, http.StatusForbidden)

		// Uploaded certificates remain allowed under hcloud:write.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/certificates", tok,
			`{"name":"u","type":"uploaded","certificate":"PEM","private_key":"KEY"}`); rec.Code != http.StatusCreated {
			t.Fatalf("uploaded cert create = %d (%s), want 201", rec.Code, rec.Body.String())
		}

		// Retry on a managed certificate requires covering hcloud:dns too.
		h.api.seed("staging", "/certificates", 112, "managed-cert", map[string]string{"env": "dev"}, map[string]any{
			"type":         "managed",
			"domain_names": []any{"login.example.com"},
		})
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates/112/actions/retry", tok, "", http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates/112/actions/retry", writeAllTok, "", http.StatusForbidden)
	})

	// F9: Unlabelled hcloud:dangerous is intersected with accompanying label-scoped write.
	t.Run("F9_dangerous_intersected_with_write_scope", func(t *testing.T) {
		mixedTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
		)
		// Prod server 12 must be DENIED despite unlabelled dangerous.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/12/actions/reset_password", mixedTok, "", http.StatusForbidden)
		// Dev server 10 succeeds.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/reset_password", mixedTok, ""); rec.Code != http.StatusCreated {
			t.Fatalf("mixed grant reset_password on dev server = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		// Disjoint write[env=dev] + dangerous[env=prod] denies both.
		disjointTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=prod]"},
		)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/10/actions/reset_password", disjointTok, "", http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers/12/actions/reset_password", disjointTok, "", http.StatusForbidden)
	})

	// F10: No unbounded per-ID GET fan-out; deduplicated + paginated list resolution.
	t.Run("F10_dedup_and_paginated_list_resolution", func(t *testing.T) {
		// 300 duplicate volume IDs -> only 1 upstream GET.
		dupIDs := make([]string, 300)
		for i := range dupIDs {
			dupIDs[i] = "20"
		}
		h.api.resetRequests()
		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok,
			fmt.Sprintf(`{"name":"s","volumes":[%s]}`, strings.Join(dupIDs, ",")))
		if rec.Code != http.StatusCreated {
			t.Fatalf("300 duplicate dev volumes = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		getCount := h.api.preflightGETs()
		if getCount != 1 {
			t.Fatalf("300 duplicate volume IDs caused %d upstream GETs, want 1", getCount)
		}

		// Seed 65 in-scope volumes (spans 2 pages at per_page=50) and reference all 65 in one request.
		var manyIDs []string
		for id := int64(2000); id < 2065; id++ {
			h.api.seed("staging", "/volumes", id, fmt.Sprintf("dev-vol-%d", id), map[string]string{"env": "dev"}, nil)
			manyIDs = append(manyIDs, fmt.Sprintf("%d", id))
		}
		h.api.resetRequests()
		rec = h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok,
			fmt.Sprintf(`{"name":"many","volumes":[%s]}`, strings.Join(manyIDs, ",")))
		if rec.Code != http.StatusCreated {
			t.Fatalf("65 distinct in-scope volumes = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		getCount = h.api.preflightGETs()
		if getCount != 2 {
			t.Fatalf("65 distinct in-scope volumes caused %d upstream GETs, want 2 paginated list GETs", getCount)
		}

		// 300 distinct bogus IDs -> still only 2 paginated list GETs and 403!
		var bogusIDs []string
		for id := 9000; id < 9300; id++ {
			bogusIDs = append(bogusIDs, fmt.Sprintf("%d", id))
		}
		h.api.resetRequests()
		rec = h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok,
			fmt.Sprintf(`{"name":"bogus","volumes":[%s]}`, strings.Join(bogusIDs, ",")))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("300 bogus volume IDs = %d, want 403", rec.Code)
		}
		getCount = h.api.preflightGETs()
		if getCount != 2 {
			t.Fatalf("300 bogus volume IDs caused %d upstream GETs, want 2 paginated list GETs", getCount)
		}
	})

	// Astra 7: Volume assignee field (and disagreement with deprecated server field).
	t.Run("Astra7_volume_assignee_and_disagreement", func(t *testing.T) {
		// Volume with ONLY modern assignee pointing to prod server 12 (no legacy server field).
		h.api.seed("staging", "/volumes", 23, "dev-vol-assignee-prod", map[string]string{"env": "dev"}, map[string]any{
			"assignee": map[string]any{"id": int64(12), "type": "server"},
		})
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/volumes/23", tok, "", http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/volumes/23/actions/detach", tok, "", http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/volumes/23/actions/attach", tok, `{"server":10}`, http.StatusForbidden)

		// Volume with unsupported assignee type.
		h.api.seed("staging", "/volumes", 24, "dev-vol-bad-type", map[string]string{"env": "dev"}, map[string]any{
			"assignee": map[string]any{"id": int64(10), "type": "other_resource"},
		})
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/volumes/24", tok, "", http.StatusForbidden)

		// Volume where legacy server and modern assignee disagree -> 502 fail-closed.
		h.api.seed("staging", "/volumes", 25, "dev-vol-conflict", map[string]string{"env": "dev"}, map[string]any{
			"server":   int64(10),
			"assignee": map[string]any{"id": int64(12), "type": "server"},
		})
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/volumes/25", tok, "", http.StatusBadGateway)
	})

	// F13: Hardening — drop query string on writes, narrow header allowlist, check volume/PG/cert attachments.
	t.Run("F13_hardening_query_headers_and_attachments", func(t *testing.T) {
		h.api.resetRequests()
		req := httptest.NewRequest(http.MethodPost, "https://gateway.internal/hcloud/staging/v1/servers?smuggle=1", strings.NewReader(`{"name":"clean"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HTTP-Method-Override", "DELETE")
		req.Header.Set("X-Custom-Header", "drop-me")
		req.Header.Set("User-Agent", "hcloud-cli/1.0")
		rec := httptest.NewRecorder()
		h.proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("clean POST with extra headers = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		writes := h.api.nonPreflightRequests()
		if len(writes) != 1 {
			t.Fatalf("expected 1 write, got %d", len(writes))
		}
		if writes[0].RawQuery != "" {
			t.Errorf("non-GET query string was not dropped: %q", writes[0].RawQuery)
		}
		if writes[0].Headers.Get("X-HTTP-Method-Override") != "" || writes[0].Headers.Get("X-Custom-Header") != "" {
			t.Errorf("non-allowlisted headers forwarded upstream: %+v", writes[0].Headers)
		}
		if writes[0].Headers.Get("User-Agent") != "hcloud-cli/1.0" {
			t.Errorf("User-Agent was not preserved: %q", writes[0].Headers.Get("User-Agent"))
		}

		// Volume 22 (env=dev, attached to prod server 12) refused on POST /servers and attach.
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/servers", tok, `{"name":"s","volumes":[22]}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/volumes/22/actions/attach", tok, `{"server":10}`, http.StatusForbidden)

		// Placement group used by prod server 12 cannot be deleted.
		h.api.seed("staging", "/placement_groups", 102, "shared-pg", map[string]string{"env": "dev"}, map[string]any{
			"servers": []any{int64(12)},
		})
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/placement_groups/102", tok, "", http.StatusForbidden)

		// Certificate used by out-of-scope LB 71 cannot be deleted.
		h.api.seed("staging", "/certificates", 113, "shared-cert", map[string]string{"env": "dev"}, map[string]any{
			"used_by": []any{map[string]any{"id": int64(71), "type": "load_balancer"}},
		})
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/certificates/113", tok, "", http.StatusForbidden)

		// Sanity check: JSON output on server create was re-serialized cleanly.
		var sent map[string]any
		if err := json.Unmarshal([]byte(writes[0].Body), &sent); err != nil {
			t.Fatalf("forwarded body invalid JSON: %v", err)
		}
	})
}

// TestSecurityReviewRegressionsDNS turns every DNS and certificate finding from
// Mythos (F7, F8, F9 DNS, F11, F12) and Astra (5, 6) into regression tests.
func TestSecurityReviewRegressionsDNS(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/zones", 200, "example.com", map[string]string{"env": "dev"}, map[string]any{
		"mode":   "secondary",
		"status": "ok",
		"ttl":    3600,
		"primary_nameservers": []any{
			map[string]any{
				"address":        "198.51.100.53",
				"port":           53,
				"tsig_algorithm": "hmac-sha256",
				"tsig_key":       "super-secret-tsig-transfer-key",
			},
		},
	})
	h.api.seed("staging", "/zones", 201, "other.example.net", map[string]string{"env": "prod"}, nil)

	zoneTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
	recTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})
	readTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

	// F7: Zone create and delete are dangerous (refused under plain zone hcloud:dns).
	t.Run("F7_zone_create_and_delete_require_dangerous", func(t *testing.T) {
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/zones/example.com", zoneTok, "", http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/zones", zoneTok,
			`{"name":"example.com","mode":"primary","zonefile":"@ 60 IN A 203.0.113.9\n"}`, http.StatusForbidden)

		// Also rejected with unknown/case-variant keys on DNS writes (F6).
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", zoneTok,
			`{"name":"www","type":"A","Name":"other","records":[]}`, http.StatusForbidden)
	})

	// F8 & Astra 5: Managed certificate requires hcloud:dns covering every domain (create + retry).
	t.Run("F8_and_Astra5_managed_certificate_dns_coverage", func(t *testing.T) {
		// write + zone-wide DNS on example.com covers login.example.com and *.example.com,
		// but NOT other.example.net.
		writeWithZoneDNS, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"},
		)
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/certificates", writeWithZoneDNS,
			`{"name":"c1","type":"managed","domain_names":["example.com","login.example.com","*.example.com"]}`); rec.Code != http.StatusCreated {
			t.Fatalf("managed cert covered by zone DNS = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates", writeWithZoneDNS,
			`{"name":"c2","type":"managed","domain_names":["login.example.com","app.other.example.net"]}`, http.StatusForbidden)

		// Record-scoped DNS on staging/example.com/www covers www.example.com only (not login.example.com, not *.example.com).
		writeWithRecDNS, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"},
		)
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/certificates", writeWithRecDNS,
			`{"name":"c3","type":"managed","domain_names":["www.example.com"]}`); rec.Code != http.StatusCreated {
			t.Fatalf("managed cert covered by record DNS = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates", writeWithRecDNS,
			`{"name":"c4","type":"managed","domain_names":["login.example.com"]}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates", writeWithRecDNS,
			`{"name":"c5","type":"managed","domain_names":["*.example.com"]}`, http.StatusForbidden)

		// Managed certificate retry checks domain_names on the fetched certificate.
		h.api.seed("staging", "/certificates", 115, "managed-ok", map[string]string{"env": "dev"}, map[string]any{
			"type":         "managed",
			"domain_names": []any{"www.example.com"},
		})
		h.api.seed("staging", "/certificates", 116, "managed-other", map[string]string{"env": "dev"}, map[string]any{
			"type":         "managed",
			"domain_names": []any{"login.example.com"},
		})
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/certificates/115/actions/retry", writeWithRecDNS, ""); rec.Code != http.StatusCreated {
			t.Fatalf("retry covered managed cert = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/certificates/116/actions/retry", writeWithRecDNS, "", http.StatusForbidden)
	})

	// F9 DNS: unlabelled hcloud:dangerous without covering hcloud:dns cannot run DNS dangerous ops.
	t.Run("F9_dns_dangerous_requires_covering_dns_scope", func(t *testing.T) {
		mixedTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
		)
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/import_zonefile", mixedTok,
			`{"zonefile":"$ORIGIN example.com.\n@ 60 IN A 203.0.113.9\n"}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/zones/example.com", mixedTok, "", http.StatusForbidden)

		// Standalone hcloud:dangerous without hcloud:dns also cannot run DNS dangerous ops.
		dangerOnlyTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})
		h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/import_zonefile", dangerOnlyTok,
			`{"zonefile":"$ORIGIN example.com.\n"}`, http.StatusForbidden)
	})

	// F11: Record-scoped DNS grant refuses NS, SOA, and DS record types (create, modify, delete, actions).
	t.Run("F11_record_grant_refuses_ns_soa_ds", func(t *testing.T) {
		for _, rrType := range []string{"NS", "ns", "SOA", "DS"} {
			h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", recTok,
				fmt.Sprintf(`{"name":"www","type":%q,"records":[{"value":"ns1.attacker.example."}]}`, rrType), http.StatusForbidden)
			h.assertDenied(t, http.MethodPut, "/hcloud/staging/v1/zones/example.com/rrsets/www/"+rrType, recTok,
				`{"labels":{}}`, http.StatusForbidden)
			h.assertDenied(t, http.MethodDelete, "/hcloud/staging/v1/zones/example.com/rrsets/www/"+rrType, recTok,
				"", http.StatusForbidden)
			h.assertDenied(t, http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/"+rrType+"/actions/set_records", recTok,
				`{"records":[{"value":"ns1.attacker.example."}]}`, http.StatusForbidden)
		}
		// Zone-wide grant may still create NS records.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", zoneTok,
			`{"name":"sub","type":"NS","records":[{"value":"ns1.example.net."}]}`); rec.Code != http.StatusCreated {
			t.Fatalf("zone-wide grant NS create = %d (%s), want 201", rec.Code, rec.Body.String())
		}
	})

	// F12 & Astra 6: Project-wide actions require hcloud:read; zone GET scrubs TSIG keys and projects minimal metadata for record grants.
	t.Run("F12_and_Astra6_actions_and_zone_tsig_redaction", func(t *testing.T) {
		// F12: /actions/{id} and /zones/actions/{id} denied for DNS-only grants.
		h.api.resetRequests()
		if rec := h.do(http.MethodGet, "/hcloud/staging/v1/actions/123456", recTok, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("record DNS grant GET /actions/123456 = %d, want 403", rec.Code)
		}
		if rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/actions/123456", zoneTok, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("zone DNS grant GET /zones/actions/123456 = %d, want 403", rec.Code)
		}
		// Record-scoped DNS grant cannot list zone-wide actions either (Astra 6).
		if rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com/actions", recTok, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("record DNS grant GET /zones/example.com/actions = %d, want 403", rec.Code)
		}
		if rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com/actions/1", recTok, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("record DNS grant GET /zones/example.com/actions/1 = %d, want 403", rec.Code)
		}
		// hcloud:read CAN read /actions/{id} (returns 404 from fake API because not seeded, proving proxy allowed it).
		if rec := h.do(http.MethodGet, "/hcloud/staging/v1/actions/123456", readTok, ""); rec.Code == http.StatusForbidden {
			t.Fatalf("hcloud:read GET /actions/123456 was unexpectedly forbidden")
		}

		// Astra 6: Record-scoped GET /zones/example.com returns minimal projection without primary_nameservers or TSIG key.
		rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com", recTok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("record DNS grant GET /zones/example.com = %d, want 200", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "super-secret-tsig-transfer-key") || strings.Contains(rec.Body.String(), "primary_nameservers") {
			t.Fatalf("record DNS grant zone GET leaked primary_nameservers/TSIG: %s", rec.Body.String())
		}

		// Astra 6: Ordinary hcloud:read and zone-wide DNS GET /zones/example.com scrub tsig_key.
		for name, tok := range map[string]string{"hcloud:read": readTok, "hcloud:dns_zone": zoneTok} {
			resp := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com", tok, "")
			if resp.Code != http.StatusOK {
				t.Fatalf("%s GET /zones/example.com = %d, want 200", name, resp.Code)
			}
			if strings.Contains(resp.Body.String(), "super-secret-tsig-transfer-key") {
				t.Fatalf("%s leaked tsig_key in GET /zones/example.com: %s", name, resp.Body.String())
			}
			if !strings.Contains(resp.Body.String(), "[REDACTED]") {
				t.Fatalf("%s expected [REDACTED] tsig_key in GET /zones/example.com: %s", name, resp.Body.String())
			}
		}
		// GET /zones list also scrubs tsig_key for hcloud:read.
		listResp := h.do(http.MethodGet, "/hcloud/staging/v1/zones", readTok, "")
		if listResp.Code != http.StatusOK || strings.Contains(listResp.Body.String(), "super-secret-tsig-transfer-key") {
			t.Fatalf("GET /zones leaked tsig_key: %d %s", listResp.Code, listResp.Body.String())
		}
	})
}

// TestSecurityReviewRegressionsStorageBox turns every Storage Box finding from
// Mythos (F5b, F6, F9) and Astra (4) into strict regression tests.
func TestSecurityReviewRegressionsStorageBox(t *testing.T) {
	h := newTestHarness(t)
	writeDevTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging[env=dev]"})
	writeAllTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging"})
	dangerDevTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:dangerous", Target: "staging[env=dev]"})

	// F5b & Astra 4: Subaccount create and Storage Box create require hetzner:storage:dangerous.
	t.Run("F5b_and_Astra4_subaccount_and_box_create_dangerous", func(t *testing.T) {
		subBody := `{"home_directory":"/","password":"ExamplePassword123!","access_settings":{"reachable_externally":true,"ssh_enabled":true,"readonly":false}}`
		boxBody := `{"name":"b","location":"fsn1","storage_box_type":"bx11","password":"ExamplePassword123!"}`

		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/subaccounts", writeDevTok, subBody, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/subaccounts", writeAllTok, subBody, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes", writeDevTok, boxBody, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes", writeAllTok, boxBody, http.StatusForbidden)

		// Labeled dangerous allows on dev box 300, denies on prod box 302.
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/subaccounts", dangerDevTok, subBody); rec.Code != http.StatusCreated {
			t.Fatalf("labeled dangerous subaccount create on dev box = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes/302/subaccounts", dangerDevTok, subBody, http.StatusForbidden)
	})

	// F6 (Storage Boxes): Unknown and case-variant keys refused (top-level and nested access_settings).
	t.Run("F6_storage_box_body_allowlist", func(t *testing.T) {
		h.assertDenied(t, http.MethodPut, "/hetzner/staging/v1/storage_boxes/300", writeDevTok,
			`{"Labels":{}}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/subaccounts", dangerDevTok,
			`{"home_directory":"/","password":"ExamplePassword123!","access_settings":{"SSH_Enabled":true}}`, http.StatusForbidden)
		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/actions/enable_snapshot_plan", writeDevTok,
			`{"max_snapshots":5,"minute":0,"hour":2,"extra":true}`, http.StatusForbidden)
	})

	// F9 (Storage Boxes): Unlabelled hetzner:storage:dangerous intersected with label-scoped write.
	t.Run("F9_storage_dangerous_intersected_with_write", func(t *testing.T) {
		mixedTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hetzner:storage:dangerous", Target: "staging"},
		)
		h.assertDenied(t, http.MethodPost, "/hetzner/staging/v1/storage_boxes/302/actions/reset_password", mixedTok,
			`{"password":"ExamplePassword123!"}`, http.StatusForbidden)
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/actions/reset_password", mixedTok,
			`{"password":"ExamplePassword123!"}`); rec.Code != http.StatusCreated {
			t.Fatalf("mixed storage grant reset_password on dev box = %d (%s), want 201", rec.Code, rec.Body.String())
		}
	})
}
