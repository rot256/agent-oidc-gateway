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
