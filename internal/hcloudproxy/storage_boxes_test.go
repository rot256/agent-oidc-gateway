package hcloudproxy

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestStorageBoxClassesPermissionsAndLabels(t *testing.T) {
	h := newTestHarness(t)

	readTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:read", Target: "staging"})
	writeAllTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging"})
	writeDevTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging[env=dev]"})
	dangerDevTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:dangerous", Target: "staging[env=dev]"})
	dangerAllTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hetzner:storage:dangerous", Target: "staging"})
	cloudWriteTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})

	t.Run("read_grant", func(t *testing.T) {
		for _, path := range []string{
			"/hetzner/staging/v1/storage_box_types",
			"/hetzner/staging/v1/storage_boxes",
			"/hetzner/staging/v1/storage_boxes/300",
			"/hetzner/staging/v1/storage_boxes/300/folders",
			"/hetzner/staging/v1/storage_boxes/300/snapshots",
			"/hetzner/staging/v1/storage_boxes/300/subaccounts",
		} {
			if rec := h.do(http.MethodGet, path, readTok, ""); rec.Code != http.StatusOK {
				t.Errorf("storage read GET %s = %d (%s), want 200", path, rec.Code, rec.Body.String())
			}
		}

		h.api.resetRequests()
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes", readTok, `{"name":"b"}`); rec.Code != http.StatusForbidden {
			t.Errorf("storage read POST /storage_boxes = %d, want 403", rec.Code)
		}
		if rec := h.do(http.MethodDelete, "/hetzner/staging/v1/storage_boxes/300", readTok, ""); rec.Code != http.StatusForbidden {
			t.Errorf("storage read DELETE /storage_boxes/300 = %d, want 403", rec.Code)
		}
		if len(h.api.requests()) != 0 {
			t.Errorf("denied storage read mutations reached upstream")
		}
	})

	t.Run("cross_api_isolation", func(t *testing.T) {
		h.api.resetRequests()
		if rec := h.do(http.MethodGet, "/hetzner/staging/v1/storage_boxes", cloudWriteTok, ""); rec.Code != http.StatusForbidden {
			t.Errorf("hcloud:write token on /hetzner/ = %d, want 403", rec.Code)
		}
		if rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers", writeAllTok, ""); rec.Code != http.StatusForbidden {
			t.Errorf("hetzner:storage:write token on /hcloud/ = %d, want 403", rec.Code)
		}
		if rec := h.do(http.MethodGet, "/hetzner/prod/v1/storage_boxes", writeAllTok, ""); rec.Code != http.StatusForbidden {
			t.Errorf("staging storage token on prod project = %d, want 403", rec.Code)
		}
		if len(h.api.requests()) != 0 {
			t.Errorf("cross-API or cross-project requests reached upstream")
		}
	})

	t.Run("labeled_write_ownership_and_children", func(t *testing.T) {
		// Creating a Storage Box creates persistent credentials and requires hetzner:storage:dangerous (F5b / Astra 4).
		h.api.resetRequests()
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes", writeDevTok, `{"name":"new-box","location":"fsn1","storage_box_type":"bx11"}`); rec.Code != http.StatusForbidden {
			t.Fatalf("create storage_box under plain write = %d (%s), want 403", rec.Code, rec.Body.String())
		}
		if len(h.api.nonPreflightRequests()) != 0 {
			t.Fatalf("denied storage_box create reached upstream")
		}

		// Create storage box under labeled dangerous injects env=dev label.
		h.api.resetRequests()
		rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes", dangerDevTok, `{"name":"new-box","location":"fsn1","storage_box_type":"bx11","password":"ExamplePassword123!"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create storage_box with dangerous = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		writes := h.api.nonPreflightRequests()
		if len(writes) != 1 {
			t.Fatalf("expected 1 create write, got %d", len(writes))
		}
		var sent map[string]any
		_ = json.Unmarshal([]byte(writes[0].Body), &sent)
		if lbls, _ := sent["labels"].(map[string]any); lbls["env"] != "dev" {
			t.Errorf("expected injected env=dev on storage box, got %v", sent)
		}

		// Update in-scope box keeping label allowed; stripping label denied; out-of-scope box denied.
		if rec := h.do(http.MethodPut, "/hetzner/staging/v1/storage_boxes/300", writeDevTok, `{"name":"dev-box-2","labels":{"env":"dev"}}`); rec.Code != http.StatusOK {
			t.Errorf("PUT in-scope storage_box = %d, want 200", rec.Code)
		}
		h.api.resetRequests()
		if rec := h.do(http.MethodPut, "/hetzner/staging/v1/storage_boxes/300", writeDevTok, `{"labels":{}}`); rec.Code != http.StatusForbidden {
			t.Errorf("PUT stripping storage_box label = %d, want 403", rec.Code)
		}
		if rec := h.do(http.MethodPut, "/hetzner/staging/v1/storage_boxes/301", writeDevTok, `{"name":"pwn"}`); rec.Code != http.StatusForbidden {
			t.Errorf("PUT unlabeled storage_box = %d, want 403", rec.Code)
		}
		if rec := h.do(http.MethodDelete, "/hetzner/staging/v1/storage_boxes/302", writeDevTok, ""); rec.Code != http.StatusForbidden {
			t.Errorf("DELETE prod storage_box = %d, want 403", rec.Code)
		}
		if len(h.api.nonPreflightRequests()) != 0 {
			t.Errorf("denied storage_box writes reached upstream")
		}

		// Snapshots inherit parent box label scope and inject label on create.
		h.api.resetRequests()
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/snapshots", writeDevTok, ""); rec.Code != http.StatusCreated {
			t.Fatalf("create snapshot with empty body on dev box = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		writes = h.api.nonPreflightRequests()
		if len(writes) != 1 {
			t.Fatalf("expected 1 snapshot create, got %d", len(writes))
		}
		var snapBody map[string]any
		_ = json.Unmarshal([]byte(writes[0].Body), &snapBody)
		if lbls, _ := snapBody["labels"].(map[string]any); lbls["env"] != "dev" {
			t.Errorf("expected injected env=dev on snapshot, got %v", snapBody)
		}

		// Subaccount creation requires hetzner:storage:dangerous (F5b / Astra 4) and injects env=dev.
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/subaccounts", writeDevTok, `{"home_directory":"app","password":"ExamplePassword123!"}`); rec.Code != http.StatusForbidden {
			t.Errorf("create subaccount under plain write = %d (%s), want 403", rec.Code, rec.Body.String())
		}
		h.api.resetRequests()
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/subaccounts", dangerDevTok, `{"home_directory":"app","password":"ExamplePassword123!"}`); rec.Code != http.StatusCreated {
			t.Errorf("create subaccount on dev box with dangerous = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		writes = h.api.nonPreflightRequests()
		if len(writes) != 1 {
			t.Fatalf("expected 1 subaccount create, got %d", len(writes))
		}
		var subBody map[string]any
		_ = json.Unmarshal([]byte(writes[0].Body), &subBody)
		if lbls, _ := subBody["labels"].(map[string]any); lbls["env"] != "dev" {
			t.Errorf("expected injected env=dev on subaccount, got %v", subBody)
		}
		if rec := h.do(http.MethodPost, "/hetzner/staging/v1/storage_boxes/300/actions/enable_snapshot_plan", writeDevTok, `{"max_snapshots":5,"minute":0,"hour":2}`); rec.Code != http.StatusCreated {
			t.Errorf("enable_snapshot_plan on dev box = %d, want 201", rec.Code)
		}

		// Snapshots and subaccounts on out-of-scope box (302) must be refused.
		h.api.resetRequests()
		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPost, "/hetzner/staging/v1/storage_boxes/302/snapshots", `{"description":"s"}`},
			{http.MethodDelete, "/hetzner/staging/v1/storage_boxes/302/snapshots/1", ""},
			{http.MethodPost, "/hetzner/staging/v1/storage_boxes/302/subaccounts", `{"home_directory":"app","password":"ExamplePassword123!"}`},
			{http.MethodPut, "/hetzner/staging/v1/storage_boxes/302/subaccounts/1", `{"description":"x"}`},
			{http.MethodDelete, "/hetzner/staging/v1/storage_boxes/302/subaccounts/1", ""},
		} {
			if rec := h.do(tc.method, tc.path, writeDevTok, tc.body); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s on prod box = %d, want 403", tc.method, tc.path, rec.Code)
			}
		}
		if len(h.api.nonPreflightRequests()) != 0 {
			t.Errorf("out-of-scope storage box child writes reached upstream")
		}
	})

	t.Run("dangerous_storage_actions", func(t *testing.T) {
		dangerous := []struct {
			name     string
			inScope  string
			outScope string
			body     string
		}{
			{"box_reset_password", "/hetzner/staging/v1/storage_boxes/300/actions/reset_password", "/hetzner/staging/v1/storage_boxes/302/actions/reset_password", `{"password":"ExamplePassword123!"}`},
			{"box_update_access_settings", "/hetzner/staging/v1/storage_boxes/300/actions/update_access_settings", "/hetzner/staging/v1/storage_boxes/302/actions/update_access_settings", `{"reachable_externally":true}`},
			{"box_rollback_snapshot", "/hetzner/staging/v1/storage_boxes/300/actions/rollback_snapshot", "/hetzner/staging/v1/storage_boxes/302/actions/rollback_snapshot", `{"snapshot":"snap1"}`},
			{"box_change_protection", "/hetzner/staging/v1/storage_boxes/300/actions/change_protection", "/hetzner/staging/v1/storage_boxes/302/actions/change_protection", `{"delete":false}`},
			{"sub_create", "/hetzner/staging/v1/storage_boxes/300/subaccounts", "/hetzner/staging/v1/storage_boxes/302/subaccounts", `{"home_directory":"/","password":"ExamplePassword123!","access_settings":{"reachable_externally":true,"ssh_enabled":true,"readonly":false}}`},
			{"sub_change_home_dir", "/hetzner/staging/v1/storage_boxes/300/subaccounts/1/actions/change_home_directory", "/hetzner/staging/v1/storage_boxes/302/subaccounts/1/actions/change_home_directory", `{"home_directory":"other"}`},
			{"sub_reset_password", "/hetzner/staging/v1/storage_boxes/300/subaccounts/1/actions/reset_subaccount_password", "/hetzner/staging/v1/storage_boxes/302/subaccounts/1/actions/reset_subaccount_password", `{"password":"ExamplePassword123!"}`},
			{"sub_update_access", "/hetzner/staging/v1/storage_boxes/300/subaccounts/1/actions/update_access_settings", "/hetzner/staging/v1/storage_boxes/302/subaccounts/1/actions/update_access_settings", `{"readonly":false}`},
		}

		for _, tc := range dangerous {
			t.Run(tc.name, func(t *testing.T) {
				// Refused under project-wide write.
				h.api.resetRequests()
				if rec := h.do(http.MethodPost, tc.inScope, writeAllTok, tc.body); rec.Code != http.StatusForbidden {
					t.Errorf("write grant allowed dangerous %s: %d", tc.name, rec.Code)
				}
				if len(h.api.requests()) != 0 {
					t.Errorf("refused dangerous %s reached upstream", tc.name)
				}

				// Labeled dangerous allows in-scope box, refuses out-of-scope box.
				if rec := h.do(http.MethodPost, tc.inScope, dangerDevTok, tc.body); rec.Code != http.StatusCreated {
					t.Errorf("labeled dangerous on in-scope %s = %d, want 201", tc.name, rec.Code)
				}
				h.api.resetRequests()
				if rec := h.do(http.MethodPost, tc.outScope, dangerDevTok, tc.body); rec.Code != http.StatusForbidden {
					t.Errorf("labeled dangerous on out-of-scope %s = %d, want 403", tc.name, rec.Code)
				}
				if len(h.api.nonPreflightRequests()) != 0 {
					t.Errorf("out-of-scope dangerous %s reached upstream", tc.name)
				}

				// Project-wide dangerous allows out-of-scope box.
				if rec := h.do(http.MethodPost, tc.outScope, dangerAllTok, tc.body); rec.Code != http.StatusCreated {
					t.Errorf("project-wide dangerous %s = %d, want 201", tc.name, rec.Code)
				}
			})
		}
	})

	t.Run("inference_routes_always_refused", func(t *testing.T) {
		allGrantsTok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hetzner:storage:write", Target: "staging"},
			credservice.PairInput{Permission: "hetzner:storage:dangerous", Target: "staging"},
			credservice.PairInput{Permission: "hcloud:write", Target: "staging"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
		)
		inferenceCalls := []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/hetzner/staging/v1/inference_models", ""},
			{http.MethodGet, "/hetzner/staging/v1/inference_models/1", ""},
			{http.MethodGet, "/hetzner/staging/v1/inference_token_types", ""},
			{http.MethodGet, "/hetzner/staging/v1/inference_token_types/1", ""},
			{http.MethodGet, "/hetzner/staging/v1/inference_tokens", ""},
			{http.MethodPost, "/hetzner/staging/v1/inference_tokens", `{"name":"tok","inference_token_type":"usage"}`},
			{http.MethodGet, "/hetzner/staging/v1/inference_tokens/1", ""},
			{http.MethodPut, "/hetzner/staging/v1/inference_tokens/1", `{"name":"tok2"}`},
			{http.MethodDelete, "/hetzner/staging/v1/inference_tokens/1", ""},
			{http.MethodGet, "/hetzner/staging/v1/inference_tokens/1/models", ""},
		}
		h.api.resetRequests()
		for _, tc := range inferenceCalls {
			if rec := h.do(tc.method, tc.path, allGrantsTok, tc.body); rec.Code != http.StatusForbidden {
				t.Errorf("inference call %s %s = %d, want 403", tc.method, tc.path, rec.Code)
			}
		}
		if len(h.api.requests()) != 0 {
			t.Errorf("refused inference calls reached upstream: %+v", h.api.requests())
		}
	})
}
