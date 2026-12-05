package hcloudproxy

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
)

// TestHetznerIntegrationFixture is launched by the full-gateway integration
// suite so the package fake can keep using the private route matcher.
func TestHetznerIntegrationFixture(t *testing.T) {
	ready := os.Getenv("GATEWAY_TEST_HETZNER_READY")
	if ready == "" {
		t.Skip("started by the full-gateway suite")
	}
	project := os.Getenv("GATEWAY_TEST_HETZNER_PROJECT")
	token := os.Getenv("GATEWAY_TEST_HETZNER_TOKEN")
	tsig := os.Getenv("GATEWAY_TEST_HETZNER_TSIG")
	if project == "" || token == "" || tsig == "" {
		t.Fatal("incomplete Hetzner fixture configuration")
	}
	api := startFakeHetznerAPI(t, map[string]string{project: token})
	api.seed(project, "/servers", 11, "unlabelled-fixture", nil, nil)
	api.seed(project, "/images", 80, "fixture-snapshot", map[string]string{"env": "agent"}, map[string]any{"type": "snapshot"})
	api.seed(project, "/images", 82, "fixture-system", nil, map[string]any{"type": "system"})
	api.seed(project, "/zones", 200, "example.com", nil, map[string]any{
		"mode": "secondary",
		"primary_nameservers": []any{map[string]any{
			"address": "198.51.100.1", "port": 53, "tsig_algorithm": "hmac-sha256", "tsig_key": tsig,
		}},
	})
	api.seed(project, "/storage_boxes", 300, "fixture-backup-box", nil, nil)
	metadata, err := json.Marshal(map[string]string{
		"cloud_url": api.cloudBaseURL(), "storage_url": api.hetznerBaseURL(), "ca": api.caPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ready+".tmp", metadata, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(ready+".tmp", ready); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}

	// Reads can be preflight checks. The only writes that should reach the
	// fake are the successful server lifecycle and the authorized DNS change.
	writes := api.nonPreflightRequests()
	want := []struct{ method, route string }{
		{http.MethodPost, "/servers"},
		{http.MethodPut, "/servers/{id}"},
		{http.MethodDelete, "/servers/{id}"},
		{http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/set_records"},
		// The DNS grant still works after the sibling hcloud:write grant is revoked.
		{http.MethodPost, "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/set_records"},
	}
	if len(writes) != len(want) {
		t.Fatalf("Hetzner fixture saw %d writes, want %d", len(writes), len(want))
	}
	for i, w := range writes {
		if w.Method != want[i].method || w.Route != want[i].route {
			t.Errorf("unexpected upstream mutation %d: %s %s", i, w.Method, w.Route)
		}
	}
	var create struct{ Labels map[string]string }
	if json.Unmarshal([]byte(writes[0].Body), &create) != nil || create.Labels["env"] != "agent" {
		t.Error("upstream server create did not contain the injected label")
	}
}
