//go:build e2e

package e2e_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
)

const (
	integrationHetznerProject = "example"
	integrationHetznerToken   = "fixture-hetzner-project-token-0123456789"
	integrationHetznerTSIG    = "Zml4dHVyZS1oZXR6bmVyLXRzaWcta2V5"
	integrationCloudPath      = "/hcloud/" + integrationHetznerProject + "/v1"
	integrationStoragePath    = "/hetzner/" + integrationHetznerProject + "/v1"
)

func configureIntegrationHetzner(t *testing.T, f *integration) integrationScenario {
	t.Helper()
	f.private = append(f.private, integrationHetznerToken, integrationHetznerTSIG)
	startIntegrationHetznerFixture(t, f)
	pairs := []mcpserver.PairArg{
		{Permission: "hcloud:write", Target: integrationHetznerProject + "[env=agent]"},
		{Permission: "hcloud:dns", Target: integrationHetznerProject + "/example.com/api.example.com"},
		{Permission: "hetzner:storage:read", Target: integrationHetznerProject},
	}
	return integrationScenario{
		config: map[string]any{"hetzner": hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				integrationHetznerProject: {Token: integrationHetznerToken, ScopeLabelKeys: []string{"env"}},
			},
		}},
		browserApproval: pairs,
		exercise: func(t *testing.T, first, _ *mcp.ClientSession) {
			t.Run("Hetzner policy proxy", func(t *testing.T) {
				checkIntegrationHetzner(t, f, first, pairs)
			})
		},
	}
}

func startIntegrationHetznerFixture(t *testing.T, f *integration) {
	t.Helper()
	dir := t.TempDir()
	binary := filepath.Join(dir, "hetzner.test")
	build := exec.CommandContext(f.ctx, "go", "test", "-c", "-race", "-o", binary, "../internal/hcloudproxy")
	if log, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Hetzner fixture: %v\n%s", err, scrubSecrets(string(log), f.private...))
	}
	ready := filepath.Join(dir, "ready.json")
	cmd := exec.Command(binary, "-test.run=^TestHetznerIntegrationFixture$")
	cmd.Env = append(os.Environ(),
		"GATEWAY_TEST_HETZNER_READY="+ready,
		"GATEWAY_TEST_HETZNER_PROJECT="+integrationHetznerProject,
		"GATEWAY_TEST_HETZNER_TOKEN="+integrationHetznerToken,
		"GATEWAY_TEST_HETZNER_TSIG="+integrationHetznerTSIG,
		"GORACE=halt_on_error=1 exitcode=66",
	)
	log := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = log, log
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		_ = input.Close()
		t.Fatalf("start Hetzner fixture: %v", err)
	}
	done := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = input.Close() // The fixture verifies its upstream writes on EOF.
		select {
		case <-done:
			if exitErr != nil {
				t.Errorf("Hetzner fixture: %v\n%s", exitErr, scrubSecrets(log.String(), f.private...))
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("Hetzner fixture did not shut down")
		}
	})

	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		data, err := os.ReadFile(ready)
		if err == nil {
			var meta struct {
				CloudURL   string `json:"cloud_url"`
				StorageURL string `json:"storage_url"`
				CA         string `json:"ca"`
			}
			if json.Unmarshal(data, &meta) != nil || meta.CloudURL == "" || meta.StorageURL == "" || meta.CA == "" {
				t.Fatal("invalid Hetzner fixture metadata")
			}
			t.Setenv("GATEWAY_TEST_HCLOUD_URL", meta.CloudURL)
			t.Setenv("GATEWAY_TEST_STORAGE_URL", meta.StorageURL)
			t.Setenv("GATEWAY_TEST_HETZNER_CA", meta.CA)
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-done:
			t.Fatal("Hetzner fixture exited before starting")
		case <-timer.C:
			t.Fatal("Hetzner fixture did not become ready")
		case <-ticker.C:
		}
	}
}

func checkIntegrationHetzner(t *testing.T, f *integration, client *mcp.ClientSession, pairs []mcpserver.PairArg) {
	t.Helper()
	req := integrationTool[mcpserver.RequestAccessOutput](t, f, client, "request_access", mcpserver.RequestAccessArgs{Pairs: pairs})
	if req.Status != "pending" || req.RequestID == "" || req.SessionKey == "" || len(req.Pairs) != len(pairs) || len(req.Tokens) != 0 {
		t.Fatal("Hetzner grant did not wait for browser approval")
	}
	f.approve(t, req)
	out := integrationTool[mcpserver.AccessStatusOutput](t, f, client, "access_status", mcpserver.AccessStatusArgs{
		SessionKey: req.SessionKey, Request: req.RequestID,
	})
	if out.Status != "approved" || len(out.Tokens) != 1 || out.Tokens[0].Secret != "hetzner:"+integrationHetznerProject ||
		out.Tokens[0].Destination != integrationCloudPath+","+integrationStoragePath || !strings.HasPrefix(out.Tokens[0].Token, "gwt_") {
		t.Fatal("Hetzner approval did not deliver the expected project token")
	}
	token := out.Tokens[0].Token
	f.logOnly = append(f.logOnly, token)
	hc := f.pki.httpClient(t, "gateway.internal")
	defer hc.CloseIdleConnections()
	call := func(method, path, body string, want int) string {
		t.Helper()
		request, err := http.NewRequestWithContext(f.ctx, method, "https://"+f.agentAddr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := hc.Do(request)
		if err != nil {
			t.Fatalf("Hetzner gateway request: %s", scrubSecrets(err.Error(), f.private...))
		}
		result := f.readResponse(t, response)
		if response.StatusCode != want {
			t.Fatalf("%s %s returned HTTP %d, want %d: %s", method, path, response.StatusCode, want, scrubSecrets(result, f.private...))
		}
		return result
	}

	servers := integrationCloudPath + "/servers"
	created := call(http.MethodPost, servers, `{"name":"fixture-server","image":82}`, http.StatusCreated)
	var server struct {
		Server struct {
			ID     int64             `json:"id"`
			Labels map[string]string `json:"labels"`
		} `json:"server"`
	}
	if json.Unmarshal([]byte(created), &server) != nil || server.Server.ID <= 0 || server.Server.Labels["env"] != "agent" {
		t.Fatal("server response did not contain the injected ownership label")
	}
	serverPath := fmt.Sprintf("%s/%d", servers, server.Server.ID)
	call(http.MethodPut, serverPath, `{"name":"fixture-renamed"}`, http.StatusOK)
	if result := call(http.MethodGet, serverPath, "", http.StatusOK); !strings.Contains(result, "fixture-renamed") {
		t.Error("upstream server did not persist the updated name")
	}
	call(http.MethodDelete, serverPath, "", http.StatusOK)
	call(http.MethodPut, servers+"/11", `{"name":"fixture-forbidden"}`, http.StatusForbidden)
	call(http.MethodPost, servers, `{"name":"fixture-from-snapshot","image":80}`, http.StatusForbidden)

	zone := integrationCloudPath + "/zones/example.com"
	zoneBody := call(http.MethodGet, zone, "", http.StatusOK)
	if !strings.Contains(zoneBody, "example.com") || !strings.Contains(zoneBody, "secondary") ||
		!strings.Contains(zoneBody, "[REDACTED]") || strings.Contains(zoneBody, integrationHetznerTSIG) {
		t.Error("zone response did not contain redacted TSIG metadata")
	}
	records := `{"records":[{"value":"198.51.100.2"}]}`
	call(http.MethodPost, zone+"/rrsets/api.example.com/A/actions/set_records", records, http.StatusCreated)
	call(http.MethodPost, zone+"/rrsets/other.example.com/A/actions/set_records", records, http.StatusForbidden)
	boxes := integrationStoragePath + "/storage_boxes"
	if body := call(http.MethodGet, boxes, "", http.StatusOK); !strings.Contains(body, "fixture-backup-box") {
		t.Error("storage read did not return the seeded box")
	}

	session := &integrationSession{client: client, key: req.SessionKey, id: strings.TrimSuffix(strings.TrimPrefix(req.BranchPrefix, "agent/"), "/")}
	// Each pair is its own grant: revoking hcloud:write leaves the project
	// token backed by the remaining DNS and storage grants.
	f.clickRevokeGrant(t, session.id, pairs[0].Permission)
	call(http.MethodGet, servers, "", http.StatusForbidden)
	call(http.MethodPost, zone+"/rrsets/api.example.com/A/actions/set_records", records, http.StatusCreated)
	if body := call(http.MethodGet, boxes, "", http.StatusOK); !strings.Contains(body, "fixture-backup-box") {
		t.Error("storage read stopped after revoking an unrelated grant")
	}
	// Once no grant backs the token, it stops working everywhere.
	f.clickRevokeGrant(t, session.id, pairs[1].Permission)
	f.clickRevokeGrant(t, session.id, pairs[2].Permission)
	call(http.MethodGet, servers, "", http.StatusUnauthorized)
	call(http.MethodPost, zone+"/rrsets/api.example.com/A/actions/set_records", records, http.StatusUnauthorized)
	call(http.MethodGet, boxes, "", http.StatusUnauthorized)
	f.release(t, session)
}
