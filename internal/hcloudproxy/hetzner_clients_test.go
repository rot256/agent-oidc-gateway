package hcloudproxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// hetznerErrorCodes are the error codes of Hetzner's API as hcloud-go
// v2.54.0 (hcloud/error.go) defines them. hcloud-go, the hcloud CLI and
// terraform-provider-hcloud v1.71.0 act on some of them: they retry
// conflict, rate_limit_exceeded, bad_gateway and timeout, and the provider
// reads the details of invalid_input without checking they are there.
var hetznerErrorCodes = []string{
	"service_error", "rate_limit_exceeded", "unknown_error", "not_found", "invalid_input", "forbidden",
	"unauthorized", "json_error", "locked", "resource_limit_exceeded", "resource_unavailable",
	"uniqueness_error", "protected", "maintenance", "conflict", "robot_unavailable", "resource_locked",
	"server_error", "bad_gateway", "timeout", "unsupported_error", "deprecated_api_endpoint",
	"invalid_server_type", "server_not_stopped", "networks_overlap", "placement_error",
	"server_already_attached", "primary_ip_assigned", "primary_ip_datacenter_mismatch",
	"primary_ip_version_mismatch", "server_has_ipv4", "server_has_ipv6", "primary_ip_already_assigned",
	"server_is_load_balancer_target", "ip_not_owned", "source_port_already_used",
	"cloud_resource_ip_not_allowed", "server_not_attached_to_network", "target_already_defined",
	"invalid_load_balancer_type", "load_balancer_already_attached", "targets_without_use_private_ip",
	"load_balancer_not_attached_to_network", "missing_ipv4", "ip_not_available", "no_subnet_available",
	"vswitch_id_already_used", "no_space_left_in_location", "volume_already_attached",
	"firewall_already_applied", "incompatible_network_type", "resource_in_use", "server_already_added",
	"firewall_resource_not_found", "firewall_managed_by_label_selector", "private_net_only_server",
	"firewall_already_removed", "caa_record_does_not_allow_ca", "ca_dns_validation_failed",
	"ca_too_many_authorizations_failed_recently", "ca_too_many_certificates_issued_for_registered_domain",
	"ca_too_many_duplicate_certificates", "could_not_verify_domain_delegated_to_zone",
	"dns_zone_not_found", "dns_zone_is_secondary_zone",
}

// wireNeed is a need entry as the gateway sends it.
type wireNeed struct {
	Permission string `json:"permission"`
	Target     string `json:"target"`
	Refused    bool   `json:"refused"`
}

// hcloudGoError is what hcloud-go v2.54.0 makes of an error response
// (hcloud/client_handler_error.go): a JSON body with a code or message is
// an hcloud.Error with that code; anything else is ErrStatusCode.
func hcloudGoError(rec *httptest.ResponseRecorder) (code string, isAPIError bool) {
	if rec.Body.Len() == 0 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		return "", false
	}
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Error.Code == "" && body.Error.Message == "" {
		return "", false
	}
	return body.Error.Code, true
}

// hcloudGoRetries mirrors hcloud-go v2.54.0's retryPolicy
// (hcloud/client_handler_retry.go) for an error response.
func hcloudGoRetries(rec *httptest.ResponseRecorder) bool {
	if code, ok := hcloudGoError(rec); ok {
		return slices.Contains([]string{"conflict", "rate_limit_exceeded", "bad_gateway", "timeout"}, code)
	}
	return rec.Code == http.StatusBadGateway || rec.Code == http.StatusGatewayTimeout
}

// Gateway denials carry the gateway's own codes. A Hetzner code would send
// Hetzner clients down a path meant for Hetzner's own errors: Terraform's
// provider panics reading the details of an invalid_input error that has
// none, and hcloud-go retries the transient codes.
func TestDenialCodesAreNotHetznerCodes(t *testing.T) {
	h := newTestHarness(t)
	readTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
	}{
		{"body_not_allowed", http.MethodGet, "/hcloud/staging/v1/servers", `{"x":1}`, http.StatusBadRequest},
		{"grant_missing", http.MethodPost, "/hcloud/staging/v1/servers/10/actions/poweroff", "", http.StatusForbidden},
		{"route_not_allowed", http.MethodGet, "/hcloud/staging/v1/no_such_collection", "", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := h.do(tc.method, tc.path, readTok, tc.body)
			code, ok := hcloudGoError(rec)
			if rec.Code != tc.status || !ok {
				t.Fatalf("%s %s = %d %q, want a %d JSON error", tc.method, tc.path, rec.Code, rec.Body.String(), tc.status)
			}
			if slices.Contains(hetznerErrorCodes, code) {
				t.Fatalf("%s %s: code %q is a Hetzner code", tc.method, tc.path, code)
			}
		})
	}
}

// A denial for a failing upstream is retried by Hetzner clients exactly as
// a failing Hetzner API is: hcloud-go retries a plain 502 by its status.
func TestUpstreamDenialRetriedLikeHetzner(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	// Legacy server and modern assignee disagree: the gateway fails closed.
	h.api.seed("staging", "/volumes", 25, "dev-vol-conflict", map[string]string{"env": "dev"}, map[string]any{
		"server":   int64(10),
		"assignee": map[string]any{"id": int64(12), "type": "server"},
	})
	const maxRetries = 3
	requests := 0
	for {
		requests++
		rec := h.do(http.MethodDelete, "/hcloud/staging/v1/volumes/25", tok, "")
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("conflicting volume = %d %q, want 502", rec.Code, rec.Body.String())
		}
		if !hcloudGoRetries(rec) || requests > maxRetries {
			break
		}
	}
	if requests != maxRetries+1 {
		t.Fatalf("hcloud-go sent %d requests, want %d (every retry)", requests, maxRetries+1)
	}
}

// A missing Hetzner permission that policy refuses says to ask the human,
// carries refused in need, and names no gw add command.
func TestRefusedHetznerGrantSaysAskTheHuman(t *testing.T) {
	h := newTestHarnessWithConfig(t, nil, func(cfg *config.Config) {
		cfg.CredentialGroups["all-hcloud"] = []string{"hcloud:read *", "hcloud:write *"}
	})
	// hcloud:write is standing access here; a lifetime makes gw add grant it.
	identity := h.auth.admit(t)
	writePair := credservice.PairInput{Permission: "hcloud:write", Target: "staging"}
	if res, err := h.svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Lifetime: "default", Identity: identity, Pairs: []credservice.PairInput{writePair},
	}); err != nil || !res.GrantedImmediately {
		t.Fatalf("RequestAccess(hcloud:write) = %+v, %v", res, err)
	}
	writeTok := h.auth.bind(identity, writePair)
	rec := h.do(http.MethodPost, "/hcloud/staging/v1/images/10/actions/change_protection", writeTok, `{"delete":false}`)
	var got struct {
		Error struct {
			Code    string     `json:"code"`
			Message string     `json:"message"`
			Need    []wireNeed `json:"need"`
		} `json:"error"`
	}
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("dangerous without a rule = %d %q", rec.Code, rec.Body.String())
	}
	want := wireNeed{Permission: "hcloud:dangerous", Target: "staging", Refused: true}
	if got.Error.Code != "grant_missing" || len(got.Error.Need) != 1 || got.Error.Need[0] != want {
		t.Fatalf("error = %+v, want grant_missing with need %+v", got.Error, want)
	}
	if !strings.HasSuffix(got.Error.Message, "gateway policy does not allow it: ask the human") ||
		strings.Contains(got.Error.Message, "gw add") {
		t.Fatalf("message = %q, want ask the human and no gw add", got.Error.Message)
	}
}

// A request naming a zone it holds no DNS grant for is a missing grant for
// that zone, with the pair to request.
func TestDNSNotGrantedNamesZone(t *testing.T) {
	h := newTestHarness(t)
	writeTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	rec := h.do(http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/change_ttl", writeTok, `{"ttl":600}`)
	var got struct {
		Error struct {
			Code    string     `json:"code"`
			Message string     `json:"message"`
			Need    []wireNeed `json:"need"`
		} `json:"error"`
	}
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		t.Fatalf("DNS write without a DNS grant = %d %q", rec.Code, rec.Body.String())
	}
	want := wireNeed{Permission: "hcloud:dns", Target: "staging/example.com"}
	if got.Error.Code != "grant_missing" || len(got.Error.Need) != 1 || got.Error.Need[0] != want ||
		!strings.HasSuffix(got.Error.Message, "; run: gw add 'hcloud:dns=staging/example.com'") {
		t.Fatalf("error = %+v, want grant_missing naming %+v", got.Error, want)
	}
}
