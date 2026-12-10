package credservice

import (
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// requireNeed fails unless the 403 grant_missing body names exactly need.
func requireNeed(t *testing.T, body, need string) {
	t.Helper()
	if !strings.Contains(body, `"code":"grant_missing"`) || !strings.Contains(body, `"need":[`+need+`]`) {
		t.Fatalf("body %s\nwant need [%s]", body, need)
	}
}

// A missing raw secret is named with the redemption budget a request
// needs, since every approval-free raw rule requires one; a raw secret no
// rule covers is marked refused.
func TestRawNeedCarriesBudgetAndRefusal(t *testing.T) {
	cfg := rawConfig()
	cfg.Secrets["vault"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("vault-canary")}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	redeem := func(name string) string {
		r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
			`{"items":[{"secret":"`+name+`","max_value_bytes":32}],"available_value_bytes":32}`)
		if r.Code != http.StatusForbidden {
			t.Fatalf("redeem %s = %d %s, want 403", name, r.Code, r.Body)
		}
		return r.Body.String()
	}
	requireNeed(t, redeem("deploy"), `{"permission":"token:raw","target":"deploy","max_redemptions":1}`)
	requireNeed(t, redeem("vault"), `{"permission":"token:raw","target":"vault","max_redemptions":1,"refused":true}`)
}

// A raw request without a budget, which only budgeted rules could approve,
// names the same secret with a budget as the allowed alternative instead of
// claiming no allowed pair serves the purpose.
func TestUnbudgetedRawRequestNamesBudgetedAlternative(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)
	r := control(m, t.Context(), p, http.MethodPost, routeRequests, `{"pairs":[{"permission":"token:raw","target":"deploy"}]}`)
	body := r.Body.String()
	if r.Code != http.StatusForbidden ||
		!strings.Contains(body, `"alternative":{"permission":"token:raw","target":"deploy","max_redemptions":1}`) ||
		strings.Contains(body, "no allowed pair") {
		t.Fatalf("unbudgeted raw request = %d %s, want the budgeted pair as alternative", r.Code, body)
	}
}

// A forwarded token no rule covers is marked refused in the bearer error.
func TestBearerNeedMarksRefusedPair(t *testing.T) {
	cfg := concConfig(t)
	delete(cfg.CredentialGroups, "secrets")
	delete(cfg.Access, "secrets")
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	r := control(m, t.Context(), p, http.MethodPost, routeBearers, `{"audience":"token/`+concSecret+`@`+concSecretDest+`"}`)
	if r.Code != http.StatusForbidden {
		t.Fatalf("bearer without grant = %d %s, want 403", r.Code, r.Body)
	}
	requireNeed(t, r.Body.String(), `{"permission":"token:use","target":"`+concSecret+`@`+concSecretDest+`","refused":true}`)
}

// An AWS template no rule covers is marked refused in the credentials
// error, keeping the source address it was asked for.
func TestAWSNeedMarksRefusedPair(t *testing.T) {
	cfg := concConfig(t)
	cfg.AWS = aws.Config{
		Region: "us-east-1", STSEndpointURL: "https://sts.example.invalid", AccessKeyID: "fixture-issuer-key", SecretAccessKey: secret.New("fixture-issuer-secret"),
		Templates: map[string]aws.Template{"unruled": {
			RoleARN: awsTestRoleARN, SessionPolicy: awsTestPolicy, ExternalID: "external-fixture",
			SourceIPs: []string{"93.184.216.0/24"}, AllowedRegions: []string{"us-east-1"},
		}},
	}
	m := newConcManager(t, cfg)
	p, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "aws")
	r := control(m, t.Context(), p, http.MethodPost, routeAWSCredentials, `{"target":"unruled","source_ip":"93.184.216.10"}`)
	if r.Code != http.StatusForbidden {
		t.Fatalf("AWS credentials without grant = %d %s, want 403", r.Code, r.Body)
	}
	requireNeed(t, r.Body.String(), `{"permission":"aws:assume","target":"unruled","source_ip":"93.184.216.10","refused":true}`)
}
