//go:build e2e

package e2e_test

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	secretpkg "github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

// Standing AWS access through the real gw and gateway: an approval-free AWS
// rule needs no gw add. The template binds credentials to the agent's
// source IP; the gateway keeps the IP gw reports, so a later command with
// no IP set gets credentials bound to it, and the output of the credential
// helper is the same either way.
func TestIntegrationStandingAWS(t *testing.T) {
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var policies []string
	sts := stsfake.NewServer(t, time.Now, func(_ *http.Request, call stsfake.Call) bool {
		if call.Form.Get("Action") == "GetScopedCredentials" && call.Form.Has("DurationSeconds") {
			mu.Lock()
			policies = append(policies, call.Form.Get("Policy"))
			mu.Unlock()
		}
		return true
	})
	f := newConfiguredBearerFixture(t, 3*time.Second, func(cfg *config.Config) {
		cfg.CredentialGroups["aws"] = []string{"aws:assume bound"}
		cfg.Access["aws"] = &config.AccessEntry{None: true}
		cfg.AWS = aws.Config{
			Region: "us-east-1", STSEndpointURL: sts.URL,
			AccessKeyID: "gateway-issuer", SecretAccessKey: secretpkg.New("gateway-issuer-secret"),
			Templates: map[string]aws.Template{"bound": {
				RoleARN:       "arn:aws:iam::123456789012:role/fixture",
				SourceIPs:     []string{"93.184.216.0/24"},
				SessionPolicy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:GetScopedCredentials"],"Resource":"*"}]}`,
			}},
		}
	})
	base := runTestEnv(root, f.gateway)
	run := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(base), extra...), gw, args...)
	}
	if got := run([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "aws-standing"); got.code != 0 {
		t.Fatalf("gw init: %+v", got)
	}
	// The credential helper's stdout is the AWS credential_process document.
	helper := []string{"run", "/bin/sh", "-c", `exec /bin/sh -c "$(sed -n 's/^credential_process = //p' "$AWS_CONFIG_FILE")"`}
	first := run([]string{"GW_AWS_TARGET=bound", "GW_AWS_SOURCE_IP=93.184.216.34"}, helper...)
	if first.code != 0 || first.err != "" || !strings.Contains(first.out, `"AccessKeyId"`) {
		t.Fatalf("standing AWS with a reported source IP: %+v", first)
	}
	second := run([]string{"GW_AWS_TARGET=bound"}, helper...)
	if second.code != 0 || second.err != "" || second.out != first.out {
		t.Fatalf("standing AWS with the stored source IP: %+v, first %+v", second, first)
	}
	mu.Lock()
	bound := slices.Clone(policies)
	mu.Unlock()
	if len(bound) != 1 || !strings.Contains(bound[0], "93.184.216.34") {
		t.Fatalf("credentials were not bound once to the reported IP: %q", bound)
	}
	// A disallowed address is an ordinary refusal.
	refused := run([]string{"GW_AWS_TARGET=bound", "GW_AWS_SOURCE_IP=1.1.1.1"}, helper...)
	if refused.code == 0 || refused.out != "" || !strings.Contains(refused.err, "source_ip") {
		t.Fatalf("disallowed source IP: %+v", refused)
	}
	if strings.Contains(first.out+second.out, "source_ip") {
		t.Fatal("the source IP exchange showed in the output")
	}
}
