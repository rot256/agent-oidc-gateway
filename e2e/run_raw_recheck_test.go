//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	secretpkg "github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// When the AWS grant expires between the raw redemption and gw's re-check
// of it, the redemption is already spent: gw names the missing AWS grant
// and still says to check the remaining redemptions.
func TestIntegrationRunRawAWSRecheckNotice(t *testing.T) {
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	var awsExpiry atomic.Pointer[time.Time]
	f := newConfiguredBearerFixture(t, 3*time.Second, func(cfg *config.Config) {
		cfg.Secrets["deploy-key"] = secretpolicy.SecretConfig{Raw: true, Value: secretpkg.New("recheck-secret")}
		cfg.CredentialGroups["raw"] = []string{"token:raw deploy-key"}
		cfg.Access["raw"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(2))}
		// A person approves AWS: an approval-free rule would be standing
		// access, which outlives the expiring grant.
		cfg.CredentialGroups["aws"] = []string{"aws:assume fixture"}
		cfg.Access["aws"] = &config.AccessEntry{Principals: []string{"user:approver"}}
		cfg.AWS = aws.Config{
			Region: "us-east-1", AccessKeyID: "gateway-issuer", SecretAccessKey: secretpkg.New("gateway-issuer-secret"),
			Templates: map[string]aws.Template{"fixture": {
				RoleARN:           "arn:aws:iam::123456789012:role/fixture",
				SourceIPFromAgent: new(false),
				SessionPolicy:     `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
			}},
		}
	}, func(s *http.Server) {
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/gw/v1/raw/redeem" {
				next.ServeHTTP(w, r)
				return
			}
			expiry := awsExpiry.Swap(nil)
			if expiry == nil {
				next.ServeHTTP(w, r)
				return
			}
			// Debit the redemption, then hold the reply until the AWS
			// grant has expired, before gw re-checks it.
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			time.Sleep(time.Until(*expiry) + 100*time.Millisecond)
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		})
	})
	base := runTestEnv(root, f.gateway)
	run := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(base), extra...), gw, args...)
	}
	must := func(extra []string, args ...string) string {
		t.Helper()
		got := run(extra, args...)
		if got.code != 0 || got.err != "" {
			t.Fatalf("gw %v returned %d, stdout %q, stderr %q", args, got.code, got.out, got.err)
		}
		return got.out
	}
	must([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "raw-recheck")
	must(nil, "add", "token:raw=deploy-key", "--max-redemptions", "2")
	f.approveAdd(t, run(nil, "add", "aws:assume=fixture", "--lifetime", "3s", "--refresh=false"))
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(must(nil, "caps", "--json")), &caps); err != nil {
		t.Fatal(err)
	}
	for _, g := range caps.LiveGrants {
		if g.Permission == "aws:assume" && g.ExpiresAt != nil {
			awsExpiry.Store(g.ExpiresAt)
		}
	}
	if awsExpiry.Load() == nil {
		t.Fatal("caps --json omitted the expiring AWS grant")
	}
	got := run([]string{"RAW_PRIMARY=gwref:raw/deploy-key", "GW_AWS_TARGET=fixture"}, "run", "/bin/sh", "-c", "echo launched")
	if got.code == 0 || got.out != "" ||
		!strings.Contains(got.err, `run: gw add 'aws:assume=fixture'; check remaining redemptions with "gw status"`) {
		t.Fatalf("AWS grant expired after the redemption: exit %d, stderr %q; want the AWS hint and the redemptions notice", got.code, got.err)
	}
}
