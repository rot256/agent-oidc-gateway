//go:build e2e

package e2e_test

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

const runOracleAccount = "123456789012"

// Run two installed clients as siblings under a single bx run relay.
func TestRunProviderOracle(t *testing.T) {
	awsCLI, hcloud := os.Getenv("GW_AWS_ORACLE"), os.Getenv("GW_HCLOUD_ORACLE")
	if !filepath.IsAbs(awsCLI) || !filepath.IsAbs(hcloud) {
		if os.Getenv("GW_REQUIRE_RUN_ORACLE") == "" {
			t.Skip("set GW_AWS_ORACLE and GW_HCLOUD_ORACLE")
		}
		t.Fatal("both CLI paths must be absolute")
	}
	root, work := t.TempDir(), t.TempDir()
	gw := buildRunGW(t, root)
	sts := stsfake.NewServer(t, time.Now, func(_ *http.Request, c stsfake.Call) bool {
		if !c.SignedBy("fixture-issuer", "") || !strings.Contains(c.Form.Get("Policy"), "sts:GetCallerIdentity") {
			t.Error("unexpected role session")
		}
		return true
	})
	provider := awsFixtureTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		if err := r.ParseForm(); err != nil || r.URL.Host != "sts.us-west-2.amazonaws.com" || r.PostForm.Get("Action") != "GetCallerIdentity" {
			t.Error("unexpected AWS request")
		}
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/xml")
		io.WriteString(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:role/fixture</Arn><UserId>fixture</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		return w.Result(), nil
	})
	var mu sync.Mutex
	identities := map[string][32]byte{}
	f := newBearerFixtureWithOptions(t, time.Hour, func(cfg *config.Config) {
		cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/fixture", Region: "us-west-2", STSEndpointURL: sts.URL, AccessKeyID: "fixture-issuer", SecretAccessKey: secret.New("fixture-issuer-secret")}
		cfg.CredentialGroups["tools"] = []string{"aws:sts:GetCallerIdentity us-west-2", "hcloud:read fixture"}
		delete(cfg.CredentialGroups, "hetzner")
		delete(cfg.Access, "hetzner")
		cfg.Access["tools"] = &config.AccessEntry{None: true}
	}, []credservice.ManagerOption{credservice.WithAWSProxyTransport(provider)}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, prefix := range []string{aws.ProxyRoute, "/hcloud/fixture/v1/"} {
				if strings.HasPrefix(r.URL.Path, prefix) {
					if r.ProtoMajor != 3 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
						t.Error("missing mTLS identity")
					} else {
						mu.Lock()
						identities[prefix] = sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
						mu.Unlock()
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	env := append(runTestEnv(root, f.gateway), "BX_CLIENT_TOKEN="+enrolled.Token, "BX_HCLOUD_PROJECT=fixture", "AWS_DEFAULT_REGION=us-west-2", "AWS_REGION=us-west-2", "AWS_MAX_ATTEMPTS=1", "AWS_PAGER=")
	const script = `
set -eu
test "$HCLOUD_ENDPOINT" = "$AWS_ENDPOINT_URL/hcloud/fixture/v1"
"$1" sts get-caller-identity --query Account --output text > account &
pid=$!
"$2" server list -o noheader -o columns=name
wait "$pid"
cat account
`
	got := runCommand(t, work, env, gw, "run", "/bin/sh", "-c", script, "sh", awsCLI, hcloud)
	if got.code != 0 || strings.Join(strings.Fields(got.out), " ") != "fixture "+runOracleAccount {
		t.Fatalf("combined tools: %d %q %q", got.code, got.out, got.err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(identities) != 2 || identities[aws.ProxyRoute] != identities["/hcloud/fixture/v1/"] {
		t.Fatal("the two tools did not use the same enrolled client")
	}
}

func newToolDecider(t *testing.T, allow func(decider.Input) bool) *httptest.Server {
	t.Helper()
	jev := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ State decider.Input }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if allow(payload.State) {
			io.WriteString(w, `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.95,"deny":0.05},"confidence":0.95}},"model":"jev-1.14.0"}`)
		} else {
			io.WriteString(w, `{"answers":{"decision":{"choice":"deny","probabilities":{"approve":0.05,"deny":0.95},"confidence":0.95}},"model":"jev-1.14.0"}`)
		}
	}))
	t.Cleanup(jev.Close)
	return jev
}

// requireOracleVersion fails t unless res is a successful version command
// whose first line matches the oracle manifest's pattern for tool.
func requireOracleVersion(t *testing.T, tool string, res commandResult) {
	t.Helper()
	pin, versionRe := oracletools.MustTool(t, tool)
	first, _, _ := strings.Cut(res.out, "\n")
	if res.code != 0 || !versionRe.MatchString(first) {
		t.Fatalf("unexpected %s oracle version (want %s): %+v", tool, pin.Version, res)
	}
}
