//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestIntegrationRunRaw(t *testing.T) {
	const (
		route  = "/gw/v1/raw/redeem"
		secret = "a raw fixture with =, 'quotes', a newline\nand unicode λ\n"
		ref    = "gwref:raw/deploy-key"
	)
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}

	var events []string
	var mu sync.Mutex
	record := func(event string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}
	requireEvents := func(want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(events, want) {
			t.Fatalf("gateway actions = %v, want %v", events, want)
		}
		events = nil
	}
	var loseReply atomic.Bool
	var blockCacheStage atomic.Pointer[string]
	f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
		cfg.Secrets["deploy-key"] = secretpolicy.SecretConfig{Raw: true, Value: secret}
		cfg.CredentialGroups["raw"] = []string{"token:raw deploy-key"}
		cfg.Access["raw"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(3))}
		cfg.CredentialGroups["aws"] = []string{"aws:assume fixture"}
		cfg.Access["aws"] = &config.AccessEntry{None: true}
		cfg.AWS = aws.Config{
			Region: "us-east-1", AccessKeyID: "gateway-issuer", SecretAccessKey: "gateway-issuer-secret",
			Templates: map[string]aws.Template{"fixture": {
				RoleARN:       "arn:aws:iam::123456789012:role/fixture",
				SessionPolicy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
			}},
		}
	}, func(s *http.Server) {
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == bearerRoute:
				record("mint")
				if path := blockCacheStage.Swap(nil); path != nil {
					if err := os.Mkdir(*path, 0o700); err != nil {
						t.Error(err)
					}
				}
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, bearerRoute+"/"):
				record("delete")
			case r.URL.Path == route:
				if r.Method != http.MethodPost || r.Proto != "HTTP/1.1" || !r.Close ||
					r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || r.TLS.DidResume ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" ||
					r.Header.Get("X-Idempotency-Key") != "" {
					t.Error("expected a single-use HTTP/1.1 request with mTLS only")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || bytes.Contains(body, []byte("RAW_")) || bytes.Contains(body, []byte(secret)) {
					t.Error("raw request included variable names or values")
				}
				var batch struct {
					Items []json.RawMessage `json:"items"`
				}
				if json.Unmarshal(body, &batch) != nil {
					t.Error("raw request did not contain a valid batch")
				}
				record(fmt.Sprintf("raw %d", len(batch.Items)))
				r.Body = io.NopCloser(bytes.NewReader(body))
				if loseReply.Swap(false) {
					// Commit using the production route, then lose the only reply.
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, r)
					if rec.Code != http.StatusOK {
						t.Error("redemption did not commit before losing the response")
					}
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	base := runTestEnv(root, f.gateway)
	run := func(extra []string, args ...string) hcloudOracleResult {
		t.Helper()
		got := runHCloudOracle(t, work, append(slices.Clone(base), extra...), gw, args...)
		if strings.Contains(got.out+got.err, secret) {
			t.Fatal("gw output exposed the raw credential")
		}
		return got
	}
	must := func(extra []string, args ...string) {
		t.Helper()
		if got := run(extra, args...); got.code != 0 || got.err != "" {
			t.Fatalf("gw command returned %d, stdout %q, stderr %q", got.code, scrubSecrets(got.out), scrubSecrets(got.err))
		}
	}
	fail := func(code int, diagnostic string, extra []string, args ...string) {
		t.Helper()
		got := run(extra, append([]string{"run"}, args...)...)
		if got.code != code || got.out != "" || !strings.Contains(got.err, diagnostic) {
			t.Fatalf("wanted exit %d and %q, got %d and %q", code, diagnostic, got.code, scrubSecrets(got.err))
		}
	}
	must([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "raw-run")
	envMap := make(map[string]string)
	for _, entry := range base {
		name, value, _ := strings.Cut(entry, "=")
		envMap[name] = value
	}
	session, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{
		Cwd: work, Getenv: func(name string) string { return envMap[name] },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	var grant struct {
		Pairs []credservice.RequestPairResult `json:"pairs"`
	}
	f.gateway.expect(t, session.HTTPClient, "/gw/v1/requests", "",
		json.RawMessage(`{"pairs":[{"permission":"token:raw","target":"deploy-key","max_redemptions":3}]}`),
		http.StatusOK, &grant)
	if len(grant.Pairs) != 1 || grant.Pairs[0].GrantID == "" || grant.Pairs[0].MaxRedemptions != 3 {
		t.Fatal("expected a live raw grant with three redemptions")
	}
	pinned := ref + "#" + grant.Pairs[0].GrantID

	target := []string{"/bin/sh", "-c", "echo launched"}
	fail(2, `malformed reference in "RAW_PRIMARY"`, []string{"RAW_PRIMARY=gwref:raw/invalid#pin"}, target...)
	fail(127, "program not found", []string{"RAW_PRIMARY=" + ref}, "./missing")
	requireEvents()
	fail(4, `raw grant is missing or exhausted for "RAW_MISSING"`,
		[]string{"RAW_PRIMARY=" + ref, "RAW_MISSING=gwref:raw/missing"}, target...)
	requireEvents("raw 2")
	longName := strings.Repeat("X", 32*os.Getpagesize()-len(ref)-2)
	fail(1, "raw values exceed the environment or gateway response size limit",
		[]string{longName + "=" + ref, "GW_ALLOW_MISSING=1"}, target...)
	requireEvents("raw 1")

	const nativeCommand = `
test "$(printf %s "$RAW_PRIMARY" | sha256sum)" = "$RAW_DIGEST  -" &&
test "$RAW_PRIMARY" = "$RAW_ALIAS" &&
test "${RAW_MISSING-unset}" = unset &&
test "${GW_CLIENT_TOKEN-unset}" = unset &&
test "$RAW_LITERAL" = "prefix $1" &&
test "$1" = gwref:raw/deploy-key || exit 99
printf 'native stdout\n'
printf 'native stderr\n' >&2
exit 42
`
	args := []string{"/bin/sh", "-c", nativeCommand, "sh", ref}
	digest := fmt.Sprintf("RAW_DIGEST=%x", sha256.Sum256([]byte(secret)))
	common := []string{"GW_ALLOW_MISSING=1", digest,
		"RAW_LITERAL=prefix " + ref, "GW_CA_FILE=/missing-service-ca"}
	direct := append(append(slices.Clone(base), common...), "RAW_PRIMARY="+secret, "RAW_ALIAS="+secret)
	want := runHCloudOracle(t, work, direct, args[0], args[1:]...)
	got := run(append(slices.Clone(common), "RAW_PRIMARY="+ref, "RAW_ALIAS="+pinned, "RAW_MISSING=gwref:raw/missing",
		"GW_CLIENT_TOKEN="+enrolled.Token), append([]string{"run"}, args...)...)
	if want.code != 42 {
		t.Fatal("native comparison failed to validate its input")
	}
	requireHCloudOracleResult(t, got, want)
	requireEvents("raw 3")

	// A loss after debit spends one use. The single request is never replayed.
	loseReply.Store(true)
	fail(1, "could not confirm raw redemption", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")

	forwardTarget := "fixture@" + f.upstream.URL
	must(nil, "request", "aws:assume=fixture", "hcloud:read=fixture", "token:use="+forwardTarget)
	providers := []string{"GW_AWS_TARGET=fixture", "GW_HCLOUD_PROJECT=fixture"}
	mixed := append(slices.Clone(providers), "RAW_PRIMARY="+pinned, "FWD=gwref:token/"+forwardTarget)
	fail(4, "no matching forwarding grant", []string{"RAW_PRIMARY=" + pinned, "FWD=gwref:token/fixture@https://other.invalid"}, target...)
	requireEvents("mint")
	fail(2, `service wiring also sets or clears "AWS_CONFIG_FILE"`, append(slices.Clone(providers), "AWS_CONFIG_FILE="+pinned), target...)
	requireEvents()
	cache := filepath.Join(work, ".gw", "gens", session.Generation.ID, "fixed-bearers.json")
	blockCacheStage.Store(&cache)
	fail(1, "save fixed bearer cache", mixed, target...)
	requireEvents("mint", "mint", "delete", "delete")
	if err := os.Remove(cache); err != nil {
		t.Fatal(err)
	}
	fail(4, "raw grant is missing or exhausted", append(slices.Clone(mixed), "RAW_MISSING=gwref:raw/missing"), target...)
	requireEvents("mint", "mint", "raw 2", "delete", "delete")

	const mixedCommand = `
test "$(printf %s "$RAW_PRIMARY" | sha256sum)" = "$RAW_DIGEST  -" &&
test -r "$AWS_CONFIG_FILE" && grep -q '^credential_process = ' "$AWS_CONFIG_FILE" &&
test "${AWS_ACCESS_KEY_ID-unset}" = unset &&
test "$HCLOUD_ENDPOINT" = "$GW_ORIGIN/hcloud/fixture/v1" &&
test "$HETZNER_ENDPOINT" = "$GW_ORIGIN/hetzner/fixture/v1" &&
test "${#HCLOUD_TOKEN}" -eq 64 &&
test "${FWD#gwd_}" != "$FWD" && test -r "$FWD_GW_CA_FILE" &&
test "$FWD_GW_URL" = "$GW_ORIGIN/fwd/https/$FORWARD_HOST" &&
printf 'mixed launch\n'
`
	got = run(append(slices.Clone(mixed), digest, "AWS_ACCESS_KEY_ID=ambient",
		"FORWARD_HOST="+strings.TrimPrefix(f.upstream.URL, "https://")), "run", "/bin/sh", "-c", mixedCommand)
	requireHCloudOracleResult(t, got, hcloudOracleResult{out: "mixed launch\n"})
	requireEvents("mint", "mint", "raw 1")

	fail(4, "raw grant is missing or exhausted", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")
	if strings.Contains(f.log.String(), secret) {
		t.Fatal("gateway logs exposed the raw credential")
	}
	assertNoRunCredentialsOnDisk(t, work, secret)
}
