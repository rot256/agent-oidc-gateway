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
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	secretpkg "github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestIntegrationRunRaw(t *testing.T) {
	const (
		route      = "/gw/v1/raw/redeem"
		marker     = "RawCredentialCanary7fa931"
		secret     = marker + " with =, 'quotes', a newline\nand unicode λ\n"
		shortValue = "could not execute"
		ref        = "gwref:raw/deploy-key"
		maxUses    = 5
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
	var delayReply atomic.Bool
	var replyStatus atomic.Int32
	var expectedPin atomic.Pointer[string]
	var blockCacheStage atomic.Pointer[string]
	f := newConfiguredBearerFixture(t, 3*time.Second, func(cfg *config.Config) {
		cfg.Secrets["deploy-key"] = secretpolicy.SecretConfig{Raw: true, Value: secretpkg.New(secret)}
		cfg.Secrets["short"] = secretpolicy.SecretConfig{Raw: true, Value: secretpkg.New(shortValue)}
		cfg.CredentialGroups["raw"] = []string{"token:raw deploy-key", "token:raw short"}
		cfg.Access["raw"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(maxUses))}
		cfg.CredentialGroups["aws"] = []string{"aws:assume fixture"}
		cfg.Access["aws"] = &config.AccessEntry{None: true}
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
				if err != nil || bytes.Contains(body, []byte("RAW_")) || bytes.Contains(body, []byte(marker)) {
					t.Error("raw request included variable names or values")
				}
				var batch struct {
					Items []struct {
						Secret        string `json:"secret"`
						Grant         string `json:"grant"`
						MaxValueBytes int    `json:"max_value_bytes"`
					} `json:"items"`
					AllowMissing        bool `json:"allow_missing"`
					AvailableValueBytes int  `json:"available_value_bytes"`
				}
				dec := json.NewDecoder(bytes.NewReader(body))
				dec.DisallowUnknownFields()
				if dec.Decode(&batch) != nil || len(batch.Items) == 0 || batch.AvailableValueBytes < 0 {
					t.Error("raw request did not contain a valid batch")
				}
				for _, item := range batch.Items {
					if !slices.Contains([]string{"deploy-key", "short", "missing"}, item.Secret) ||
						item.MaxValueBytes <= 0 || item.MaxValueBytes > 64<<10 {
						t.Error("unexpected raw selector or byte limit")
					}
					if pin := expectedPin.Load(); item.Grant != "" && (pin == nil || item.Grant != *pin) {
						t.Error("unexpected raw grant pin")
					}
				}
				record(fmt.Sprintf("raw %d", len(batch.Items)))
				switch replyStatus.Swap(0) {
				case http.StatusTooManyRequests:
					w.Header().Set("Retry-After", "7")
					w.WriteHeader(http.StatusTooManyRequests)
					fmt.Fprintf(w, `{"error":{"code":"rate_limited","message":%q}}`, marker)
					return
				case http.StatusInternalServerError:
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprintf(w, `{"error":{"code":"invalid_raw_value","message":%q}}`, marker)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				drop, delay := loseReply.Swap(false), delayReply.Swap(false)
				if drop || delay {
					// Commit using the production route, then lose the only reply.
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, r)
					if rec.Code != http.StatusOK {
						t.Error("redemption did not commit before losing the response")
					}
					if delay {
						select {
						case <-r.Context().Done():
							return
						case <-time.After(4 * time.Second):
							w.WriteHeader(rec.Code)
							_, _ = w.Write(rec.Body.Bytes())
							return
						}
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
	run := func(extra []string, args ...string) commandResult {
		t.Helper()
		got := runCommand(t, work, append(slices.Clone(base), extra...), gw, args...)
		if strings.Contains(got.out+got.err, marker) {
			t.Fatal("gw output exposed the raw credential")
		}
		return got
	}
	must := func(extra []string, args ...string) string {
		t.Helper()
		got := run(extra, args...)
		if got.code != 0 || got.err != "" {
			t.Fatalf("gw command returned %d, stdout %q, stderr %q", got.code, got.out, got.err)
		}
		return got.out
	}
	fail := func(code int, diagnostic string, extra []string, args ...string) {
		t.Helper()
		got := run(extra, append([]string{"run"}, args...)...)
		if got.code != code || got.out != "" || !strings.Contains(got.err, diagnostic) {
			t.Fatalf("wanted exit %d and %q, got %d and %q", code, diagnostic, got.code, got.err)
		}
	}
	target := []string{"/bin/sh", "-c", "echo launched"}
	var oversized []string
	for i := range 128 {
		oversized = append(oversized, fmt.Sprintf("RAW_%d=gwref:raw/%s#gr_%s", i, strings.Repeat("a", 30), strings.Repeat("a", 64)))
	}
	fail(2, "batch size limit", oversized, target...)
	fail(1, "workspace", []string{"GW_HCLOUD_PROJECT=fixture"}, target...)
	fail(1, "workspace", []string{"GW_AWS_TARGET=fixture"}, target...)
	fail(2, "invalid Hetzner selection", []string{"RAW_PRIMARY=" + ref, "GW_HCLOUD_PROJECT=bad!"}, target...)
	fail(2, "invalid AWS selection", []string{"RAW_PRIMARY=" + ref, "GW_AWS_TARGET=bad!"}, target...)
	fail(2, "GW_AWS_SOURCE_IP requires GW_AWS_TARGET", []string{"RAW_PRIMARY=" + ref, "GW_AWS_SOURCE_IP=1.1.1.1"}, target...)
	requireEvents()

	must([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "raw-run")
	for _, invalid := range []string{"0", "-1", "2147483648"} {
		result := run(nil, "request", "token:raw=deploy-key", "--max-redemptions="+invalid)
		if result.code != 2 || result.out != "" || !strings.Contains(result.err, "1 to 2147483647") {
			t.Fatal("expected invalid redemption limit to fail at the CLI")
		}
	}
	output := must(nil, "request", "token:raw=deploy-key", "--max-redemptions", "5")
	if !strings.Contains(output, "max_redemptions=5 remaining_redemptions=5") {
		t.Fatal("raw grant submission did not render its budget")
	}
	requireBudget := func(want int) string {
		t.Helper()
		var caps gwclient.CapabilitiesResponse
		if err := json.Unmarshal([]byte(must(nil, "caps", "--json")), &caps); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(caps.Secrets, func(sec gwclient.SecretCapability) bool {
			return sec.Name == "deploy-key" && sec.Raw
		}) {
			t.Fatal("caps --json did not identify a raw secret")
		}
		for _, grant := range caps.LiveGrants {
			if grant.Permission != "token:raw" || grant.Target != "deploy-key" {
				continue
			}
			if grant.MaxRedemptions != maxUses || grant.RemainingRedemptions == nil || *grant.RemainingRedemptions != want || grant.GrantID == "" {
				t.Fatalf("caps --json did not show budget %d/%d", want, maxUses)
			}
			terms := fmt.Sprintf("max_redemptions=%d remaining_redemptions=%d", maxUses, want)
			if status := must(nil, "status"); !strings.Contains(status, terms) {
				t.Fatal("status omitted the live budget")
			}
			if text := must(nil, "caps"); !strings.Contains(text, terms) || !strings.Contains(text, "deploy-key raw=true") {
				t.Fatal("caps omitted the live budget or raw capability")
			}
			return grant.GrantID
		}
		if want != 0 {
			t.Fatal("caps --json omitted the live grant")
		}
		return ""
	}
	id := requireBudget(maxUses)
	expectedPin.Store(&id)
	pinned := ref + "#" + id
	requestJSON := filepath.Join(root, "request.json")
	writeHCloudOracleFile(t, requestJSON, `{"pairs":[{"permission":"token:raw","target":"short","max_redemptions":2147483648}]}`, 0o600)
	if got := run(nil, "request", "--json", requestJSON); got.code != 2 || !strings.Contains(got.err, "1 to 2147483647") {
		t.Fatal("expected invalid JSON redemption limit to fail at the CLI")
	}
	writeHCloudOracleFile(t, requestJSON, `{"defaults":{"max_redemptions":1},"pairs":[{"permission":"token:raw","target":"short"}]}`, 0o600)
	if text := must(nil, "request", "--json", requestJSON); !strings.Contains(text, "max_redemptions=1 remaining_redemptions=1") {
		t.Fatal("JSON defaults did not request a finite budget")
	}
	peer := []string{"GW_DIR=" + filepath.Join(root, "peer", ".gw")}
	if err := os.Mkdir(filepath.Join(root, "peer"), 0o700); err != nil {
		t.Fatal(err)
	}
	must(append(slices.Clone(peer), "GW_CLIENT_TOKEN="+enrolled.Token), "init", "--name", "raw-peer")
	writeHCloudOracleFile(t, requestJSON, `{"pairs":[{"permission":"token:raw","target":"deploy-key","max_redemptions":2}]}`, 0o600)
	if text := must(peer, "request", "--json", requestJSON); !strings.Contains(text, "max_redemptions=2 remaining_redemptions=2") {
		t.Fatal("JSON pair did not request a finite budget")
	}
	fail(4, "raw grant is missing or exhausted", append(slices.Clone(peer), "RAW_PRIMARY="+pinned), target...)
	requireEvents("raw 1")
	if text := must(peer, "status"); !strings.Contains(text, "remaining_redemptions=2") {
		t.Fatal("a foreign pin spent the peer's own grant")
	}

	fail(2, `malformed reference in "RAW_PRIMARY"`, []string{"RAW_PRIMARY=gwref:raw/invalid#pin"}, target...)
	fail(2, "empty variable name", []string{"=" + ref}, target...)
	fail(2, "GW_ALLOW_MISSING must be 0 or 1", []string{"RAW_PRIMARY=" + ref, "GW_ALLOW_MISSING=true"}, target...)
	fail(127, "program not found", []string{"RAW_PRIMARY=" + ref}, "./missing")
	requireEvents()
	fail(4, `Use "gw request token:raw=missing --max-redemptions 1"`,
		[]string{"RAW_PRIMARY=" + ref, "RAW_MISSING=gwref:raw/missing"}, target...)
	requireEvents("raw 2")
	longName := strings.Repeat("X", 32*os.Getpagesize()-len(ref)-2)
	fail(1, "raw values exceed the environment or gateway response size limit",
		[]string{longName + "=" + ref, "GW_ALLOW_MISSING=1"}, target...)
	requireEvents("raw 1")
	replyStatus.Store(http.StatusTooManyRequests)
	fail(1, "Retry in 7s", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")
	replyStatus.Store(http.StatusInternalServerError)
	fail(1, "raw secret cannot be delivered as an environment value", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")
	requireBudget(maxUses)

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
	want := runCommand(t, work, direct, args[0], args[1:]...)
	referenceEnv := append(slices.Clone(common), "RAW_PRIMARY="+ref, "RAW_ALIAS="+pinned, "RAW_MISSING=gwref:raw/missing",
		"GW_CLIENT_TOKEN="+enrolled.Token)
	got := run(referenceEnv, append([]string{"run"}, args...)...)
	if want.code != 42 {
		t.Fatal("native comparison failed to validate its input")
	}
	requireCommandResult(t, got, want)
	requireEvents("raw 3")
	want = runCommandTTY(t, work, append(slices.Clone(direct), "GW_DIR="+filepath.Join(root, "peer", ".gw")), args[0], args[1:]...)
	ptyEnv := append(append(slices.Clone(base), referenceEnv...), peer...)
	ptyEnv = append(ptyEnv, "RAW_ALIAS="+ref)
	got = runCommandTTY(t, work, ptyEnv, gw, append([]string{"run"}, args...)...)
	if strings.Contains(got.out+got.err, marker) {
		t.Fatal("raw launch exposed the credential on a terminal")
	}
	requireCommandResult(t, got, want)
	requireEvents("raw 3")
	requireBudget(maxUses - 1)

	// A loss after debit spends one use. The single request is never replayed.
	loseReply.Store(true)
	fail(1, `Check remaining redemptions with "gw status"`, []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")
	requireBudget(maxUses - 2)

	forwardTarget := "fixture@" + f.upstream.URL
	must(nil, "request", "aws:assume=fixture", "hcloud:read=fixture", "token:use="+forwardTarget)
	providers := []string{"GW_AWS_TARGET=fixture", "GW_HCLOUD_PROJECT=fixture"}
	mixed := append(slices.Clone(providers), "RAW_PRIMARY="+pinned, "FWD=gwref:token/"+forwardTarget)
	fail(4, "no matching Hetzner grant", []string{"RAW_PRIMARY=" + pinned, "GW_HCLOUD_PROJECT=other"}, target...)
	fail(4, "no matching AWS grant", []string{"RAW_PRIMARY=" + pinned, "GW_AWS_TARGET=fixture", "GW_AWS_SOURCE_IP=1.1.1.1"}, target...)
	fail(2, "use a public IPv4 or IPv6 source address", []string{"RAW_PRIMARY=" + pinned, "GW_AWS_TARGET=fixture", "GW_AWS_SOURCE_IP=not-an-ip"}, target...)
	requireEvents()
	fakeHCloud := filepath.Join(work, "hcloud")
	writeHCloudOracleFile(t, fakeHCloud, "#!/bin/sh\necho unexpected-hcloud-exec\nexit 99\n", 0o700)
	must(nil, "request", "hcloud:read=other")
	for _, helpArg := range []string{"--help", "--help=false"} {
		got := run([]string{"RAW_PRIMARY=" + pinned}, "run", fakeHCloud, "server", "ssh", helpArg)
		if got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") ||
			!strings.Contains(got.err, "for help, run plain `hcloud <args>` (no gateway needed)") {
			t.Fatalf("mixed run with ambiguous Hetzner projects and %s: %d %q", helpArg, got.code, got.err)
		}
	}
	requireEvents()
	requireBudget(maxUses - 2)
	must(nil, "release", "hcloud:read=other")
	fail(4, "no matching forwarding grant", []string{"RAW_PRIMARY=" + pinned, "FWD=gwref:token/fixture@https://other.invalid"}, target...)
	requireEvents("mint")
	fail(2, `service wiring also sets or clears "AWS_CONFIG_FILE"`, append(slices.Clone(providers), "AWS_CONFIG_FILE="+pinned), target...)
	requireEvents()
	gen, err := os.ReadFile(filepath.Join(work, ".gw", "current"))
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(work, ".gw", "gens", strings.TrimSpace(string(gen)), "fixed-bearers.json")
	blockCacheStage.Store(&cache)
	fail(1, "save fixed bearer cache", mixed, target...)
	requireEvents("mint", "mint", "delete", "delete")
	if err := os.Remove(cache); err != nil {
		t.Fatal(err)
	}
	fail(4, "raw grant is missing or exhausted", append(slices.Clone(mixed), "RAW_MISSING=gwref:raw/missing"), target...)
	requireEvents("mint", "mint", "raw 2", "delete", "delete")
	requireBudget(maxUses - 2)

	delayReply.Store(true)
	fail(1, "could not confirm raw redemption", []string{"RAW_PRIMARY=" + pinned, "FWD=gwref:token/" + forwardTarget}, target...)
	requireEvents("mint", "raw 1", "delete")
	requireBudget(maxUses - 3)

	badProgram := filepath.Join(work, "not-an-executable-format")
	writeHCloudOracleFile(t, badProgram, "no executable header\n", 0o700)
	postDebit := append(slices.Clone(mixed), "RAW_SHORT=gwref:raw/short")
	fail(126, "could not execute program", postDebit, badProgram)
	requireEvents("mint", "mint", "raw 2", "delete", "delete")
	requireBudget(maxUses - 4)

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
	requireCommandResult(t, got, commandResult{out: "mixed launch\n"})
	requireEvents("mint", "mint", "raw 1")

	fail(4, "raw grant is missing or exhausted", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")
	requireBudget(0)
	if strings.Contains(f.log.String(), marker) {
		t.Fatal("gateway logs exposed the raw credential")
	}
	assertNoRunCredentialsOnDisk(t, work, marker, shortValue)
}
