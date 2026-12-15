//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestIntegrationCapabilitiesAndPerClientPolicy(t *testing.T) {
	root := t.TempDir()
	alphaWork := filepath.Join(root, "alpha")
	sigmaWork := filepath.Join(root, "sigma")
	otherWork := filepath.Join(root, "other")
	for _, d := range []string{alphaWork, sigmaWork, otherWork} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	_, ghOrigin := startTypedGitHub(t, pki)
	f.githubOrigin = ghOrigin
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	const (
		alphaTok = "gwc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
		sigmaTok = "gwc_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ"
		otherTok = "gwc_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCQ"
	)

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", ca, alphaTok, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture", fmt.Sprintf("  token: %q", githubToken), 1)
	plain = strings.Replace(plain,
		"credential-groups:\n",
		`capabilities:
  dev-copy:
    description: Same members as repo-dev.
    pairs:
      - "github:contents:write={repo}@agent/{agent}/*"
      - "github:pull-requests:write={repo}"
      - "github:actions:write={repo}"
  github-read:
    description: Read repository code, pull requests, issues and CI runs.
    pairs:
      - "github:contents:read={repo}"
      - "github:pull-requests:read={repo}"
      - "github:issues:read={repo}"
      - "github:actions:read={repo}"
  repo-dev:
    description: Work on a repository on own branches, PRs and CI.
    pairs:
      - "github:contents:write={repo}@agent/{agent}/*"
      - "github:pull-requests:write={repo}"
      - "github:actions:write={repo}"
credential-groups:
  reads-acme:
    - "github:contents:read acme/*"
    - "github:pull-requests:read acme/*"
    - "github:issues:read acme/*"
    - "github:actions:read acme/*"
  repo-dev-acme:
    - "repo-dev acme/*"
    - "dev-copy acme/*"
`,
		1,
	)
	plain = strings.Replace(plain,
		"access:\n",
		`access:
  reads-acme:
    clients: [alpha]
    approvers: none
  repo-dev-acme:
    - clients: [alpha]
      approvers: none
    - clients: [sigma]
      approvers: ["idp:ops"]
`,
		1,
	)
	plain = strings.Replace(plain,
		fmt.Sprintf("clients:\n  test-agent:\n    token-hash: %q\n", config.HashClientToken(alphaTok)),
		fmt.Sprintf("clients:\n  alpha:\n    token-hash: %q\n  sigma:\n    token-hash: %q\n  other:\n    token-hash: %q\n",
			config.HashClientToken(alphaTok), config.HashClientToken(sigmaTok), config.HashClientToken(otherTok)),
		1,
	)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict: %v\n%s", err, plain)
	}
	cfgPath := filepath.Join(root, "bxtion.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	baseEnv := runTestEnv(root, f)
	runGW := func(workDir string, extra []string, args ...string) commandResult {
		t.Helper()
		env := append(slices.Clone(baseEnv), "BX_DIR="+filepath.Join(workDir, ".bx"))
		return runCommand(t, workDir, append(env, extra...), gwBin, args...)
	}

	// Enroll all three clients.
	if got := runGW(alphaWork, []string{"BX_CLIENT_TOKEN=" + alphaTok}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("alpha init: %+v", got)
	}
	if got := runGW(sigmaWork, []string{"BX_CLIENT_TOKEN=" + sigmaTok}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("sigma init: %+v", got)
	}
	if got := runGW(otherWork, []string{"BX_CLIENT_TOKEN=" + otherTok}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("other init: %+v", got)
	}

	// 1. Per-client `bx caps` visibility.
	hCaps := runGW(alphaWork, nil, "caps")
	if hCaps.code != 0 || hCaps.err != "" {
		t.Fatalf("alpha bx caps: %+v", hCaps)
	}
	for _, want := range []string{"github-read=OWNER/REPO", "repo-dev=OWNER/REPO", "github-read acme/* (standing)"} {
		if !strings.Contains(hCaps.out, want) {
			t.Fatalf("alpha bx caps missing %q:\n%s", want, hCaps.out)
		}
	}
	sigmaCaps := runGW(sigmaWork, nil, "caps")
	if sigmaCaps.code != 0 || !strings.Contains(sigmaCaps.out, "repo-dev=OWNER/REPO") || strings.Contains(sigmaCaps.out, "github-read") {
		t.Fatalf("sigma bx caps wrong visibility:\n%s", sigmaCaps.out)
	}
	otherCaps := runGW(otherWork, nil, "caps")
	if otherCaps.code != 0 || !strings.Contains(otherCaps.out, `capabilities: none available; run "bx caps --full"`) {
		t.Fatalf("other bx caps unexpected:\n%s", otherCaps.out)
	}

	// 2. alpha auto-approved capability flow, partial release, and capability release.
	hAdd := runGW(alphaWork, nil, "add", "repo-dev="+githubRepo)
	if hAdd.code != 0 || hAdd.err != "" {
		t.Fatalf("alpha bx add repo-dev: %+v", hAdd)
	}
	hStatus := runGW(alphaWork, nil, "status")
	if hStatus.code != 0 || !strings.Contains(hStatus.out, "repo-dev acme/widgets (until ") {
		t.Fatalf("alpha bx status missing grouped capability:\n%s", hStatus.out)
	}
	if got := runGW(alphaWork, nil, "rm", "github:actions:write="+githubRepo); got.code != 0 {
		t.Fatalf("alpha bx rm actions:write: %+v", got)
	}
	hPartial := runGW(alphaWork, nil, "status")
	if hPartial.code != 0 || !strings.Contains(hPartial.out, "repo-dev acme/widgets (partial, until ") {
		t.Fatalf("alpha partial status missing marker:\n%s", hPartial.out)
	}
	if got := runGW(alphaWork, nil, "rm", "repo-dev="+githubRepo); got.code != 0 {
		t.Fatalf("alpha bx rm repo-dev: %+v", got)
	}
	hCleared := runGW(alphaWork, nil, "status", "--full")
	if hCleared.code != 0 || !strings.Contains(hCleared.out, "live_grants: 0") {
		t.Fatalf("alpha status after capability rm:\n%s", hCleared.out)
	}

	// 3. sigma manual approval flow: collapsed approval page with warnings visible before <details>, approve, use `bx gh`, inspect Agents page.
	sigmaAdd := runGW(sigmaWork, nil, "add", "repo-dev="+githubRepo)
	if sigmaAdd.code != 10 || sigmaAdd.err != "" {
		t.Fatalf("sigma bx add repo-dev: %+v", sigmaAdd)
	}
	sigmaReqID := extractCLIField(t, sigmaAdd.out, "request_id: ")
	sigmaLink := extractCLIField(t, sigmaAdd.out, "approval_url: ")

	resp, err := ui.Get(sigmaLink)
	if err != nil {
		t.Fatal(err)
	}
	approveRaw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status=%d err=%v", sigmaLink, resp.StatusCode, err)
	}
	approveHTML := string(approveRaw)
	detailsIdx := strings.Index(approveHTML, `<details class="capability-details">`)
	if detailsIdx < 0 {
		t.Fatalf("approval page missing collapsed capability details:\n%s", approveHTML)
	}
	beforeDetails := approveHTML[:detailsIdx]
	for _, want := range []string{
		`Client <bdi>sigma</bdi>`,
		`<bdi>repo-dev</bdi>`,
		`<code class="target"><bdi>acme/widgets</bdi></code>`,
		`Can approve pull requests.`,
	} {
		if !strings.Contains(beforeDetails, want) {
			t.Fatalf("collapsed approval summary missing %q:\n%s", want, beforeDetails)
		}
	}
	if !strings.Contains(approveHTML[detailsIdx:], `<summary>Show permissions</summary>`) {
		t.Fatalf("approval page missing plain Show permissions summary")
	}

	form := loadForm(t, ui, sigmaLink, "/approve/"+sigmaReqID+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatalf("approval did not confirm:\n%s", body)
	}
	if waited := runGW(sigmaWork, nil, "wait"); waited.code != 0 || waited.err != "" {
		t.Fatalf("sigma bx wait after approval: %+v", waited)
	}
	if prView := runGW(sigmaWork, nil, "gh", "pr", "view", "42", "-R", githubRepo); prView.code != 0 || !strings.Contains(prView.out, "Fixture title") {
		t.Fatalf("sigma bx gh pr view after capability approval: %+v", prView)
	}

	// Agents page shows sigma client and grouped repo-dev capability.
	agentsResp, err := ui.Get(f.uiOrigin + "/")
	if err != nil {
		t.Fatal(err)
	}
	agentsRaw, err := io.ReadAll(agentsResp.Body)
	_ = agentsResp.Body.Close()
	if err != nil || agentsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: status=%d err=%v", agentsResp.StatusCode, err)
	}
	for _, want := range []string{`<bdi>sigma</bdi>`, `<bdi>repo-dev</bdi>`, `<summary>Show permissions</summary>`} {
		if !strings.Contains(string(agentsRaw), want) {
			t.Fatalf("agents page missing %q:\n%s", want, string(agentsRaw))
		}
	}

	readIDs := func() []string {
		c := runGW(sigmaWork, nil, "caps", "--full", "--json")
		var v struct {
			Live []struct {
				ID string `json:"grant_id"`
			} `json:"live_grants"`
		}
		if c.code != 0 || json.Unmarshal([]byte(c.out), &v) != nil {
			t.Fatalf("caps full failed: %+v", c)
		}
		var out []string
		for _, g := range v.Live {
			if g.ID == "" {
				t.Fatal("empty grant id")
			}
			out = append(out, g.ID)
		}
		slices.Sort(out)
		return out
	}
	plainCaps := runGW(sigmaWork, nil, "caps", "--json")
	if plainCaps.code != 0 {
		t.Fatal(plainCaps.err)
	}
	if strings.Contains(plainCaps.out, "availability_unverified") {
		t.Errorf("plain JSON includes availability_unverified:\n%s", plainCaps.out)
	}
	before := readIDs()
	if len(before) != 3 {
		t.Fatalf("expected 3 repo-dev grants, got %d", len(before))
	}
	description := "<bdi>repo-dev</bdi>"
	for _, name := range []string{"dev-copy", "repo-dev"} {
		rm := runGW(sigmaWork, nil, "rm", name+"="+githubRepo)
		if rm.code != 0 {
			t.Fatal(rm.err)
		}
		after := readIDs()
		ids, _, ok := strings.Cut(rm.out, "remaining_grants:")
		head, rest, _ := strings.Cut(ids, "\n")
		printed := strings.Fields(rest)
		slices.Sort(printed)
		var delta []string
		for _, id := range before {
			if !slices.Contains(after, id) {
				delta = append(delta, id)
			}
		}
		if !ok || head != fmt.Sprintf("released_grants: %d", len(delta)) || !slices.Equal(printed, delta) {
			t.Fatalf("wrong printed IDs for rm %s:\n%s", name, rm.out)
		}
		page, e := ui.Get(f.uiOrigin + "/")
		if e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(page.Body)
		_ = page.Body.Close()
		if page.StatusCode != http.StatusOK || e != nil {
			t.Fatalf("GET /: status=%d err=%v", page.StatusCode, e)
		}
		present := strings.Contains(string(body), description)
		if present != (len(after) > 0) {
			t.Errorf("rm %s: Agents page shows repo-dev=%t, live=%d", name, present, len(after))
		}
		if name == "dev-copy" && !slices.Equal(before, after) {
			t.Errorf("unrequested alias dev-copy removed repo-dev grants: before=%v after=%v", before, after)
		}
		if name == "repo-dev" && len(after) != 0 {
			t.Errorf("repo-dev still active after rm: %v", after)
		}
		before = after
	}

	// 4. other client refused and removed github:read shorthand refused.
	if got := runGW(otherWork, nil, "add", "repo-dev="+githubRepo); got.code != 1 || strings.Contains(got.err, "alpha") || strings.Contains(got.err, "sigma") {
		t.Fatalf("other bx add repo-dev = %+v", got)
	}
	if got := runGW(alphaWork, nil, "add", "github:read="+githubRepo); got.code != 1 || !strings.Contains(got.err, "bx caps") {
		t.Fatalf("bx add github:read = %+v", got)
	}
}
