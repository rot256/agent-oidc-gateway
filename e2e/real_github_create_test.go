//go:build e2e

package e2e_test

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// realGitHubCreateOwner is the test account the gateway creates
// repositories for (the account of GW_E2E_GITHUB_PAT).
const realGitHubCreateOwner = "gw-test-user"

// TestRealGitHubRepoCreate creates a throwaway private repository as
// gw-test-user with gw gh repo create through an ephemeral gateway whose
// GitHub credential is the broad classic PAT GW_E2E_GITHUB_PAT, checks it
// on GitHub, checks that a second creation of the same name is refused as
// repo_exists, and deletes it with the PAT directly: the gateway never
// deletes. Like TestRealGitHubE2E it runs only with GW_E2E_REAL_GITHUB=1,
// as the final check before main and releases (never for debugging).
func TestRealGitHubRepoCreate(t *testing.T) {
	if strings.TrimSpace(os.Getenv("GW_E2E_REAL_GITHUB")) != "1" {
		t.Skip("real-GitHub e2e test skipped; set GW_E2E_REAL_GITHUB=1 to opt in")
	}
	pat := strings.TrimSpace(os.Getenv("GW_E2E_GITHUB_PAT"))
	if pat == "" {
		t.Fatal("step config: GW_E2E_REAL_GITHUB=1 is set but GW_E2E_GITHUB_PAT is missing")
	}
	t.Setenv("E2E_LOG_DIR", "")

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "gw-e2e-create-" + hex.EncodeToString(suffix[:])
	full := realGitHubCreateOwner + "/" + name
	api := newGitHubAPIClient()
	base := githubpolicy.DefaultGitHubAPIBaseURL
	// The gateway only adds: deletion is the test's own, with the PAT.
	t.Cleanup(func() {
		status, err := githubAPIJSON(t.Context(), api, http.MethodDelete, base, pat, "/repos/"+full, nil, http.StatusNoContent, nil)
		if err != nil && status != http.StatusNotFound {
			t.Errorf("step cleanup: delete %s: status %d: %v (delete it by hand)", full, status, err)
		}
	})

	root := t.TempDir()
	pki := newE2EPKI(t, root)
	combinedCA := buildCombinedCABundle(t, root, pki.caPEM)
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gatewayBin := buildGatewayBinary(t)
	gwBin := buildRunGW(t, root)

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture\n", "  token: \""+pat+"\"\n", 1)
	// Standing access to throwaway names only.
	plain = strings.Replace(plain, "credential_groups:\n", "credential_groups:\n  create: [\"github:repos:create "+realGitHubCreateOwner+"/gw-e2e-create-*\"]\n", 1)
	plain = strings.Replace(plain, "access:\n", "access:\n  create: none\n", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("step setup: %v", err)
	}
	ageIdent := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	cfgPath := filepath.Join(root, "gateway.sops.yaml")
	t.Cleanup(func() {
		_ = wipeAndRemoveFile(keyPath)
		_ = wipeAndRemoveFile(cfgPath)
	})
	enrolled.WritePrivateFile(t, keyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	proc := startRealGitHubGateway(t, gatewayBin, f, combinedCA, cfgPath, []string{recipient}, keyPath)
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		proc.stop()
		if logs := proc.logs.String(); logLeaksSecret(logs, []string{pat, enrolled.Token}) {
			t.Error("gateway log withheld: it contains a secret")
		} else {
			t.Logf("gateway log:\n%s", logs)
		}
	})
	f.wait(t)
	if err := wipeAndRemoveFile(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := wipeAndRemoveFile(cfgPath); err != nil {
		t.Fatal(err)
	}

	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	env := runTestEnv(root, f)
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			env[i] = "PATH=" + stubDir + string(os.PathListSeparator) + strings.TrimPrefix(kv, "PATH=")
		}
	}
	gw := func(extra []string, args ...string) commandResult {
		t.Helper()
		res := runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
		if res.code == nativeGHStubExit {
			t.Fatalf("gw %v ran native gh", args)
		}
		return res
	}
	if got := gw([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "creator"); got.code != 0 {
		t.Fatalf("step init: %+v", got)
	}

	got := gw(nil, "gh", "repo", "create", full, "--private", "--description", "gw e2e throwaway")
	if got.code != 0 || got.out != "https://github.com/"+full+"\n" ||
		got.err != "gw gh repo create: github:repos:create gives no access to "+full+"; reading and pushing it need grants or standing access as for any repository (see gw caps).\n" {
		t.Fatalf("step create: %+v", got)
	}
	var repo struct {
		FullName    string `json:"full_name"`
		Private     bool   `json:"private"`
		Description string `json:"description"`
	}
	if _, err := githubAPIGetJSON(t.Context(), api, base, pat, "/repos/"+full, &repo); err != nil ||
		repo.FullName != full || !repo.Private || repo.Description != "gw e2e throwaway" {
		t.Fatalf("step check: %+v, %v", repo, err)
	}
	// The name is taken now: GitHub refuses, nothing changes.
	if again := gw(nil, "gh", "repo", "create", full, "--private"); again.code != 1 || !strings.HasPrefix(again.err, "gw gh: gateway error (409 repo_exists): ") {
		t.Fatalf("step exists: %+v", again)
	}
	if !strings.Contains(proc.logs.String(), `"msg":"github_repo_created"`) {
		t.Fatal("step log: the gateway did not log the creation")
	}
}
