package gwclient

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
)

func TestParseGitHubRepoSpec(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"Acme/widgets", "Acme/widgets"},
		{"github.com/Acme/widgets", "Acme/widgets"},
		{"GITHUB.COM/Acme/Widgets-2.0", "Acme/Widgets-2.0"},
		{"https://github.com/Acme/widgets", "Acme/widgets"},
		{"https://github.com/Acme/widgets.git", "Acme/widgets"},
		{"https://github.com/Acme/widgets/", "Acme/widgets"},
		{"git@github.com:Acme/widgets.git", "Acme/widgets"},
		{"git@github.com:Acme/widgets", "Acme/widgets"},
		{"ssh://git@github.com/Acme/widgets.git", "Acme/widgets"},
		{"ssh://git@github.com:22/Acme/widgets.git", "Acme/widgets"},
	}
	for _, tc := range valid {
		got, err := ParseGitHubRepoSpec(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseGitHubRepoSpec(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	nonGitHub := []string{
		"gitlab.com/Acme/widgets",
		"ghe.corp.internal/Acme/widgets",
		"https://gitlab.com/Acme/widgets.git",
		"git@gitlab.com:Acme/widgets.git",
		"ssh://git@gw.invalid/Acme/widgets.git",
	}
	for _, in := range nonGitHub {
		if _, err := ParseGitHubRepoSpec(in); !errors.Is(err, ErrNonGitHubHost) {
			t.Fatalf("ParseGitHubRepoSpec(%q) err = %v, want ErrNonGitHubHost", in, err)
		}
	}

	invalid := []string{
		"",
		"badrepo",
		"Acme/widgets.git",
		"Acme/..",
		"Acme/.",
		"-bad/widgets",
		"Acme/widgets/extra",
		"https://github.com/Acme/widgets?foo=1",
		"https://github.com/Acme",
		"Acme/wid\ngets",
	}
	for _, in := range invalid {
		if _, err := ParseGitHubRepoSpec(in); err == nil {
			t.Fatalf("ParseGitHubRepoSpec(%q) unexpectedly succeeded", in)
		}
	}
}

func TestResolveGitHubRepoAndBranch(t *testing.T) {
	if _, err := findTrustedGit(nil); err != nil {
		t.Skip("trusted git binary unavailable")
	}

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}

	root := t.TempDir()

	// 1. Outside a git repository: fails without -R/GH_REPO, succeeds with either.
	noRepo := filepath.Join(root, "plain")
	if err := os.Mkdir(noRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveGitHubRepo(t.Context(), noRepo, "", false, func(string) string { return "" }); err == nil {
		t.Fatal("expected failure outside git repository without -R or GH_REPO")
	}
	got, err := ResolveGitHubRepo(t.Context(), noRepo, "", false, func(k string) string {
		if k == "GH_REPO" {
			return "EnvOrg/env-repo"
		}
		return ""
	})
	if err != nil || got != "EnvOrg/env-repo" {
		t.Fatalf("GH_REPO resolution = (%q, %v)", got, err)
	}
	got, err = ResolveGitHubRepo(t.Context(), noRepo, "github.com/FlagOrg/flag-repo", true, func(k string) string {
		if k == "GH_REPO" {
			return "EnvOrg/env-repo"
		}
		return ""
	})
	if err != nil || got != "FlagOrg/flag-repo" {
		t.Fatalf("-R precedence over GH_REPO = (%q, %v)", got, err)
	}

	// 2. Renamed remote + synthetic insteadOf rewrite + local filesystem remote:
	// raw GitHub URL on `upstream` is selected unambiguously, local path remote is ignored.
	repoDir := filepath.Join(root, "repo")
	if err := os.Mkdir(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "init", "-b", "agent/demo-00000000/feature")
	runGit(repoDir, "remote", "add", "upstream", "git@github.com:UpstreamOrg/Widgets.git")
	runGit(repoDir, "remote", "add", "localbackup", "../backup")
	runGit(repoDir, "config", "url.ssh://git@gw.invalid/.insteadOf", "git@github.com:")

	got, err = ResolveGitHubRepo(t.Context(), repoDir, "", false, func(string) string { return "" })
	if err != nil || got != "UpstreamOrg/Widgets" {
		t.Fatalf("renamed remote with insteadOf = (%q, %v), want UpstreamOrg/Widgets", got, err)
	}

	branch, err := CurrentGitBranch(t.Context(), repoDir, func(string) string { return "" })
	if err != nil || branch != "agent/demo-00000000/feature" {
		t.Fatalf("CurrentGitBranch = (%q, %v)", branch, err)
	}

	// 3. Second distinct GitHub remote causes ambiguity until gh-resolved is set.
	runGit(repoDir, "remote", "add", "origin", "https://github.com/OriginOrg/Widgets.git")
	if _, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, func(string) string { return "" }); err == nil {
		t.Fatal("expected ambiguity error with two distinct GitHub remotes")
	}

	runGit(repoDir, "config", "remote.upstream.gh-resolved", "base")
	got, err = ResolveGitHubRepo(t.Context(), repoDir, "", false, func(string) string { return "" })
	if err != nil || got != "UpstreamOrg/Widgets" {
		t.Fatalf("gh-resolved=base = (%q, %v), want UpstreamOrg/Widgets", got, err)
	}

	runGit(repoDir, "config", "remote.upstream.gh-resolved", "ResolvedOrg/Core")
	got, err = ResolveGitHubRepo(t.Context(), repoDir, "", false, func(string) string { return "" })
	if err != nil || got != "ResolvedOrg/Core" {
		t.Fatalf("gh-resolved=Owner/Repo = (%q, %v), want ResolvedOrg/Core", got, err)
	}
}

func TestEncodeGitHubRequestEscapedCapAndErrorClassification(t *testing.T) {
	// Raw body is well under 256 KiB (~44 KiB), but '<' escapes to 6-byte `\u003c`.
	const prefix = `{"repo":"Acme/widgets","title":"Title","body":"`
	const suffix = `"}`
	budget := githubapi.MaxRequestBytes - len(prefix) - len(suffix)
	exactBody := strings.Repeat("<", budget/6) + strings.Repeat("a", budget%6)

	payload, err := EncodeGitHubRequest(githubapi.IssueCreateInput{
		Repo:  "Acme/widgets",
		Title: "Title",
		Body:  &exactBody,
	})
	if err != nil || len(payload) != githubapi.MaxRequestBytes {
		t.Fatalf("exact cap: len=%d, err=%v (want %d, nil)", len(payload), err, githubapi.MaxRequestBytes)
	}

	overBody := exactBody + "a"
	if _, err := EncodeGitHubRequest(githubapi.IssueCreateInput{
		Repo:  "Acme/widgets",
		Title: "Title",
		Body:  &overBody,
	}); !errors.Is(err, ErrGitHubRequestTooLarge) {
		t.Fatalf("expected ErrGitHubRequestTooLarge, got %v", err)
	}

	// Authentication vs grant/policy error classification + safe grant hint formatting.
	grantErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(
		`{"error":{"code":"grant_missing","message":"missing","need":[{"permission":"github:pr","target":"Acme/widgets#42"},{"permission":"BAD ESC\u001b","target":"x"}]}}`,
	))
	if IsAuthenticationError(grantErr) {
		t.Fatal("grant_missing must not be classified as authentication error")
	}
	if !IsMissingGrantError(grantErr) {
		t.Fatal("expected IsMissingGrantError true")
	}
	if hint := FormatGrantHint(grantErr); hint != `run "gw request github:pr=Acme/widgets#42"` {
		t.Fatalf("unexpected grant hint: %q", hint)
	}

	policyErr := &RemoteAPIError{Status: http.StatusForbidden, Code: "permission_denied"}
	if IsAuthenticationError(policyErr) {
		t.Fatal("permission_denied must not be classified as authentication error")
	}

	upgradeErr := parseRemoteAPIError(&http.Response{
		StatusCode: http.StatusUpgradeRequired,
		Header:     http.Header{gwcompat.MinimumHeader: []string{"v0.1.1"}},
	}, []byte("Upgrade gw to v0.1.1 or later.\n"))
	if IsAuthenticationError(upgradeErr) || IsMissingGrantError(upgradeErr) {
		t.Fatal("upgrade_required must not be classified as authentication or missing-grant error")
	}
	if got := FormatGitHubAPIError(upgradeErr); !strings.Contains(got, "Upgrade gw to v0.1.1 or later.") {
		t.Fatalf("FormatGitHubAPIError(upgradeErr) = %q", got)
	}

	for _, authErr := range []error{
		ErrWorkspaceNotFound,
		ErrNotEnrolled,
		ErrCertificateExpired,
		&RemoteAPIError{Status: http.StatusUnauthorized, Code: "unauthorized"},
		&RemoteAPIError{Status: http.StatusForbidden, Code: "enrollment_expired"},
		&RemoteAPIError{Status: http.StatusForbidden, Code: "client_disabled"},
	} {
		if !IsAuthenticationError(authErr) {
			t.Fatalf("expected IsAuthenticationError true for %v", authErr)
		}
	}
}
