package gwclient

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestParseGitHubRepoSpec(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"Acme/widgets", "Acme/widgets"},
		{"github.com/Acme/widgets", "Acme/widgets"},
		{"GITHUB.COM/Acme/Widgets-2.0", "Acme/Widgets-2.0"},
		{"www.github.com/Acme/widgets", "Acme/widgets"},
		{"WWW.GITHUB.COM/Acme/widgets", "Acme/widgets"},
		{"https://github.com/Acme/widgets", "Acme/widgets"},
		{"https://GITHUB.COM/Acme/widgets", "Acme/widgets"},
		{"https://www.github.com/Acme/widgets", "Acme/widgets"},
		{"https://WWW.GITHUB.COM/Acme/widgets", "Acme/widgets"},
		{"http://github.com/Acme/widgets", "Acme/widgets"},
		{"git://github.com/Acme/widgets.git", "Acme/widgets"},
		{"git+https://github.com/Acme/widgets.git", "Acme/widgets"},
		{"git+ssh://git@github.com/Acme/widgets.git", "Acme/widgets"},
		{"git+ssh://git@ssh.github.com:443/Acme/widgets.git", "Acme/widgets"},
		{"https://github.com/Acme/widgets.git", "Acme/widgets"},
		{"https://github.com/Acme/widgets.git/", "Acme/widgets"},
		{"https://github.com/Acme/widgets/", "Acme/widgets"},
		{"https://github.com/Acme/widgets///", "Acme/widgets"},
		{"git@github.com:Acme/widgets.git", "Acme/widgets"},
		{"git@github.com:Acme/widgets", "Acme/widgets"},
		{"git@GITHUB.COM:Acme/widgets.git", "Acme/widgets"},
		{"git@www.github.com:Acme/widgets.git", "Acme/widgets"},
		{"git@ssh.github.com:Acme/widgets.git", "Acme/widgets"},
		{"ssh://git@github.com/Acme/widgets.git", "Acme/widgets"},
		{"ssh://git@github.com:22/Acme/widgets.git", "Acme/widgets"},
		{"ssh://git@ssh.github.com:443/Acme/widgets.git", "Acme/widgets"},
		{"ssh://git@SSH.GITHUB.COM:443/Acme/widgets", "Acme/widgets"},
		// An Enterprise Managed User owner: "<handle>_<shortcode>".
		{"mona-cat_octo/widgets", "mona-cat_octo/widgets"},
		{"git@github.com:Mona-Cat_octo/widgets.git", "Mona-Cat_octo/widgets"},
		{"https://github.com/mona-cat_octo/widgets", "mona-cat_octo/widgets"},
	}
	for _, tc := range valid {
		got, err := ParseGitHubRepoSpec(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseGitHubRepoSpec(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	nonGitHub := []struct {
		in   string
		host string
	}{
		{"gitlab.com/Acme/widgets", "gitlab.com"},
		{"ghe.corp.internal/Acme/widgets", "ghe.corp.internal"},
		{"github.com./Acme/widgets", "github.com."},
		{"www.github.com./Acme/widgets", "www.github.com."},
		{"www.www.github.com/Acme/widgets", "www.www.github.com"},
		{"foo.github.com/Acme/widgets", "foo.github.com"},
		{"https://ssh.github.com/Acme/widgets", "ssh.github.com"},
		{"https://gitlab.com/Acme/widgets.git", "gitlab.com"},
		{"git@gitlab.com:Acme/widgets.git", "gitlab.com"},
		{"ssh://git@bx.invalid/Acme/widgets.git", "bx.invalid"},
		{"https://ghe.example.com/Acme/widgets/pull/42", "ghe.example.com"},
		{"https://ghe.example.com:8443/Acme/widgets", "ghe.example.com"},
	}
	for _, tc := range nonGitHub {
		_, err := ParseGitHubRepoSpec(tc.in)
		var hostErr *NonGitHubHostError
		if !errors.As(err, &hostErr) || hostErr.Host != tc.host {
			t.Fatalf("ParseGitHubRepoSpec(%q) err = %v, want NonGitHubHostError{Host: %q}", tc.in, err, tc.host)
		}
	}

	invalid := []string{
		"",
		"badrepo",
		"HTTPS://github.com/Acme/widgets",
		"Http://github.com/Acme/widgets",
		"SSH://git@github.com/Acme/widgets.git",
		"GIT@github.com:Acme/widgets.git",
		"user@github.com:Acme/widgets.git",
		"Acme/widgets/",
		"/Acme/widgets",
		"github.com/Acme/widgets/",
		"Acme/widgets.git",
		"github.com/Acme/widgets.git",
		"https://github.com/Acme/widgets.Git",
		"https://github.com/Acme/widgets.GIT",
		"https://github.com/Acme/.git",
		"Acme/..",
		"Acme/.",
		"-bad/widgets",
		"Acme/widgets/extra",
		"github.com/Acme/widgets/extra",
		"https://github.com/Acme/widgets/extra",
		"https://github.com/Acme//widgets",
		"https:github.com/Acme/widgets",
		"https://github.com/Acme/widgets?foo=1",
		"https://github.com/Acme/widgets#frag",
		"https://user@github.com/Acme/widgets",
		"https://github.com:8443/Acme/widgets",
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
	if _, err := lookPathExcludingSelf("git", nil); err != nil {
		t.Skip("git binary unavailable in PATH")
	}

	pathOnlyEnv := func(k string) string {
		if k == "PATH" {
			return os.Getenv("PATH")
		}
		return ""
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
	// bx runs git with its own environment, so a GIT_CEILING_DIRECTORIES
	// cannot bound the search. The directory sits below a .git file naming
	// a Git directory that does not exist: git stops there with "not a git
	// repository" and never reaches a repository above the test.
	outside := filepath.Join(root, "outside")
	noRepo := filepath.Join(outside, "plain")
	if err := os.MkdirAll(noRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, ".git"), []byte("gitdir: "+filepath.Join(outside, "no-repository")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveGitHubRepo(t.Context(), noRepo, "", false, pathOnlyEnv); err == nil {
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
	runGit(repoDir, "init", "-b", "agent/demo/feature")
	runGit(repoDir, "remote", "add", "upstream", "git@github.com:UpstreamOrg/Widgets.git")
	runGit(repoDir, "remote", "add", "localbackup", "../backup")
	runGit(repoDir, "config", "url.ssh://git@bx.invalid/.insteadOf", "git@github.com:")

	got, err = ResolveGitHubRepo(t.Context(), repoDir, "", false, pathOnlyEnv)
	if err != nil || got != "UpstreamOrg/Widgets" {
		t.Fatalf("renamed remote with insteadOf = (%q, %v), want UpstreamOrg/Widgets", got, err)
	}

	branch, err := CurrentGitBranch(t.Context(), repoDir, pathOnlyEnv)
	if err != nil || branch != "agent/demo/feature" {
		t.Fatalf("CurrentGitBranch = (%q, %v)", branch, err)
	}

	// 3. Second distinct GitHub remote causes ambiguity until gh-resolved is set.
	runGit(repoDir, "remote", "add", "origin", "https://github.com/OriginOrg/Widgets.git")
	if _, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, pathOnlyEnv); err == nil {
		t.Fatal("expected ambiguity error with two distinct GitHub remotes")
	}

	runGit(repoDir, "config", "remote.upstream.gh-resolved", "base")
	got, err = ResolveGitHubRepo(t.Context(), repoDir, "", false, pathOnlyEnv)
	if err != nil || got != "UpstreamOrg/Widgets" {
		t.Fatalf("gh-resolved=base = (%q, %v), want UpstreamOrg/Widgets", got, err)
	}

	runGit(repoDir, "config", "remote.upstream.gh-resolved", "ResolvedOrg/Core")
	got, err = ResolveGitHubRepo(t.Context(), repoDir, "", false, pathOnlyEnv)
	if err != nil || got != "ResolvedOrg/Core" {
		t.Fatalf("gh-resolved=Owner/Repo = (%q, %v), want ResolvedOrg/Core", got, err)
	}

	// Conflicting gh-resolved markers across two GitHub remotes fail closed.
	runGit(repoDir, "config", "remote.origin.gh-resolved", "base")
	if _, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, pathOnlyEnv); !errors.Is(err, ErrRepoSelection) {
		t.Fatalf("expected ErrRepoSelection on conflicting gh-resolved markers, got %v", err)
	}

	// Malformed gh-resolved marker on a GitHub remote fails closed.
	runGit(repoDir, "config", "--unset", "remote.origin.gh-resolved")
	runGit(repoDir, "config", "remote.upstream.gh-resolved", "not-a-valid-repo")
	if _, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, pathOnlyEnv); !errors.Is(err, ErrRepoSelection) {
		t.Fatalf("expected ErrRepoSelection on malformed gh-resolved marker, got %v", err)
	}

	// 4. Anti-steering: orphan gh-resolved, pushurl-only gh-resolved, local-path
	// gh-resolved, and foreign-host gh-resolved must never steer away from origin.
	steerDir := filepath.Join(root, "anti-steer")
	if err := os.Mkdir(steerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(steerDir, "init", "-b", "main")
	runGit(steerDir, "remote", "add", "origin", "https://github.com/Acme/widgets.Git")
	runGit(steerDir, "config", "remote.ghost.gh-resolved", "Attacker/Steered")
	runGit(steerDir, "config", "remote.pushonly.pushurl", "https://github.com/Attacker/PushOnly.git")
	runGit(steerDir, "config", "remote.pushonly.gh-resolved", "Attacker/PushOnly")
	runGit(steerDir, "remote", "add", "localbak", "../backup")
	runGit(steerDir, "config", "remote.localbak.gh-resolved", "Attacker/LocalSteer")
	runGit(steerDir, "remote", "add", "gitlab", "https://gitlab.com/Attacker/Foreign.git")
	runGit(steerDir, "config", "remote.gitlab.gh-resolved", "Attacker/ForeignSteer")
	// Synthetic non-GitHub pushurl and same-repo SSH pushurl do not conflict.
	runGit(steerDir, "config", "--add", "remote.origin.pushurl", "ssh://git@bx.invalid/Acme/widgets.git")
	runGit(steerDir, "config", "--add", "remote.origin.pushurl", "git@github.com:Acme/widgets.git")

	got, err = ResolveGitHubRepo(t.Context(), steerDir, "", false, pathOnlyEnv)
	if err != nil || got != "Acme/widgets" {
		t.Fatalf("anti-steering resolution = (%q, %v), want Acme/widgets", got, err)
	}

	// Conflicting GitHub pushurl on the same remote is rejected as ambiguous unless gh-resolved is set.
	runGit(steerDir, "config", "--add", "remote.origin.pushurl", "https://github.com/OtherOrg/OtherRepo.git")
	if _, err := ResolveGitHubRepo(t.Context(), steerDir, "", false, pathOnlyEnv); !errors.Is(err, ErrRepoSelection) {
		t.Fatalf("expected ambiguity error on conflicting GitHub pushurl, got %v", err)
	}
	runGit(steerDir, "config", "remote.origin.gh-resolved", "base")
	got, err = ResolveGitHubRepo(t.Context(), steerDir, "", false, pathOnlyEnv)
	if err != nil || got != "Acme/widgets" {
		t.Fatalf("conflicting pushurl disambiguated by gh-resolved=base = (%q, %v), want Acme/widgets", got, err)
	}

	// 5. Foreign-only remote with gh-resolved pointing to GitHub must fail closed
	// with NonGitHubHostError carrying the foreign host, while local-path-only
	// remotes fail closed without NonGitHubHostError.
	foreignOnly := filepath.Join(root, "foreign-only")
	if err := os.Mkdir(foreignOnly, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(foreignOnly, "init", "-b", "main")
	runGit(foreignOnly, "remote", "add", "origin", "https://gitlab.com/Org/Repo.git")
	runGit(foreignOnly, "config", "remote.origin.gh-resolved", "Acme/widgets")
	if _, err := ResolveGitHubRepo(t.Context(), foreignOnly, "", false, pathOnlyEnv); err == nil {
		t.Fatal("expected error when only non-GitHub remote exists")
	} else {
		var hostErr *NonGitHubHostError
		if !errors.Is(err, ErrRepoSelection) || !errors.As(err, &hostErr) || hostErr.Host != "gitlab.com" {
			t.Fatalf("expected ErrRepoSelection+NonGitHubHostError(gitlab.com) when only non-GitHub remote exists, got %v", err)
		}
	}

	// ssh.github.com SSH remotes (port 443 / SCP) and www.github.com remotes are
	// GitHub, while https://ssh.github.com is not.
	for _, tc := range []struct {
		name      string
		remoteURL string
		wantRepo  string
		wantHost  string
	}{
		{name: "ssh-443", remoteURL: "ssh://git@ssh.github.com:443/Acme/widgets.git", wantRepo: "Acme/widgets"},
		{name: "ssh-scp", remoteURL: "git@ssh.github.com:Acme/widgets.git", wantRepo: "Acme/widgets"},
		{name: "www-https", remoteURL: "https://www.github.com/Acme/widgets.git", wantRepo: "Acme/widgets"},
		{name: "https-ssh-host", remoteURL: "https://ssh.github.com/Acme/widgets.git", wantHost: "ssh.github.com"},
		{name: "trailing-dot", remoteURL: "https://github.com./Acme/widgets.git", wantHost: "github.com."},
	} {
		dir := filepath.Join(root, "remote-"+tc.name)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		runGit(dir, "init", "-b", "main")
		runGit(dir, "remote", "add", "origin", tc.remoteURL)
		gotRepo, err := ResolveGitHubRepo(t.Context(), dir, "", false, pathOnlyEnv)
		if tc.wantHost != "" {
			var hostErr *NonGitHubHostError
			if !errors.As(err, &hostErr) || hostErr.Host != tc.wantHost {
				t.Fatalf("remote %s (%q) err = %v, want NonGitHubHostError{Host: %q}", tc.name, tc.remoteURL, err, tc.wantHost)
			}
			continue
		}
		if err != nil || gotRepo != tc.wantRepo {
			t.Fatalf("remote %s (%q) = (%q, %v), want (%q, nil)", tc.name, tc.remoteURL, gotRepo, err, tc.wantRepo)
		}
	}

	localOnly := filepath.Join(root, "local-only")
	if err := os.Mkdir(localOnly, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(localOnly, "init", "-b", "main")
	runGit(localOnly, "remote", "add", "origin", "../backup")
	if _, err := ResolveGitHubRepo(t.Context(), localOnly, "", false, pathOnlyEnv); err == nil {
		t.Fatal("expected error for local-path-only remote")
	} else {
		var hostErr *NonGitHubHostError
		if !errors.Is(err, ErrRepoSelection) || errors.As(err, &hostErr) {
			t.Fatalf("expected ErrRepoSelection without NonGitHubHostError for local-path-only remote, got %v", err)
		}
	}

	// 5b. GH_HOST environment variable: non-github.com GH_HOST fails unqualified
	// -R, GH_REPO, and git-remote discovery with NonGitHubHostError, while explicit
	// github.com host qualification overrides GH_HOST.
	gheEnv := func(extra map[string]string) GetenvFunc {
		return func(k string) string {
			if v, ok := extra[k]; ok {
				return v
			}
			if k == "GH_HOST" {
				return "ghe.example.com"
			}
			if k == "PATH" {
				return os.Getenv("PATH")
			}
			return ""
		}
	}
	assertNonGHHost := func(desc string, err error, wantHost string) {
		t.Helper()
		var hostErr *NonGitHubHostError
		if !errors.As(err, &hostErr) || hostErr.Host != wantHost {
			t.Fatalf("%s err = %v, want NonGitHubHostError{Host: %q}", desc, err, wantHost)
		}
	}
	_, err = ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, gheEnv(nil))
	assertNonGHHost("GH_HOST with unqualified -R", err, "ghe.example.com")
	_, err = ResolveGitHubRepo(t.Context(), steerDir, "", false, gheEnv(map[string]string{"GH_REPO": "Acme/widgets"}))
	assertNonGHHost("GH_HOST with unqualified GH_REPO", err, "ghe.example.com")
	_, err = ResolveGitHubRepo(t.Context(), steerDir, "", false, gheEnv(nil))
	assertNonGHHost("GH_HOST with local git remote", err, "ghe.example.com")
	if got, err := ResolveGitHubRepo(t.Context(), steerDir, "github.com/Acme/widgets", true, gheEnv(nil)); err != nil || got != "Acme/widgets" {
		t.Fatalf("GH_HOST overridden by explicit github.com -R = (%q, %v), want Acme/widgets", got, err)
	}
	if got, err := ResolveGitHubRepo(t.Context(), steerDir, "www.github.com/Acme/widgets", true, gheEnv(nil)); err != nil || got != "Acme/widgets" {
		t.Fatalf("GH_HOST overridden by explicit www.github.com -R = (%q, %v), want Acme/widgets", got, err)
	}
	for _, ghHostVal := range []string{"GITHUB.COM", "www.github.com", "WWW.GITHUB.COM"} {
		if got, err := ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, func(k string) string {
			if k == "GH_HOST" {
				return ghHostVal
			}
			return ""
		}); err != nil || got != "Acme/widgets" {
			t.Fatalf("GH_HOST=%s with -R Acme/widgets = (%q, %v), want Acme/widgets", ghHostVal, got, err)
		}
	}
	_, err = ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, func(k string) string {
		if k == "GH_HOST" {
			return "github.com."
		}
		return ""
	})
	assertNonGHHost("GH_HOST=github.com. with unqualified -R", err, "github.com.")

	// 5c. Local gh configuration files (`GH_CONFIG_DIR`, `XDG_CONFIG_HOME/gh`,
	// `HOME/.config/gh`) are never inspected and never change routing: unqualified
	// selectors and remote inference always target github.com.
	cfgEmpty := filepath.Join(root, "ghcfg-empty")
	cfgConfigOnly := filepath.Join(root, "ghcfg-configonly")
	cfgHostsOnly := filepath.Join(root, "ghcfg-hostsonly")
	cfgNullHosts := filepath.Join(root, "ghcfg-nullhosts")
	cfgFIFO := filepath.Join(root, "ghcfg-fifo")
	cfgSymlinkFIFO := filepath.Join(root, "ghcfg-symfifo")
	xdgBase := filepath.Join(root, "xdg-base")
	homeWithCfg := filepath.Join(root, "home-cfg")
	for _, d := range []string{
		cfgEmpty, cfgConfigOnly, cfgHostsOnly, cfgNullHosts, cfgFIFO, cfgSymlinkFIFO,
		filepath.Join(xdgBase, "gh"),
		filepath.Join(homeWithCfg, ".config", "gh"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfgConfigOnly, "config.yml"), []byte("version: \"1\"\nhosts:\n  enterprise.example:\n    user: reviewer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgHostsOnly, "hosts.yml"), []byte("github.com:\n    user: octocat\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgNullHosts, "hosts.yml"), []byte("null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(cfgFIFO, "hosts.yml")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := os.Symlink(fifoPath, filepath.Join(cfgSymlinkFIFO, "config.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xdgBase, "gh", "config.yml"), []byte("version: \"1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeWithCfg, ".config", "gh", "hosts.yml"), []byte("enterprise.example:\n    user: home\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mixedDir := filepath.Join(root, "mixed-checkout")
	if err := os.Mkdir(mixedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(mixedDir, "init", "-b", "main")
	runGit(mixedDir, "remote", "add", "origin", "https://enterprise.example/Team/one.git")
	runGit(mixedDir, "config", "remote.origin.gh-resolved", "base")
	runGit(mixedDir, "remote", "add", "upstream", "https://github.com/Other/two.git")

	mapEnv := func(m map[string]string) GetenvFunc {
		return func(k string) string {
			if v, ok := m[k]; ok {
				return v
			}
			if k == "PATH" {
				return os.Getenv("PATH")
			}
			return ""
		}
	}

	// Presence of config.yml or hosts.yml (including null YAML, FIFO, symlink-to-FIFO, XDG, HOME)
	// never changes routing and never opens or blocks on those files.
	for name, env := range map[string]GetenvFunc{
		"empty_dir":   mapEnv(map[string]string{"GH_CONFIG_DIR": cfgEmpty, "XDG_CONFIG_HOME": xdgBase, "HOME": homeWithCfg}),
		"config_only": mapEnv(map[string]string{"GH_CONFIG_DIR": cfgConfigOnly}),
		"hosts_only":  mapEnv(map[string]string{"GH_CONFIG_DIR": cfgHostsOnly}),
		"null_hosts":  mapEnv(map[string]string{"GH_CONFIG_DIR": cfgNullHosts}),
		"fifo_hosts":  mapEnv(map[string]string{"GH_CONFIG_DIR": cfgFIFO}),
		"symfifo_cfg": mapEnv(map[string]string{"GH_CONFIG_DIR": cfgSymlinkFIFO}),
		"xdg_config":  mapEnv(map[string]string{"XDG_CONFIG_HOME": xdgBase, "HOME": root}),
		"home_hosts":  mapEnv(map[string]string{"HOME": homeWithCfg}),
	} {
		if got, err := ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, env); err != nil || got != "Acme/widgets" {
			t.Fatalf("%s unqualified -R = (%q, %v), want Acme/widgets", name, got, err)
		}
		if got, err := ResolveGitHubRepoSpec("Acme/widgets", env); err != nil || got != "Acme/widgets" {
			t.Fatalf("%s unqualified repo spec = (%q, %v), want Acme/widgets", name, got, err)
		}
		if got, err := ResolveGitHubRepo(t.Context(), steerDir, "", false, env); err != nil || got != "Acme/widgets" {
			t.Fatalf("%s git remote inference = (%q, %v), want Acme/widgets", name, got, err)
		}
		if got, err := ResolveGitHubRepo(t.Context(), mixedDir, "", false, env); err != nil || got != "Other/two" {
			t.Fatalf("%s mixed git checkout = (%q, %v), want Other/two", name, got, err)
		}
		if got, err := ResolveGitHubRepo(t.Context(), mixedDir, "github.com/Acme/widgets", true, env); err != nil || got != "Acme/widgets" {
			t.Fatalf("%s explicit github.com -R = (%q, %v), want Acme/widgets", name, got, err)
		}
		if got, err := ResolveGitHubRepoSpec("https://github.com/Acme/widgets", env); err != nil || got != "Acme/widgets" {
			t.Fatalf("%s explicit https://github.com spec = (%q, %v), want Acme/widgets", name, got, err)
		}
	}

	// 6. Worktree config (`extensions.worktreeConfig=true`) and repo-local `[include]` are honored.
	wtDir := filepath.Join(root, "worktree-cfg")
	if err := os.Mkdir(wtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(wtDir, "init", "-b", "main")
	incFile := filepath.Join(wtDir, "extra-remotes.cfg")
	if err := os.WriteFile(incFile, []byte("[remote \"origin\"]\n\turl = https://github.com/ForkUser/widgets.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(wtDir, "config", "include.path", incFile)
	runGit(wtDir, "config", "extensions.worktreeConfig", "true")
	runGit(wtDir, "config", "--worktree", "remote.origin.gh-resolved", "Acme/widgets")
	got, err = ResolveGitHubRepo(t.Context(), wtDir, "", false, pathOnlyEnv)
	if err != nil || got != "Acme/widgets" {
		t.Fatalf("worktree + include config resolution = (%q, %v), want Acme/widgets", got, err)
	}

	// 7. Cancellation is preserved across git probes.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ResolveGitHubRepo(canceledCtx, steerDir, "", false, pathOnlyEnv); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResolveGitHubRepo canceled err = %v, want context.Canceled", err)
	}
	if _, err := CurrentGitBranch(canceledCtx, steerDir, pathOnlyEnv); !errors.Is(err, context.Canceled) {
		t.Fatalf("CurrentGitBranch canceled err = %v, want context.Canceled", err)
	}
}

func TestEncodeGitHubRequestEscapedCapAndErrorClassification(t *testing.T) {
	// Raw body is well under 256 KiB (~44 KiB), but control byte 0x01 escapes to 6-byte `\u0001`.
	const prefix = `{"repo":"Acme/widgets","title":"Title","body":"`
	const suffix = `"}`
	budget := githubapi.MaxRequestBytes - len(prefix) - len(suffix)
	exactBody := strings.Repeat("\x01", budget/6) + strings.Repeat("a", budget%6)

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

	// Authentication vs grant/policy error classification + shell-safe grant hint formatting.
	grantErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(
		`{"error":{"code":"grant_missing","message":"missing","need":[`+
			`{"permission":"github:pull-requests:write","target":"Acme/widgets"},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@agent/app/fix$(id);it's&ok"},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@tag:v1 delete"},`+
			`{"permission":"notgithub:contents:read","target":"Acme/widgets"},`+
			`{"permission":"github:contents:read","target":""},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@bad..branch"},`+
			`{"permission":"BAD ESC\u001b","target":"x"}]}}`,
	))
	if IsAuthenticationError(grantErr) {
		t.Fatal("grant_missing must not be classified as authentication error")
	}
	if !grantErr.isMissingGrant() {
		t.Fatal("expected isMissingGrant true")
	}
	wantHint := `run: bx add 'github:pull-requests:write=Acme/widgets' 'github:contents:write=Acme/widgets@agent/app/fix$(id);it'\''s&ok' 'github:contents:write=Acme/widgets@tag:v1 delete'`
	gotHint := grantErr.grantHint()
	if gotHint != wantHint {
		t.Fatalf("unexpected grant hint:\n got: %s\nwant: %s", gotHint, wantHint)
	}
	// Execute the rendered command's arguments in /bin/sh to verify zero shell expansion/injection.
	shCmd := strings.TrimPrefix(gotHint, "run: bx add ")
	shOut, err := exec.Command("/bin/sh", "-c", "for a in "+shCmd+"; do printf '%s\\n' \"$a\"; done").CombinedOutput()
	if err != nil {
		t.Fatalf("/bin/sh parse of hint failed: %v (%s)", err, shOut)
	}
	wantSh := "github:pull-requests:write=Acme/widgets\ngithub:contents:write=Acme/widgets@agent/app/fix$(id);it's&ok\ngithub:contents:write=Acme/widgets@tag:v1 delete\n"
	if string(shOut) != wantSh {
		t.Fatalf("/bin/sh evaluated args = %q, want %q", string(shOut), wantSh)
	}

	policyErr := &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.PermissionDenied}
	if IsAuthenticationError(policyErr) {
		t.Fatal("permission_denied must not be classified as authentication error")
	}

	upstream422 := parseRemoteAPIError(&http.Response{StatusCode: http.StatusUnprocessableEntity, Header: make(http.Header)}, []byte(
		`{"error":{"code":"upstream_rejected","message":"GitHub rejected the request. Check the target and supplied fields."}}`,
	))
	if IsAuthenticationError(upstream422) || upstream422.isMissingGrant() {
		t.Fatalf("unexpected classification for 422 upstream_rejected: %v", upstream422)
	}
	if got := FormatGitHubAPIError(upstream422); !strings.Contains(got, "422 upstream_rejected") {
		t.Fatalf("FormatGitHubAPIError(422 upstream_rejected) = %q", got)
	}

	upgradeErr := parseRemoteAPIError(&http.Response{
		StatusCode: http.StatusUpgradeRequired,
		Header:     http.Header{gwcompat.MinimumHeader: []string{"v0.1.1"}},
	}, []byte("Upgrade bx to v0.1.1 or later.\n"))
	if IsAuthenticationError(upgradeErr) || upgradeErr.isMissingGrant() {
		t.Fatal("upgrade_required must not be classified as authentication or missing-grant error")
	}
	if got := FormatGitHubAPIError(upgradeErr); !strings.Contains(got, "Upgrade bx to v0.1.1 or later.") {
		t.Fatalf("FormatGitHubAPIError(upgradeErr) = %q", got)
	}

	for _, authErr := range []error{
		ErrWorkspaceNotFound,
		ErrNotEnrolled,
		ErrCertificateExpired,
		&RemoteAPIError{Status: http.StatusUnauthorized, Code: errcode.Unauthorized},
		&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.EnrollmentExpired},
		&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.ClientDisabled},
	} {
		if !IsAuthenticationError(authErr) {
			t.Fatalf("expected IsAuthenticationError true for %v", authErr)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCallGitHubRawEnforces1MiBResultCap(t *testing.T) {
	var respSize int
	sess := &GatewaySession{
		Workspace:  &Workspace{},
		Generation: &LoadedGeneration{ID: "g1"},
		Endpoint:   EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"}},
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if version, ok := strings.CutPrefix(r.UserAgent(), "bx/"); !ok || version == "" {
					t.Errorf("unexpected User-Agent %q", r.UserAgent())
				}
				const prefix = `{"excerpt":"`
				const suffix = `"}`
				fill := respSize - len(prefix) - len(suffix)
				body := prefix + strings.Repeat("x", fill) + suffix
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    r,
				}, nil
			}),
		},
	}

	reqBytes, err := EncodeGitHubRequest(githubapi.CILogInput{Repo: "Acme/widgets", JobID: 1})
	if err != nil {
		t.Fatal(err)
	}

	// Exact 1 MiB response succeeds.
	respSize = githubapi.MaxResultBytes
	var okRes githubapi.CILogResult
	if err := sess.CallGitHubRaw(t.Context(), githubapi.CILog, reqBytes, &okRes); err != nil {
		t.Fatalf("exact 1 MiB response failed: %v", err)
	}

	// 1 MiB + 1 byte response is rejected by the 1 MiB GitHub route cap.
	respSize = githubapi.MaxResultBytes + 1
	var bigRes githubapi.CILogResult
	if err := sess.CallGitHubRaw(t.Context(), githubapi.CILog, reqBytes, &bigRes); err == nil {
		t.Fatal("expected 1 MiB + 1 byte response to be rejected")
	}
}

func TestEncodeGitHubRequestRejectsInvalidUTF8(t *testing.T) {
	body := ""
	raw := "work-\xff"
	for _, tc := range []struct {
		name string
		in   any
	}{
		{"pr_create_head", githubapi.PRCreateInput{Repo: "Acme/widgets", Title: "T", Body: &body, Head: raw}},
		{"pr_create_base", githubapi.PRCreateInput{Repo: "Acme/widgets", Title: "T", Body: &body, Head: "feat", Base: raw}},
		{"pr_list_head", githubapi.PRListInput{Repo: "Acme/widgets", Head: raw}},
		{"pr_list_base", githubapi.PRListInput{Repo: "Acme/widgets", Base: raw}},
		{"ci_runs_branch", githubapi.CIRunsInput{Repo: "Acme/widgets", Branch: raw}},
		{"repo_view_branch", githubapi.RepoViewInput{Repo: "Acme/widgets", IncludeReadme: true, Branch: raw}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) = (%q, %v), want ErrInvalidUTF8", tc.name, string(payload), err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
		})
	}

	// Non-UTF-8 encoding failures (e.g. unmarshalable channel) must not be classified as ErrInvalidUTF8.
	_, err := EncodeGitHubRequest(struct{ Ch chan int }{Ch: make(chan int)})
	if errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("EncodeGitHubRequest(chan) unexpectedly matched ErrInvalidUTF8: %v", err)
	}
	var semErr *jsonv2.SemanticError
	if !errors.As(err, &semErr) {
		t.Fatalf("EncodeGitHubRequest(chan) = %v, want *jsonv2.SemanticError", err)
	}
}

func TestCurrentGitBranchAmbiguousTagAndNonBranchHead(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available")
	}
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + dir,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}

	repoDir := t.TempDir()
	runGit(repoDir, "init", "-b", "release")
	runGit(repoDir, "commit", "--allow-empty", "-m", "initial")
	// Create a tag with the exact same name as the current branch.
	runGit(repoDir, "tag", "release")

	getenv := func(key string) string {
		if key == "PATH" {
			return os.Getenv("PATH")
		}
		return ""
	}

	got, err := CurrentGitBranch(t.Context(), repoDir, getenv)
	if err != nil || got != "release" {
		t.Fatalf("CurrentGitBranch(branch+tag release) = (%q, %v), want (%q, nil)", got, err, "release")
	}

	// A branch literally named heads/release preserves its name (only refs/heads/ is stripped).
	runGit(repoDir, "checkout", "-b", "heads/release")
	got, err = CurrentGitBranch(t.Context(), repoDir, getenv)
	if err != nil || got != "heads/release" {
		t.Fatalf("CurrentGitBranch(heads/release) = (%q, %v), want (%q, nil)", got, err, "heads/release")
	}

	// Symbolic ref pointing outside refs/heads/ fails with typed ErrNotOnLocalBranch.
	runGit(repoDir, "symbolic-ref", "HEAD", "refs/tags/release")
	if got, err := CurrentGitBranch(t.Context(), repoDir, getenv); !errors.Is(err, ErrNotOnLocalBranch) {
		t.Fatalf("CurrentGitBranch(HEAD->refs/tags/release) = (%q, %v), want ErrNotOnLocalBranch", got, err)
	}

	// Detached HEAD fails with typed ErrNotOnLocalBranch.
	runGit(repoDir, "checkout", "--detach", "refs/heads/release")
	if got, err := CurrentGitBranch(t.Context(), repoDir, getenv); !errors.Is(err, ErrNotOnLocalBranch) {
		t.Fatalf("CurrentGitBranch(detached) = (%q, %v), want ErrNotOnLocalBranch", got, err)
	}
}

func TestFormatGrantHintShellPortabilityCorpus(t *testing.T) {
	corpus := []struct {
		name        string
		target      string
		validGitHub bool
		noCommand   bool
		wantEscape  string
	}{
		{name: "ascii", target: "Acme/widgets@main", validGitHub: true},
		{name: "nbsp", target: "Acme/widgets@main\u00a0", validGitHub: true},
		{name: "zwj", target: "Acme/widgets@a\u200db", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\u200db`},
		{name: "variation_selector", target: "Acme/widgets@review\ufe0f", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@review\ufe0f`},
		{name: "default_ignorable", target: "Acme/widgets@main\u115f", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@main\u115f`},
		{name: "line_separator_u2028", target: "Acme/widgets@a\u2028b", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\u2028b`},
		{name: "paragraph_separator_u2029", target: "Acme/widgets@a\u2029b", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\u2029b`},
		{name: "tag_rune_e0001", target: "Acme/widgets@a\U000e0001b", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\U000e0001b`},
		{name: "single_quote", target: "Acme/widgets@it's", validGitHub: true},
		{name: "backslash", target: `Acme/widgets@a\b`, validGitHub: false},
		{name: "dollar", target: "Acme/widgets@a$HOME", validGitHub: true},
		{name: "newline", target: "Acme/widgets@a\nb", validGitHub: false, noCommand: true, wantEscape: `Acme/widgets@a\u000ab`},
	}

	shells := []string{"sh", "bash"}
	locales := []string{"C", "C.UTF-8"}

	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			need := GrantNeed{Permission: "github:contents:write", Target: tc.target}
			hint := formatGrantHintNeeds([]GrantNeed{need})
			if hint == "" {
				t.Fatalf("formatGrantHintNeeds(%q) returned empty hint", tc.target)
			}

			if tc.validGitHub {
				rawBody, err := strictjson.Marshal(map[string]any{
					"error": map[string]any{
						"code":    "grant_missing",
						"message": "missing",
						"need":    []GrantNeed{need},
					},
				})
				if err != nil {
					t.Fatalf("marshal error envelope: %v", err)
				}
				grantErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, rawBody)
				if len(grantErr.Need) != 1 || grantErr.Need[0] != need {
					t.Fatalf("parseRemoteAPIError Need = %+v, want [%+v]", grantErr.Need, need)
				}
				gotHint := grantErr.grantHint()
				if gotHint != hint {
					t.Fatalf("FormatGrantHint = %q, want %q", gotHint, hint)
				}
				if formatted := FormatGitHubAPIError(grantErr); !strings.Contains(formatted, gotHint) {
					t.Fatalf("FormatGitHubAPIError missing hint:\n got: %s\nwant substring: %s", formatted, gotHint)
				}
			}

			if tc.noCommand {
				if strings.Contains(hint, "run: bx add") {
					t.Fatalf("control/format target emitted a shell command: %q", hint)
				}
				if !strings.Contains(hint, "invisible characters") {
					t.Fatalf("no-command hint does not mention invisible characters: %q", hint)
				}
				if !strings.Contains(hint, tc.wantEscape) {
					t.Fatalf("no-command hint missing visible escape %q: %q", tc.wantEscape, hint)
				}
				for _, r := range hint {
					if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) ||
						unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || r == '\u2028' || r == '\u2029' {
						t.Fatalf("no-command hint emitted raw control/format/separator rune U+%04X in %q", r, hint)
					}
				}
				const jsonMarker = "use bx add --json - with "
				idx := strings.Index(hint, jsonMarker)
				if idx < 0 {
					t.Fatalf("no-command hint missing JSON payload marker: %q", hint)
				}
				var parsed struct {
					Pairs []GrantNeed `json:"pairs"`
				}
				if err := strictjson.Unmarshal([]byte(hint[idx+len(jsonMarker):]), &parsed); err != nil {
					t.Fatalf("unmarshal hint JSON payload: %v (hint=%q)", err, hint)
				}
				if len(parsed.Pairs) != 1 || parsed.Pairs[0] != need {
					t.Fatalf("decoded hint JSON pairs = %+v, want [%+v]", parsed.Pairs, need)
				}
				return
			}

			const prefix = "run: bx add "
			if !strings.HasPrefix(hint, prefix) {
				t.Fatalf("printable target hint = %q, want prefix %q", hint, prefix)
			}
			if strings.Contains(hint, "$'") {
				t.Fatalf("hint must use POSIX single-quoting, not ANSI-C $'...': %q", hint)
			}
			shArg := strings.TrimPrefix(hint, prefix)
			wantArg := need.Permission + "=" + need.Target
			for _, shellName := range shells {
				shellBin, err := exec.LookPath(shellName)
				if err != nil {
					t.Logf("skipping %s: %v", shellName, err)
					continue
				}
				for _, locale := range locales {
					cmd := exec.Command(shellBin, "-c", "set -- "+shArg+"; [ $# -eq 1 ] && printf '%s' \"$1\"")
					cmd.Env = []string{"LC_ALL=" + locale, "HOME=/should-not-expand"}
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("%s (%s) eval of %q failed: %v (%q)", shellName, locale, hint, err, out)
					}
					if string(out) != wantArg {
						t.Fatalf("%s (%s) evaluated %q to %q (%x), want %q (%x)",
							shellName, locale, hint, string(out), out, wantArg, []byte(wantArg))
					}
				}
			}
		})
	}
}

func TestEncodeGitHubRequestDistinguishesUTF8FromSyntaxErrors(t *testing.T) {
	// Invalid UTF-8 in a string or raw JSON value maps to ErrInvalidUTF8 only.
	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "invalid_utf8_string", in: githubapi.PRCreateInput{Repo: "Acme/widgets", Head: "feat\xff"}},
		{name: "invalid_utf8_raw_message", in: json.RawMessage("\"bad\xff\"")},
		{name: "invalid_utf8_jsontext_value", in: jsontext.Value("\"bad\xff\"")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want ErrInvalidUTF8", tc.name, err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
		})
	}

	// Valid ASCII with malformed JSON syntax maps to ErrInvalidJSON, not ErrInvalidUTF8.
	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "duplicate_members_raw_message", in: json.RawMessage(`{"a":1,"a":2}`)},
		{name: "duplicate_members_jsontext_value", in: jsontext.Value(`{"a":1,"a":2}`)},
		{name: "truncated_object_raw_message", in: json.RawMessage(`{`)},
		{name: "truncated_object_jsontext_value", in: jsontext.Value(`{`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want ErrInvalidJSON", tc.name, err)
			}
			if errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) misclassified ASCII syntax error as ErrInvalidUTF8: %v", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want wrapped *jsontext.SyntacticError", tc.name, err)
			}
			if got := FormatClientError(err); got != ErrInvalidJSON.Error() {
				t.Fatalf("FormatClientError(%s) = %q, want %q", tc.name, got, ErrInvalidJSON.Error())
			}
		})
	}
}
