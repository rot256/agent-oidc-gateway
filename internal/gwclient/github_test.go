package gwclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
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
		{"https://github.com/Acme/widgets", "Acme/widgets"},
		{"https://GITHUB.COM/Acme/widgets", "Acme/widgets"},
		{"http://github.com/Acme/widgets", "Acme/widgets"},
		{"git://github.com/Acme/widgets.git", "Acme/widgets"},
		{"git+https://github.com/Acme/widgets.git", "Acme/widgets"},
		{"git+ssh://git@github.com/Acme/widgets.git", "Acme/widgets"},
		{"https://github.com/Acme/widgets.git", "Acme/widgets"},
		{"https://github.com/Acme/widgets.git/", "Acme/widgets"},
		{"https://github.com/Acme/widgets/", "Acme/widgets"},
		{"https://github.com/Acme/widgets///", "Acme/widgets"},
		{"git@github.com:Acme/widgets.git", "Acme/widgets"},
		{"git@github.com:Acme/widgets", "Acme/widgets"},
		{"git@GITHUB.COM:Acme/widgets.git", "Acme/widgets"},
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
		"www.github.com/Acme/widgets",
		"WWW.GITHUB.COM/Acme/widgets",
		"https://www.github.com/Acme/widgets",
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

	// Conflicting gh-resolved markers across two GitHub remotes fail closed.
	runGit(repoDir, "config", "remote.origin.gh-resolved", "base")
	if _, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, func(string) string { return "" }); !errors.Is(err, ErrRepoSelection) {
		t.Fatalf("expected ErrRepoSelection on conflicting gh-resolved markers, got %v", err)
	}

	// Malformed gh-resolved marker on a GitHub remote fails closed.
	runGit(repoDir, "config", "--unset", "remote.origin.gh-resolved")
	runGit(repoDir, "config", "remote.upstream.gh-resolved", "not-a-valid-repo")
	if _, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, func(string) string { return "" }); !errors.Is(err, ErrRepoSelection) {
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
	runGit(steerDir, "config", "--add", "remote.origin.pushurl", "ssh://git@gw.invalid/Acme/widgets.git")
	runGit(steerDir, "config", "--add", "remote.origin.pushurl", "git@github.com:Acme/widgets.git")

	got, err = ResolveGitHubRepo(t.Context(), steerDir, "", false, func(string) string { return "" })
	if err != nil || got != "Acme/widgets" {
		t.Fatalf("anti-steering resolution = (%q, %v), want Acme/widgets", got, err)
	}

	// Conflicting GitHub pushurl on the same remote is rejected as ambiguous unless gh-resolved is set.
	runGit(steerDir, "config", "--add", "remote.origin.pushurl", "https://github.com/OtherOrg/OtherRepo.git")
	if _, err := ResolveGitHubRepo(t.Context(), steerDir, "", false, func(string) string { return "" }); !errors.Is(err, ErrRepoSelection) {
		t.Fatalf("expected ambiguity error on conflicting GitHub pushurl, got %v", err)
	}
	runGit(steerDir, "config", "remote.origin.gh-resolved", "base")
	got, err = ResolveGitHubRepo(t.Context(), steerDir, "", false, func(string) string { return "" })
	if err != nil || got != "Acme/widgets" {
		t.Fatalf("conflicting pushurl disambiguated by gh-resolved=base = (%q, %v), want Acme/widgets", got, err)
	}

	// 5. Foreign-only remote with gh-resolved pointing to GitHub must fail closed
	// and classify as ErrNonGitHubHost so `gw gh` routes to native `gh`, while
	// local-path-only remotes fail closed without ErrNonGitHubHost.
	foreignOnly := filepath.Join(root, "foreign-only")
	if err := os.Mkdir(foreignOnly, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(foreignOnly, "init", "-b", "main")
	runGit(foreignOnly, "remote", "add", "origin", "https://gitlab.com/Org/Repo.git")
	runGit(foreignOnly, "config", "remote.origin.gh-resolved", "Acme/widgets")
	if _, err := ResolveGitHubRepo(t.Context(), foreignOnly, "", false, func(string) string { return "" }); !errors.Is(err, ErrRepoSelection) || !errors.Is(err, ErrNonGitHubHost) {
		t.Fatalf("expected ErrRepoSelection+ErrNonGitHubHost when only non-GitHub remote exists, got %v", err)
	}

	localOnly := filepath.Join(root, "local-only")
	if err := os.Mkdir(localOnly, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(localOnly, "init", "-b", "main")
	runGit(localOnly, "remote", "add", "origin", "../backup")
	if _, err := ResolveGitHubRepo(t.Context(), localOnly, "", false, func(string) string { return "" }); !errors.Is(err, ErrRepoSelection) || errors.Is(err, ErrNonGitHubHost) {
		t.Fatalf("expected ErrRepoSelection without ErrNonGitHubHost for local-path-only remote, got %v", err)
	}

	// 5b. GH_HOST environment variable: non-github.com GH_HOST routes unqualified
	// -R, GH_REPO, and git-remote discovery to ErrNonGitHubHost, while explicit
	// github.com host qualification overrides GH_HOST.
	gheEnv := func(extra map[string]string) GetenvFunc {
		return func(k string) string {
			if v, ok := extra[k]; ok {
				return v
			}
			if k == "GH_HOST" {
				return "ghe.example.com"
			}
			return ""
		}
	}
	if _, err := ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, gheEnv(nil)); !errors.Is(err, ErrNonGitHubHost) {
		t.Fatalf("GH_HOST with unqualified -R err = %v, want ErrNonGitHubHost", err)
	}
	if _, err := ResolveGitHubRepo(t.Context(), steerDir, "", false, gheEnv(map[string]string{"GH_REPO": "Acme/widgets"})); !errors.Is(err, ErrNonGitHubHost) {
		t.Fatalf("GH_HOST with unqualified GH_REPO err = %v, want ErrNonGitHubHost", err)
	}
	if _, err := ResolveGitHubRepo(t.Context(), steerDir, "", false, gheEnv(nil)); !errors.Is(err, ErrNonGitHubHost) {
		t.Fatalf("GH_HOST with local git remote err = %v, want ErrNonGitHubHost", err)
	}
	if got, err := ResolveGitHubRepo(t.Context(), steerDir, "github.com/Acme/widgets", true, gheEnv(nil)); err != nil || got != "Acme/widgets" {
		t.Fatalf("GH_HOST overridden by explicit github.com -R = (%q, %v), want Acme/widgets", got, err)
	}
	if got, err := ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, func(k string) string {
		if k == "GH_HOST" {
			return "GITHUB.COM"
		}
		return ""
	}); err != nil || got != "Acme/widgets" {
		t.Fatalf("GH_HOST=GITHUB.COM with -R Acme/widgets = (%q, %v), want Acme/widgets", got, err)
	}

	// 5c. gh configuration directory (`GH_CONFIG_DIR`, else `XDG_CONFIG_HOME/gh`,
	// else `HOME/.config/gh`): checked with os.Lstat only (never opened or read).
	// Unqualified selectors and git-remote inference succeed only when neither
	// `config.yml` nor `hosts.yml` exists; presence of either file (including a
	// FIFO, symlink to FIFO, or `null` YAML) returns ErrNonGitHubHost without
	// blocking, while explicit `github.com/...` selectors skip the probe entirely.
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
		return func(k string) string { return m[k] }
	}

	// Empty GH_CONFIG_DIR (neither config.yml nor hosts.yml) overrides populated XDG/HOME and permits unqualified selectors.
	emptyCfgEnv := mapEnv(map[string]string{
		"GH_CONFIG_DIR":   cfgEmpty,
		"XDG_CONFIG_HOME": xdgBase,
		"HOME":            homeWithCfg,
	})
	if got, err := ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, emptyCfgEnv); err != nil || got != "Acme/widgets" {
		t.Fatalf("empty GH_CONFIG_DIR -R = (%q, %v), want Acme/widgets", got, err)
	}
	if got, err := ResolveGitHubRepo(t.Context(), steerDir, "", false, emptyCfgEnv); err != nil || got != "Acme/widgets" {
		t.Fatalf("empty GH_CONFIG_DIR remote = (%q, %v), want Acme/widgets", got, err)
	}

	// Presence of config.yml or hosts.yml (including null YAML, FIFO, symlink-to-FIFO, XDG, HOME) returns ErrNonGitHubHost without opening files.
	for name, env := range map[string]GetenvFunc{
		"config_only": mapEnv(map[string]string{"GH_CONFIG_DIR": cfgConfigOnly}),
		"hosts_only":  mapEnv(map[string]string{"GH_CONFIG_DIR": cfgHostsOnly}),
		"null_hosts":  mapEnv(map[string]string{"GH_CONFIG_DIR": cfgNullHosts}),
		"fifo_hosts":  mapEnv(map[string]string{"GH_CONFIG_DIR": cfgFIFO}),
		"symfifo_cfg": mapEnv(map[string]string{"GH_CONFIG_DIR": cfgSymlinkFIFO}),
		"xdg_config":  mapEnv(map[string]string{"XDG_CONFIG_HOME": xdgBase, "HOME": root}),
		"home_hosts":  mapEnv(map[string]string{"HOME": homeWithCfg}),
	} {
		if _, err := ResolveGitHubRepo(t.Context(), steerDir, "Acme/widgets", true, env); !errors.Is(err, ErrNonGitHubHost) {
			t.Fatalf("%s unqualified -R err = %v, want ErrNonGitHubHost", name, err)
		}
		if _, err := ResolveGitHubRepoSpec("Acme/widgets", steerDir, env); !errors.Is(err, ErrNonGitHubHost) {
			t.Fatalf("%s unqualified repo spec err = %v, want ErrNonGitHubHost", name, err)
		}
		if _, err := ResolveGitHubRepo(t.Context(), steerDir, "", false, env); !errors.Is(err, ErrNonGitHubHost) {
			t.Fatalf("%s git remote inference err = %v, want ErrNonGitHubHost", name, err)
		}
		if _, err := ResolveGitHubRepo(t.Context(), mixedDir, "", false, env); !errors.Is(err, ErrNonGitHubHost) {
			t.Fatalf("%s mixed git checkout err = %v, want ErrNonGitHubHost", name, err)
		}
		// Explicit github.com selectors skip the config probe and resolve immediately without blocking on FIFOs.
		if got, err := ResolveGitHubRepo(t.Context(), mixedDir, "github.com/Acme/widgets", true, env); err != nil || got != "Acme/widgets" {
			t.Fatalf("%s explicit github.com -R = (%q, %v), want Acme/widgets", name, got, err)
		}
		if got, err := ResolveGitHubRepoSpec("https://github.com/Acme/widgets", mixedDir, env); err != nil || got != "Acme/widgets" {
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
	got, err = ResolveGitHubRepo(t.Context(), wtDir, "", false, func(string) string { return "" })
	if err != nil || got != "Acme/widgets" {
		t.Fatalf("worktree + include config resolution = (%q, %v), want Acme/widgets", got, err)
	}

	// 7. Cancellation is preserved across git probes, and GitUncommittedChangeCount never invokes repo filters.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ResolveGitHubRepo(canceledCtx, steerDir, "", false, func(string) string { return "" }); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResolveGitHubRepo canceled err = %v, want context.Canceled", err)
	}
	if _, err := CurrentGitBranch(canceledCtx, steerDir, func(string) string { return "" }); !errors.Is(err, context.Canceled) {
		t.Fatalf("CurrentGitBranch canceled err = %v, want context.Canceled", err)
	}
	if _, err := GitUncommittedChangeCount(canceledCtx, steerDir, func(string) string { return "" }); !errors.Is(err, context.Canceled) {
		t.Fatalf("GitUncommittedChangeCount canceled err = %v, want context.Canceled", err)
	}

	filterRepo := filepath.Join(root, "filter-repo")
	if err := os.Mkdir(filterRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	filterMarker := filepath.Join(root, "FILTER_EXECUTED")
	runGit(filterRepo, "init", "-b", "main")
	runGit(filterRepo, "config", "user.name", "Test")
	runGit(filterRepo, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(filterRepo, ".gitattributes"), []byte("* filter=evil diff=evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tracked := filepath.Join(filterRepo, "tracked.txt")
	if err := os.WriteFile(tracked, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(filterRepo, "add", ".gitattributes", "tracked.txt")
	runGit(filterRepo, "commit", "-m", "init")
	runGit(filterRepo, "config", "filter.evil.clean", "touch "+filterMarker+" && cat")
	runGit(filterRepo, "config", "filter.evil.process", "touch "+filterMarker)
	runGit(filterRepo, "config", "diff.evil.textconv", "touch "+filterMarker)
	// Dirty tracked.txt stat + content and add an untracked file.
	if err := os.WriteFile(tracked, []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filterRepo, "untracked.txt"), []byte("u\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ucc, uccErr := GitUncommittedChangeCount(t.Context(), filterRepo, func(string) string { return "" })
	if uccErr != nil || ucc != 0 {
		t.Fatalf("filter-configured repo GitUncommittedChangeCount = (%d, %v), want (0, nil)", ucc, uccErr)
	}
	if _, statErr := os.Stat(filterMarker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("GitUncommittedChangeCount executed repository-configured filter command")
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

	// Authentication vs grant/policy error classification + shell-safe grant hint formatting.
	grantErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(
		`{"error":{"code":"grant_missing","message":"missing","need":[`+
			`{"permission":"github:pr","target":"Acme/widgets#42"},`+
			`{"permission":"github:pr","target":"Acme/widgets@agent/app-00000000/fix$(id);it's&ok"},`+
			`{"permission":"notgithub:read","target":"Acme/widgets"},`+
			`{"permission":"github:read","target":""},`+
			`{"permission":"github:read","target":"Acme/widgets@bad..branch"},`+
			`{"permission":"github:read","target":"Acme/widgets@gwc_0123456789abcdef0123456789abcdef0123456789A"},`+
			`{"permission":"BAD ESC\u001b","target":"x"}]}}`,
	))
	if IsAuthenticationError(grantErr) {
		t.Fatal("grant_missing must not be classified as authentication error")
	}
	if !IsMissingGrantError(grantErr) {
		t.Fatal("expected IsMissingGrantError true")
	}
	wantHint := `run: gw request 'github:pr=Acme/widgets#42' 'github:pr=Acme/widgets@agent/app-00000000/fix$(id);it'"'"'s&ok'`
	gotHint := FormatGrantHint(grantErr)
	if gotHint != wantHint {
		t.Fatalf("unexpected grant hint:\n got: %s\nwant: %s", gotHint, wantHint)
	}
	// Execute the rendered command's arguments in /bin/sh to verify zero shell expansion/injection.
	shCmd := strings.TrimPrefix(gotHint, "run: gw request ")
	shOut, err := exec.Command("/bin/sh", "-c", "for a in "+shCmd+"; do printf '%s\\n' \"$a\"; done").CombinedOutput()
	if err != nil {
		t.Fatalf("/bin/sh parse of hint failed: %v (%s)", err, shOut)
	}
	wantSh := "github:pr=Acme/widgets#42\ngithub:pr=Acme/widgets@agent/app-00000000/fix$(id);it's&ok\n"
	if string(shOut) != wantSh {
		t.Fatalf("/bin/sh evaluated args = %q, want %q", string(shOut), wantSh)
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
				if version, ok := strings.CutPrefix(r.UserAgent(), "gw/"); !ok || version == "" {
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
