package gitgw

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

func TestProtectedPushPath(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		gitBin:     gitBin,
		gitPathEnv: filepath.Dir(gitBin) + ":/usr/bin:/bin",
		repos: map[string]githubpolicy.RepoPolicy{
			"acme/widgets": {ProtectedPaths: []string{"secrets/", "policy.yml", "deploy/gateway/"}},
		},
	}

	for _, tc := range []struct {
		name, want        string
		forced, newBranch bool
		change            func(git func(...string) string, write func(string))
	}{
		{name: "component boundary", change: func(git func(...string) string, write func(string)) {
			write("secrets-backup/file")
			write("Secrets-backup/file")
			write("policy.yml.old")
			write("deploy/other/file")
			git("commit", "-m", "unprotected paths")
		}},
		{name: "protected prefix", want: "secrets/line\nbreak", change: func(git func(...string) string, write func(string)) {
			write("secrets/line\nbreak")
			git("commit", "-m", "change secrets")
		}},
		{name: "protected prefix case variant", want: "Secrets/file", change: func(git func(...string) string, write func(string)) {
			write("Secrets/file")
			git("commit", "-m", "case-folded protected dir")
		}},
		{name: "protected nested case variant", want: "Deploy/Gateway/prod.yaml", change: func(git func(...string) string, write func(string)) {
			write("Deploy/Gateway/prod.yaml")
			git("commit", "-m", "case-folded nested protected dir")
		}},
		{name: "protected file case variant", want: "Policy.YML", change: func(git func(...string) string, write func(string)) {
			write("Policy.YML")
			git("commit", "-m", "case-folded protected file")
		}},
		{name: "github directory", want: ".github/workflows/test.yml", change: func(git func(...string) string, write func(string)) {
			write(".github/workflows/test.yml")
			git("commit", "-m", "change workflows")
		}},
		{name: "github case variant", want: ".GitHub", change: func(git func(...string) string, write func(string)) {
			write(".GitHub")
			git("commit", "-m", "add an entry")
		}},
		{name: "rename into protected path", want: "policy.yml", change: func(git func(...string) string, _ func(string)) {
			git("rm", "policy.yml")
			git("mv", "open.txt", "policy.yml")
			git("commit", "-m", "rename into protected path")
		}},
		{name: "rename out of protected path", want: "policy.yml", change: func(git func(...string) string, _ func(string)) {
			git("mv", "policy.yml", "moved.yml")
			git("commit", "-m", "rename out of protected path")
		}},
		{name: "add then revert on new branch", want: "secrets/file", newBranch: true, change: func(git func(...string) string, write func(string)) {
			write("secrets/file")
			git("commit", "-m", "add secrets")
			git("revert", "--no-edit", "HEAD")
		}},
		{name: "merge introduces path", want: "secrets/file", change: func(git func(...string) string, write func(string)) {
			git("switch", "-c", "side")
			write("side.txt")
			git("commit", "-m", "side")
			git("switch", "main")
			write("main.txt")
			git("commit", "-m", "main")
			git("merge", "--no-commit", "side")
			write("secrets/file")
			git("commit", "-m", "merge")
		}},
		{name: "merge differs only from second parent", want: "policy.yml", change: func(git func(...string) string, write func(string)) {
			// A valid merge with a redundant second parent. Both parents
			// are excluded from the introduced set, so only the second
			// parent diff of the merge can expose the protected path.
			merge := git("commit-tree", "HEAD^{tree}", "-p", "HEAD", "-p", "HEAD^", "-m", "merge")
			git("reset", "--hard", merge)
		}},
		{name: "gitlink at protected prefix", want: "secrets", change: func(git func(...string) string, _ func(string)) {
			git("update-index", "--add", "--cacheinfo", "160000,"+git("rev-parse", "HEAD")+",secrets")
			git("commit", "-m", "add submodule")
		}},
		{name: "rewind removes protected path", want: "policy.yml", forced: true, change: func(git func(...string) string, _ func(string)) {
			git("reset", "--hard", "HEAD^")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			git := func(args ...string) string {
				t.Helper()
				out, err := h.runGitCombined(t.Context(), append([]string{"-C", dir}, args...), nil)
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			git("init", "-b", "main")
			git("config", "user.name", "Test")
			git("config", "user.email", "test@example.com")
			write := func(name string) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
					t.Fatal(err)
				}
				git("add", "--", name)
			}
			write("open.txt")
			git("commit", "-m", "root")
			write("policy.yml")
			git("commit", "-m", "preexisting protected file")
			base := git("rev-parse", "HEAD")
			if tc.newBranch {
				git("switch", "-c", "branch")
			}
			tc.change(git, write)
			got, err := h.protectedPushPath(t.Context(), dir, "acme/widgets", base, git("rev-parse", "HEAD"), tc.forced, nil)
			if err != nil || got != tc.want {
				t.Fatalf("protected path = %q, err = %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestDenyGitHubDirDefaultAndOverride(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	boolPtr := func(v bool) *bool { return &v }
	for _, tc := range []struct {
		name string
		push githubpolicy.PushPolicy
		want string
	}{
		{name: "default denies .github", push: githubpolicy.PushPolicy{}, want: ".github/workflows/ci.yml"},
		{name: "explicit true denies .github", push: githubpolicy.PushPolicy{DenyGitHubDir: boolPtr(true)}, want: ".github/workflows/ci.yml"},
		{name: "explicit false allows .github", push: githubpolicy.PushPolicy{DenyGitHubDir: boolPtr(false)}, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{
				gitBin:     gitBin,
				gitPathEnv: filepath.Dir(gitBin) + ":/usr/bin:/bin",
				push:       tc.push,
			}
			dir := t.TempDir()
			git := func(args ...string) string {
				t.Helper()
				out, err := h.runGitCombined(t.Context(), append([]string{"-C", dir}, args...), nil)
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			git("init", "-b", "main")
			git("config", "user.name", "Test")
			git("config", "user.email", "test@example.com")
			if err := os.WriteFile(filepath.Join(dir, "open.txt"), []byte("ok"), 0o600); err != nil {
				t.Fatal(err)
			}
			git("add", "open.txt")
			git("commit", "-m", "root")
			base := git("rev-parse", "HEAD")

			wfPath := filepath.Join(dir, ".github", "workflows", "ci.yml")
			if err := os.MkdirAll(filepath.Dir(wfPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(wfPath, []byte("on: push\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			git("add", ".github/workflows/ci.yml")
			git("commit", "-m", "add workflow")

			got, err := h.protectedPushPath(t.Context(), dir, "acme/widgets", base, git("rev-parse", "HEAD"), false, nil)
			if err != nil || got != tc.want {
				t.Fatalf("protectedPushPath = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

func TestForcePushPolicy(t *testing.T) {
	const session, other = "push-session", "other-session"
	for _, tc := range []struct {
		name    string
		enabled bool
	}{
		{name: "disabled"},
		{name: "enabled", enabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newConcEnvWithPushPolicy(t, githubpolicy.PushPolicy{ForceOwnPrefix: tc.enabled}, session, other)
			ownRef := concRef(session, "branch")
			otherRef := concRef(other, "branch")
			old, next := e.commit(e.mainOID, "old"), e.commit(e.mainOID, "replacement")
			for sid, ref := range map[string]string{session: ownRef, other: otherRef} {
				if out, err := e.push(sid, old, ref); err != nil {
					t.Fatalf("seed branch: %v\n%s", err, out)
				}
			}
			rewrite := func(ref string) (string, error) {
				return concGit(e.local, e.clientEnv(session), "push", "--force", e.url(), next+":"+ref)
			}
			out, err := rewrite(ownRef)
			if (err == nil) != tc.enabled {
				t.Fatalf("own rewrite with force enabled=%v: %v\n%s", tc.enabled, err, out)
			}
			if out, err := rewrite(otherRef); err == nil || !strings.Contains(out, "non-fast-forward update is not allowed") {
				t.Fatalf("other session's branch force-push must be refused: %v\n%s", err, out)
			}
			want := old
			if tc.enabled {
				want = next
			}
			refs := refsOf(t, e.upRepo)
			if refs[ownRef] != want || refs[otherRef] != old {
				t.Fatalf("unexpected upstream refs: %v", refs)
			}
		})
	}
}

func TestNewBranchRequiresVerifiedUpstreamHEAD(t *testing.T) {
	const session = "push-session"
	e := newConcEnv(t, session)
	if out, err := e.lsRemote(session); err != nil {
		t.Fatalf("populate mirror: %v\n%s", err, out)
	}
	concGitMust(t, e.upRepo, "update-ref", "--no-deref", "HEAD", e.mainOID)
	ref := concRef(session, "branch")
	out, err := e.push(session, e.commit(e.mainOID, "new branch"), ref)
	if err == nil || !strings.Contains(out, "upstream default branch could not be verified") {
		t.Fatalf("push with detached upstream HEAD: %v\n%s", err, out)
	}
	if refsOf(t, e.upRepo)[ref] != "" {
		t.Fatal("unverified new branch reached upstream")
	}
}
