package gitgw

import (
	"os"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sockettest"
)

func TestMain(m *testing.M) {
	if code, handled := MaybeRunHelper(os.Args); handled {
		os.Exit(code)
	}
	os.Exit(sockettest.Run(m))
}

func TestParseExecCommand(t *testing.T) {
	valid := []struct {
		raw      string
		dir      string
		gitCmd   string
		owner    string
		repo     string
		upstream string
	}{
		{
			raw:      "git-upload-pack 'acme/widgets.git'",
			dir:      DirectionFetch,
			gitCmd:   "git-upload-pack",
			owner:    "acme",
			repo:     "widgets",
			upstream: "git-upload-pack 'acme/widgets.git'",
		},
		{
			raw:      "git-receive-pack 'Acme/Widgets.git'",
			dir:      DirectionPush,
			gitCmd:   "git-receive-pack",
			owner:    "Acme",
			repo:     "Widgets",
			upstream: "git-receive-pack 'Acme/Widgets.git'",
		},
		{
			raw:      "git-upload-pack '/acme/widgets.git'",
			dir:      DirectionFetch,
			gitCmd:   "git-upload-pack",
			owner:    "acme",
			repo:     "widgets",
			upstream: "git-upload-pack 'acme/widgets.git'",
		},
		{
			raw:      "git-receive-pack 'acme/my_repo-1.2'",
			dir:      DirectionPush,
			gitCmd:   "git-receive-pack",
			owner:    "acme",
			repo:     "my_repo-1.2",
			upstream: "git-receive-pack 'acme/my_repo-1.2.git'",
		},
	}

	for _, tc := range valid {
		got, err := ParseExecCommand(tc.raw)
		if err != nil {
			t.Errorf("ParseExecCommand(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got.Direction != tc.dir || got.GitCmd != tc.gitCmd || got.Owner != tc.owner || got.Repo != tc.repo {
			t.Errorf("ParseExecCommand(%q) = %+v, want dir=%s cmd=%s owner=%s repo=%s", tc.raw, got, tc.dir, tc.gitCmd, tc.owner, tc.repo)
		}
		if got.UpstreamExecCommand() != tc.upstream {
			t.Errorf("UpstreamExecCommand() = %q, want %q", got.UpstreamExecCommand(), tc.upstream)
		}
	}

	invalid := []string{
		"",
		"sh -c id",
		"git-upload-archive 'acme/widgets.git'",
		"git-upload-pack acme/widgets.git",
		"git-upload-pack 'acme/widgets.git' --extra",
		"git-upload-pack '--upload-pack=sh' 'acme/widgets.git'",
		"git-upload-pack '../widgets.git'",
		"git-upload-pack 'acme/../widgets.git'",
		"git-upload-pack 'acme/..'",
		"git-upload-pack 'acme/.'",
		"git-upload-pack '//acme/widgets.git'",
		"git-upload-pack 'acme/widgets.git.git'",
		"git-upload-pack 'acme/widgets.git;id'",
		"git-upload-pack 'acme/widgets$(id).git'",
		"git-upload-pack 'acme/widgets|id.git'",
		"git-upload-pack 'acme/widgets`id`.git'",
		"git-upload-pack 'acme/widgets\nid.git'",
		"git-upload-pack 'acme/widgets.git' && id",
		"git-upload-pack 'acme/widgets@main'",
		"git-upload-pack 'acme/widgets#12'",
		"git-upload-pack 'onlyone.git'",
		"git-upload-pack 'a/b/c.git'",
		" git-upload-pack 'acme/widgets.git'",
		"git-upload-pack 'acme/widgets.git' ",
	}

	for _, raw := range invalid {
		if got, err := ParseExecCommand(raw); err == nil {
			t.Errorf("ParseExecCommand(%q) succeeded (%+v), want error", raw, got)
		}
	}
}

func TestValidateAgentBranchRef(t *testing.T) {
	const name = "workspace-00000000"
	prefix := enrolled.BranchPrefix(t, name)

	valid := []string{
		"refs/heads/agent/" + name + "/x",
		"refs/heads/agent/" + name + "/feat/sub-branch_1.0",
	}
	for _, ref := range valid {
		if err := ValidateAgentBranchRef(prefix, ref); err != nil {
			t.Errorf("ValidateAgentBranchRef(%q) unexpected error: %v", ref, err)
		}
	}

	invalid := []string{
		"refs/heads/main",
		"refs/heads/agent/" + name,
		"refs/heads/agent/" + name + "/",
		"refs/heads/agent/other-00000000/x",
		"refs/heads/agent/" + name + "2/x",
		"refs/tags/v1.0.0",
		"refs/tags/agent/" + name + "/v1",
		"refs/notes/commits",
		"refs/heads/agent/" + name + "/../main",
		"refs/heads/agent/" + name + "/a..b",
		"refs/heads/agent/" + name + "/a//b",
		"refs/heads/agent/" + name + "/.hidden",
		"refs/heads/agent/" + name + "/foo.lock",
		"refs/heads/agent/" + name + "/bad ref",
		"refs/heads/agent/" + name + "/@{0}",
		"refs/heads/agent/" + name + "/HEAD",
		"refs/heads/agent/" + name + "/-foo",
		"refs/heads/agent/" + name + "/refs/heads/main",
		"refs/heads/agent/" + name + "/@",
	}
	for _, ref := range invalid {
		if err := ValidateAgentBranchRef(prefix, ref); err == nil {
			t.Errorf("ValidateAgentBranchRef(%q) succeeded, want error", ref)
		}
	}
	if err := ValidateAgentBranchRef(agentpki.BranchPrefix{}, "refs/heads/agent/"+name+"/x"); err == nil {
		t.Errorf("ValidateAgentBranchRef with zero prefix succeeded, want error")
	}
}

func TestValidateBranchRef(t *testing.T) {
	for _, tc := range []struct {
		ref        string
		wantBranch string
	}{
		{"refs/heads/main", "main"},
		{"refs/heads/release/v1.0", "release/v1.0"},
		{"refs/heads/agent/workspace-00000000/work", "agent/workspace-00000000/work"},
	} {
		got, err := ValidateBranchRef(tc.ref)
		if err != nil || got != tc.wantBranch {
			t.Errorf("ValidateBranchRef(%q) = (%q, %v), want (%q, nil)", tc.ref, got, err, tc.wantBranch)
		}
	}

	for _, bad := range []string{
		"refs/tags/v1.0.0",
		"refs/notes/commits",
		"refs/pull/1/head",
		"HEAD",
		"refs/heads/",
		"refs/heads/HEAD",
		"refs/heads/a..b",
		"refs/heads/a//b",
		"refs/heads/.hidden",
		"refs/heads/foo.lock",
		"refs/heads/bad ref",
		"refs/heads/@{0}",
	} {
		if got, err := ValidateBranchRef(bad); err == nil {
			t.Errorf("ValidateBranchRef(%q) = %q, want error", bad, got)
		}
	}
}

func TestParsePreReceiveInput(t *testing.T) {
	zero := strings.Repeat("0", 40)
	oid1 := strings.Repeat("a", 40)
	oid2 := strings.Repeat("b", 40)

	updates, err := ParsePreReceiveInput(strings.NewReader(zero + " " + oid1 + " refs/heads/agent/s1/a\n" + oid1 + " " + oid2 + " refs/heads/agent/s1/b\n"))
	if err != nil {
		t.Fatalf("ParsePreReceiveInput valid failed: %v", err)
	}
	if len(updates) != 2 {
		t.Fatalf("got %d updates, want 2", len(updates))
	}
	if !IsZeroOID(updates[0].OldOID) || IsZeroOID(updates[0].NewOID) {
		t.Errorf("unexpected zero OID detection: %+v", updates[0])
	}

	badInputs := []string{
		"",
		"not enough fields\n",
		"ZZZZ" + strings.Repeat("a", 36) + " " + oid1 + " refs/heads/agent/s1/a\n",
		zero + " " + oid1 + " refs/heads/agent/s1/a\n" + zero + " " + oid2 + " refs/heads/agent/s1/a\n", // duplicate ref
		oid1 + " " + strings.Repeat("b", 64) + " refs/heads/agent/s1/a\n",                               // mismatched OID lengths
	}
	for _, in := range badInputs {
		if _, err := ParsePreReceiveInput(strings.NewReader(in)); err == nil {
			t.Errorf("ParsePreReceiveInput(%q) succeeded, want error", in)
		}
	}
}

func TestDefaultGitHubHostKeysParse(t *testing.T) {
	keys, algos, err := parsePinnedHostKeys(nil)
	if err != nil {
		t.Fatalf("parsePinnedHostKeys(nil) failed: %v", err)
	}
	if len(keys) != len(DefaultGitHubHostKeys) || len(algos) == 0 {
		t.Fatalf("unexpected default host keys=%d algos=%v", len(keys), algos)
	}
}
