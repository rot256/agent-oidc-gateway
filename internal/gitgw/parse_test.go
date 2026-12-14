package gitgw

import (
	"errors"
	"os"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sockettest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

func TestMain(m *testing.M) {
	if code, handled := maybeRunTestBridgeClient(os.Args); handled {
		os.Exit(code)
	}
	// Keep the tests away from the gw state and Git repository of whoever
	// runs them (see wsguard), with short socket paths inside.
	os.Exit(wsguard.RunFunc(func() int { return sockettest.Run(m) }))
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

	// The commands git-lfs runs over SSH get their own typed refusal.
	for _, raw := range []string{
		"git-lfs-authenticate acme/widgets.git download",
		"git-lfs-authenticate /acme/widgets.git upload",
		"git-lfs-transfer acme/widgets.git download",
		"git-lfs-transfer 'acme/widgets.git' upload",
	} {
		if _, err := ParseExecCommand(raw); !errors.Is(err, ErrLFSUnsupported) {
			t.Errorf("ParseExecCommand(%q) = %v, want ErrLFSUnsupported", raw, err)
		}
	}
	for _, raw := range []string{"sh -c id", "git-upload-archive 'acme/widgets.git'", "git-lfs-authenticatex acme/widgets.git download"} {
		if _, err := ParseExecCommand(raw); !errors.Is(err, ErrUnsupportedCommand) {
			t.Errorf("ParseExecCommand(%q) = %v, want ErrUnsupportedCommand", raw, err)
		}
	}
	// An upload-pack or receive-pack command with a repository argument
	// that is not a GitHub owner/repo path is typed as such.
	for _, raw := range []string{
		"git-upload-pack 'acme/widgets.git",
		"git-upload-pack ''",
		"git-receive-pack 'acme'",
		"git-receive-pack 'acme/widgets/x.git'",
		"git-upload-pack '-acme/widgets.git'",
		"git-upload-pack 'acme/..'",
	} {
		if _, err := ParseExecCommand(raw); !errors.Is(err, ErrInvalidRepositoryPath) || errors.Is(err, ErrUnsupportedCommand) {
			t.Errorf("ParseExecCommand(%q) = %v, want ErrInvalidRepositoryPath", raw, err)
		}
	}
}

func TestValidateBranchRef(t *testing.T) {
	for _, tc := range []struct {
		ref        string
		wantBranch string
	}{
		{"refs/heads/main", "main"},
		{"refs/heads/fix#42", "fix#42"},
		{"refs/heads/release/a@b", "release/a@b"},
		{"refs/heads/@", "@"},
		{"refs/heads/refs/topic", "refs/topic"},
		{"refs/heads/release/v1.0", "release/v1.0"},
		{"refs/heads/agent/workspace/work", "agent/workspace/work"},
		{"refs/heads/work-\xff", "work-\xff"},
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

func TestValidateTagRef(t *testing.T) {
	for _, tc := range []struct {
		ref     string
		wantTag string
	}{
		{"refs/tags/v1.0.0", "v1.0.0"},
		{"refs/tags/v1#rc1", "v1#rc1"},
		{"refs/tags/HEAD", "HEAD"},
		{"refs/tags/-v1", "-v1"},
		{"refs/tags/@", "@"},
		{"refs/tags/release/2026-12", "release/2026-12"},
		{"refs/tags/work-\xff", "work-\xff"},
	} {
		got, err := ValidateTagRef(tc.ref)
		if err != nil || got != tc.wantTag {
			t.Errorf("ValidateTagRef(%q) = (%q, %v), want (%q, nil)", tc.ref, got, err, tc.wantTag)
		}
	}
	for _, bad := range []string{
		"refs/heads/main",
		"refs/tags/",
		"refs/tags/a..b",
		"refs/tags/.hidden",
		"refs/tags/v1.lock",
	} {
		if got, err := ValidateTagRef(bad); err == nil {
			t.Errorf("ValidateTagRef(%q) = %q, want error", bad, got)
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
