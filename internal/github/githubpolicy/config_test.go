package githubpolicy

import (
	"errors"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func TestValidateCommitIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, email string
		ok          bool
	}{
		{"Fixture Agent", "fixture@example.com", true},
		{"Fixture ", "fixture@example.com", false},
		{" Fixture", "fixture@example.com", false},
		{"Fix<ture", "fixture@example.com", false},
		{"Fixture", "fix ture@example.com", false},
		{"Fixture", "fixture@example.com>", false},
		{"Fix\nture", "fixture@example.com", false},
	} {
		err := ValidateCommitIdentity(GitIdentity{Name: tc.name, Email: tc.email})
		if (err == nil) != tc.ok {
			t.Errorf("identity (%q, %q): err = %v, want ok=%v", tc.name, tc.email, err, tc.ok)
		}
		if err != nil && (strings.Contains(err.Error(), tc.name) && tc.name != "" && len(tc.name) > 3 || strings.Contains(err.Error(), "example.com")) {
			t.Errorf("error echoes the identity: %v", err)
		}
	}
}

// ValidateGitHub keeps the old non-blank rule: the syntax rules apply only
// when commit signing is configured (see ValidateCommitIdentity).
func TestValidateGitHubIdentityOnlyNonBlank(t *testing.T) {
	for _, tc := range []struct {
		name, email string
		ok          bool
	}{
		{"Fixture ", "fixture@example.com", true},
		{"Fixture", "fix ture@example.com", true},
		{"", "fixture@example.com", false},
		{"Fixture", " ", false},
	} {
		cfg := GitHubConfig{
			Token: secret.New("fixture-token"), SSHKey: secret.New("fixture-key"),
			Identity: GitIdentity{Name: tc.name, Email: tc.email},
		}
		if err := ValidateGitHub(&cfg); (err == nil) != tc.ok {
			t.Errorf("identity (%q, %q): err = %v, want ok=%v", tc.name, tc.email, err, tc.ok)
		}
	}
}

func TestValidateGitHubEmptyAllowedBases(t *testing.T) {
	baseCfg := func(repos map[string]RepoPolicy) GitHubConfig {
		return GitHubConfig{
			Token:    secret.New("fixture-token"),
			SSHKey:   secret.New("fixture-key"),
			Identity: GitIdentity{Name: "Fixture", Email: "fixture@example.com"},
			Repos:    repos,
		}
	}

	cfg := baseCfg(map[string]RepoPolicy{
		"Acme/Widgets": {AllowedBases: []string{}},
	})
	err := ValidateGitHub(&cfg)
	var emptyErr *EmptyAllowedBasesError
	if !errors.As(err, &emptyErr) {
		t.Fatalf("ValidateGitHub(empty allowed_bases) = %v, want *EmptyAllowedBasesError", err)
	}
	if emptyErr.Repo != "acme/widgets" {
		t.Fatalf("EmptyAllowedBasesError.Repo = %q, want %q", emptyErr.Repo, "acme/widgets")
	}

	// Unset (nil) and non-empty lists remain valid.
	cfgUnset := baseCfg(map[string]RepoPolicy{
		"Acme/Widgets": {},
	})
	if err := ValidateGitHub(&cfgUnset); err != nil {
		t.Fatalf("ValidateGitHub(unset allowed_bases) = %v, want nil", err)
	}
	cfgNonEmpty := baseCfg(map[string]RepoPolicy{
		"Acme/Widgets": {AllowedBases: []string{"main"}},
	})
	if err := ValidateGitHub(&cfgNonEmpty); err != nil {
		t.Fatalf("ValidateGitHub(non-empty allowed_bases) = %v, want nil", err)
	}
}

func TestValidateGitHubRepoKeysRejected(t *testing.T) {
	baseCfg := func(repos map[string]RepoPolicy) GitHubConfig {
		return GitHubConfig{
			Token:    secret.New("fixture-token"),
			SSHKey:   secret.New("fixture-key"),
			Identity: GitIdentity{Name: "Fixture", Email: "fixture@example.com"},
			Repos:    repos,
		}
	}

	for _, badKey := range []string{
		"acme/infra.git",
		"acme/infra.GIT",
		"acme/*",
		"*/infra",
		"acme/in\u200dfra",
		"acme/infra@main",
		" acme/infra",
		"acme/infra ",
		"-acme/infra",
		"acme/..",
		"acme/infra/extra",
		"acme",
	} {
		t.Run(badKey, func(t *testing.T) {
			cfg := baseCfg(map[string]RepoPolicy{
				badKey: {AllowedBases: []string{"main"}},
			})
			err := ValidateGitHub(&cfg)
			var keyErr *InvalidRepoKeyError
			if !errors.As(err, &keyErr) || !errors.Is(err, ErrInvalidRepoKey) {
				t.Fatalf("ValidateGitHub(%q) = %v, want *InvalidRepoKeyError", badKey, err)
			}
			if keyErr.Key != badKey {
				t.Fatalf("InvalidRepoKeyError.Key = %q, want %q", keyErr.Key, badKey)
			}
		})
	}

	// Case-equivalent duplicates produce *DuplicateRepoPolicyError.
	dupCfg := baseCfg(map[string]RepoPolicy{
		"Acme/Infra": {AllowedBases: []string{"main"}},
		"acme/infra": {AllowedBases: []string{"release"}},
	})
	err := ValidateGitHub(&dupCfg)
	var dupErr *DuplicateRepoPolicyError
	if !errors.As(err, &dupErr) || !errors.Is(err, ErrDuplicateRepoPolicy) {
		t.Fatalf("ValidateGitHub(duplicate) = %v, want *DuplicateRepoPolicyError", err)
	}
	if dupErr.Repo != "acme/infra" {
		t.Fatalf("DuplicateRepoPolicyError.Repo = %q, want %q", dupErr.Repo, "acme/infra")
	}
}
