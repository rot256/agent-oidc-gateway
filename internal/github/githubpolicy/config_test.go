package githubpolicy

import (
	"strings"
	"testing"
)

func TestValidateProtectedPaths(t *testing.T) {
	for _, path := range []string{"./secrets/", "/secrets", "a/../b", "a//b", "a//", "."} {
		t.Run(path, func(t *testing.T) {
			cfg := GitHubConfig{
				Token: "fixture-token", SSHKey: "fixture-key",
				Identity: GitIdentity{Name: "Fixture", Email: "fixture@example.com"},
				Repos:    map[string]RepoPolicy{"acme/widgets": {ProtectedPaths: []string{path}}},
			}
			if err := ValidateGitHub(&cfg); err == nil {
				t.Fatalf("accepted noncanonical protected path %q", path)
			}
		})
	}
}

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
			Token: "fixture-token", SSHKey: "fixture-key",
			Identity: GitIdentity{Name: tc.name, Email: tc.email},
		}
		if err := ValidateGitHub(&cfg); (err == nil) != tc.ok {
			t.Errorf("identity (%q, %q): err = %v, want ok=%v", tc.name, tc.email, err, tc.ok)
		}
	}
}
