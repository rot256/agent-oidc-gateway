package githubpolicy

import "testing"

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
