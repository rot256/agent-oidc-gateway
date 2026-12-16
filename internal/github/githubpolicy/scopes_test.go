package githubpolicy

import (
	"slices"
	"testing"
)

func TestClassicScopeHelpers(t *testing.T) {
	parsed := ParseClassicScopesHeader([]string{" workflow, repo ", "repo, read:discussion"})
	wantParsed := []string{"read:discussion", "repo", "workflow"}
	if !slices.Equal(parsed, wantParsed) {
		t.Fatalf("ParseClassicScopesHeader = %q, want %q", parsed, wantParsed)
	}

	recognized := RecognizedClassicScopes([]string{"repo", "ghp_secret_leak", "custom:scope", "write:discussion", "repo"})
	wantRecognized := []string{"repo", "write:discussion"}
	if !slices.Equal(recognized, wantRecognized) {
		t.Fatalf("RecognizedClassicScopes = %q, want %q", recognized, wantRecognized)
	}

	for _, scope := range []string{"read:org", "write:org", "admin:org", "read:discussion", "write:discussion"} {
		if !ClassicTokenCoversTeamReviewers([]string{scope}) {
			t.Errorf("ClassicTokenCoversTeamReviewers([%q]) = false, want true", scope)
		}
	}
	if ClassicTokenCoversTeamReviewers([]string{"repo", "workflow", "project"}) {
		t.Error("ClassicTokenCoversTeamReviewers([repo workflow project]) = true, want false")
	}
	if !ClassicTokenCoversProject([]string{"read:project"}) || !ClassicTokenCoversProject([]string{"project"}) || ClassicTokenCoversProject([]string{"repo"}) {
		t.Error("ClassicTokenCoversProject mismatch")
	}
	if !ClassicTokenCoversRepo([]string{"repo"}) || ClassicTokenCoversRepo([]string{"public_repo"}) {
		t.Error("ClassicTokenCoversRepo mismatch")
	}
	if !ClassicTokenCoversWorkflow([]string{"workflow"}) || ClassicTokenCoversWorkflow([]string{"repo"}) {
		t.Error("ClassicTokenCoversWorkflow mismatch")
	}
}
