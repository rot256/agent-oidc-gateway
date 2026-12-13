package gitgw

import "testing"

// TestParseExecCommandEnterpriseManagedUserOwner: git fetches and pushes a
// repository owned by an Enterprise Managed User ("<handle>_<shortcode>").
func TestParseExecCommandEnterpriseManagedUserOwner(t *testing.T) {
	parsed, err := ParseExecCommand("git-upload-pack 'Mona-Cat_octo/Widgets.git'")
	if err != nil || parsed.Owner != "Mona-Cat_octo" || parsed.Repo != "Widgets" || parsed.RepoSlug() != "mona-cat_octo/widgets" {
		t.Fatalf("ParseExecCommand = %+v, %v", parsed, err)
	}
	if _, err := ParseExecCommand("git-receive-pack 'mona_ab/widgets.git'"); err == nil {
		t.Fatal("owner with a two-character shortcode accepted")
	}
}
