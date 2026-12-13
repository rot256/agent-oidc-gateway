package wsguard

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCandidatesCoverGWDirAndEveryParent(t *testing.T) {
	got := Candidates("/srv/state", "/home/u/work/repo", "/tmp/x")
	for _, want := range []string{"/srv/state", "/home/u/work/repo/.gw", "/home/u/work/.gw", "/home/u/.gw", "/home/.gw", "/.gw", "/tmp/x/.gw", "/tmp/.gw"} {
		if !slices.Contains(got, want) {
			t.Errorf("Candidates missing %s: %v", want, got)
		}
	}
}

func TestChangedSeesEnrollmentsButNotRenewals(t *testing.T) {
	root := t.TempDir()
	created := filepath.Join(root, "created", ".gw")
	enrolled := filepath.Join(root, "enrolled", ".gw")
	if err := os.MkdirAll(enrolled, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(enrolled, "current", "gen-a\n")
	dirs := []string{created, enrolled}
	before := Snapshot(dirs)

	// A renewal rewrites files inside the generation, not current.
	write(enrolled, "record.json", "renewed")
	if changed := Changed(before, Snapshot(dirs)); len(changed) != 0 {
		t.Fatalf("renewal counted as a change: %v", changed)
	}

	// A leaked gw init creates a workspace and replaces an enrollment.
	if err := os.MkdirAll(created, 0o700); err != nil {
		t.Fatal(err)
	}
	write(enrolled, "current", "gen-b\n")
	changed := Changed(before, Snapshot(dirs))
	if len(changed) != 2 || changed[0].Dir != created || changed[0].Before != "missing" ||
		changed[1].Dir != enrolled || changed[1].After != "generation gen-b" {
		t.Fatalf("Changed = %+v", changed)
	}
}
