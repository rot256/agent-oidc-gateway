package wsguard

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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

// fatalRecorder records the message of a Fatalf call and ends the
// goroutine, as testing.T does.
type fatalRecorder struct {
	testing.TB
	msg string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.msg = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// Ceiling stops the search just above a test's directory, and fails the
// test for a directory it cannot name in the colon-separated list.
func TestCeiling(t *testing.T) {
	if got := Ceiling(t, "/tmp/gw-test-1/TestX/001/work"); got != "/tmp/gw-test-1/TestX/001" {
		t.Fatalf("Ceiling = %q", got)
	}
	rec := &fatalRecorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Ceiling(rec, "/tmp/m:/caller/t/work")
		rec.msg = "returned"
	}()
	<-done
	if !strings.Contains(rec.msg, "colon-separated") {
		t.Fatalf("Ceiling with a colon in the path: %q, want a failure", rec.msg)
	}
}
