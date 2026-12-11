package e2e_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"
)

// workflowDoc is the part of a GitHub Actions workflow the trigger check
// reads.
type workflowDoc struct {
	On   map[string]yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		If string `yaml:"if"`
	} `yaml:"jobs"`
}

// sameRepoOnly is the job condition that keeps pull requests from forks,
// which get no secrets, from running a job.
const sameRepoOnly = "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository"

// TestWorkflowTriggers pins when the workflows run: changes land through a
// pull request from dev into main, so CI runs on pull requests into main
// and on pushes to main; the real-GitHub and newest-tools checks run only
// on pull requests into main (same-repository heads), manual dispatch and
// releases, never on pushes; and no workflow runs for land/* branches.
func TestWorkflowTriggers(t *testing.T) {
	read := func(name string) workflowDoc {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		var doc workflowDoc
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return doc
	}
	branches := func(t *testing.T, name, event string, doc workflowDoc) []string {
		t.Helper()
		node, ok := doc.On[event]
		if !ok {
			t.Fatalf("%s: no %s trigger", name, event)
		}
		var filter struct {
			Branches []string `yaml:"branches"`
		}
		if err := node.Decode(&filter); err != nil {
			t.Fatalf("%s: %s: %v", name, event, err)
		}
		return filter.Branches
	}
	triggers := func(doc workflowDoc) []string {
		var out []string
		for event := range doc.On {
			out = append(out, event)
		}
		slices.Sort(out)
		return out
	}

	ci := read("ci.yml")
	if got, want := triggers(ci), []string{"pull_request", "push", "workflow_dispatch"}; !slices.Equal(got, want) {
		t.Errorf("ci.yml triggers %v, want %v", got, want)
	}
	for _, event := range []string{"push", "pull_request"} {
		if got := branches(t, "ci.yml", event, ci); !slices.Equal(got, []string{"main"}) {
			t.Errorf("ci.yml %s branches %v, want [main]", event, got)
		}
	}
	for _, name := range []string{"real-github.yml", "oracle-latest.yml"} {
		doc := read(name)
		if got, want := triggers(doc), []string{"pull_request", "workflow_call", "workflow_dispatch"}; !slices.Equal(got, want) {
			t.Errorf("%s triggers %v, want %v", name, got, want)
		}
		if got := branches(t, name, "pull_request", doc); !slices.Equal(got, []string{"main"}) {
			t.Errorf("%s pull_request branches %v, want [main]", name, got)
		}
		if len(doc.Jobs) == 0 {
			t.Errorf("%s has no jobs", name)
		}
		for job, j := range doc.Jobs {
			if j.If != sameRepoOnly {
				t.Errorf("%s job %s runs if %q, want %q", name, job, j.If, sameRepoOnly)
			}
		}
	}
}
