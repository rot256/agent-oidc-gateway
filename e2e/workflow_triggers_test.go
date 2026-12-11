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

// devIntoMainOnly is the job condition that runs a pull request job only
// for the pull request that lands a change: dev in this repository into
// main. It keeps out forks (which get no secrets), other branches and
// Dependabot.
const devIntoMainOnly = "github.event_name != 'pull_request' || (github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.head.ref == 'dev' && github.actor != 'dependabot[bot]')"

// notDependabotPR is the job condition that keeps Dependabot's pull
// requests (security updates, which always target main) from running CI.
const notDependabotPR = "github.event_name != 'pull_request' || github.actor != 'dependabot[bot]'"

// TestWorkflowTriggers pins when the workflows run: changes land through a
// pull request from dev into main, so CI runs on pull requests into main
// (not Dependabot's) and on pushes to main; the real-GitHub and
// newest-tools checks run only on the pull request from dev into main,
// manual dispatch and releases, never on pushes; Dependabot opens its
// version updates into dev; and no workflow runs for land/* branches.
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
	if len(ci.Jobs) == 0 {
		t.Error("ci.yml has no jobs")
	}
	for job, j := range ci.Jobs {
		if j.If != notDependabotPR {
			t.Errorf("ci.yml job %s runs if %q, want %q", job, j.If, notDependabotPR)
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
			if j.If != devIntoMainOnly {
				t.Errorf("%s job %s runs if %q, want %q", name, job, j.If, devIntoMainOnly)
			}
		}
	}

	raw, err := os.ReadFile(filepath.Join("..", ".github", "dependabot.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var dependabot struct {
		Updates []struct {
			Ecosystem    string `yaml:"package-ecosystem"`
			TargetBranch string `yaml:"target-branch"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal(raw, &dependabot); err != nil {
		t.Fatalf("dependabot.yml: %v", err)
	}
	if len(dependabot.Updates) == 0 {
		t.Error("dependabot.yml has no updates")
	}
	for _, u := range dependabot.Updates {
		if u.TargetBranch != "dev" {
			t.Errorf("dependabot.yml %s updates target %q, want dev", u.Ecosystem, u.TargetBranch)
		}
	}
}
