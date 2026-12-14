package e2e_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"
)

type workflowStep struct {
	Run string            `yaml:"run"`
	Env map[string]string `yaml:"env"`
}

// workflowDoc is the part of a GitHub Actions workflow the trigger check
// reads.
type workflowDoc struct {
	On          map[string]yaml.Node `yaml:"on"`
	Concurrency struct {
		Group string `yaml:"group"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		If    string         `yaml:"if"`
		Needs yaml.Node      `yaml:"needs"`
		Steps []workflowStep `yaml:"steps"`
	} `yaml:"jobs"`
}

// devIntoMainOnly is the job condition that runs a pull request job only
// for the pull request that lands a change: dev in this repository into
// main. It keeps out forks (which get no secrets), other branches and
// Dependabot.
const devIntoMainOnly = "github.event_name != 'pull_request' || (github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.head.ref == 'dev')"

// notDependabotPR is the job condition that keeps Dependabot's pull
// requests (security updates, which always target main) from running CI.
const notDependabotPR = "github.event_name != 'pull_request' || github.event.pull_request.user.login != 'dependabot[bot]'"

// ciReleaseJobs are ci.yml's release jobs with their conditions: the
// release-notes check runs on pull requests into main (not Dependabot's),
// and the release job (tag and start release.yml) on pushes to main only.
var ciReleaseJobs = map[string]string{
	"release-notes": "github.event_name == 'pull_request' && github.event.pull_request.user.login != 'dependabot[bot]'",
	"release":       "github.event_name == 'push' && github.ref == 'refs/heads/main'",
}

// TestWorkflowTriggers pins when the workflows run: changes land through a
// pull request from dev into main, so CI runs on pull requests into main
// (not Dependabot's) and on pushes to main; the real-GitHub and
// newest-tools checks run only on the pull request from dev into main,
// manual dispatch and releases, never on pushes; a release is tagged only
// after every other CI job passed on main, and release.yml runs on v* tags
// (pushed, or dispatched by that job); Dependabot opens its version updates
// into dev; and no workflow runs for land/* branches.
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
	if got, want := ci.Concurrency.Group, "ci-${{ github.event_name == 'push' && github.run_id || github.ref }}"; got != want {
		t.Errorf("ci.yml concurrency group = %q, want a separate group for every push (%q)", got, want)
	}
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
	var checkJobs []string
	for job, j := range ci.Jobs {
		want, release := ciReleaseJobs[job]
		if !release {
			want = notDependabotPR
			checkJobs = append(checkJobs, job)
		}
		if j.If != want {
			t.Errorf("ci.yml job %s runs if %q, want %q", job, j.If, want)
		}
	}
	for job := range ciReleaseJobs {
		if _, ok := ci.Jobs[job]; !ok {
			t.Errorf("ci.yml has no %s job", job)
		}
	}
	slices.Sort(checkJobs)
	var needs []string
	if node := ci.Jobs["release"].Needs; node.Decode(&needs) != nil {
		t.Error("ci.yml release job needs is not a list")
	}
	slices.Sort(needs)
	if !slices.Equal(needs, checkJobs) {
		t.Errorf("ci.yml release job needs %v, want every check job %v", needs, checkJobs)
	}
	if !slices.ContainsFunc(ci.Jobs["release"].Steps, func(step workflowStep) bool {
		return step.Run == "./scripts/tag-release.sh" &&
			step.Env["BEFORE_SHA"] == "${{ github.event.before }}" &&
			step.Env["PUSH_FORCED"] == "${{ github.event.forced }}"
	}) {
		t.Error("ci.yml release job must pass the push's starting commit and forced flag to the tag script")
	}
	release := read("release.yml")
	for _, job := range []string{"real-github", "oracle-latest"} {
		j := release.Jobs[job]
		if j.Needs.Value != "check-release" || j.If != "needs.check-release.outputs.published == 'false'" {
			t.Errorf("release.yml job %s must skip already published releases", job)
		}
	}
	if got, want := triggers(release), []string{"push", "workflow_dispatch"}; !slices.Equal(got, want) {
		t.Errorf("release.yml triggers %v, want %v", got, want)
	}
	var tags struct {
		Tags []string `yaml:"tags"`
	}
	if node := release.On["push"]; node.Decode(&tags) != nil || !slices.Equal(tags.Tags, []string{"v*"}) {
		t.Errorf("release.yml push tags %v, want [v*]", tags.Tags)
	}
	var dispatch struct {
		Inputs map[string]struct {
			Type     string `yaml:"type"`
			Required bool   `yaml:"required"`
		} `yaml:"inputs"`
	}
	if node := release.On["workflow_dispatch"]; node.Decode(&dispatch) != nil ||
		dispatch.Inputs["expected_sha"].Type != "string" ||
		!dispatch.Inputs["expected_sha"].Required {
		t.Error("release.yml dispatch must require the expected commit SHA as a string")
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
