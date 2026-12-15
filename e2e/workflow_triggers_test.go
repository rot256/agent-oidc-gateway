package e2e_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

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

// TestRealGitHubWorkflowWiring checks that real-github.yml declares all five
// required secrets, serializes all callers without cancel-in-progress, wires
// out-of-process manifest cleanup on always(), release.yml forwards all five
// secrets using $/ self-repository syntax, GW_E2E_GITHUB_COLLAB_REPO has no
// default value, and pinned gh is provisioned from oracle-tools.json.
func TestRealGitHubWorkflowWiring(t *testing.T) {
	wantSecrets := []string{
		"GW_E2E_GITHUB_SSH_KEY",
		"GW_E2E_SIGNING_KEY",
		"GW_E2E_GITHUB_TOKEN",
		"GW_E2E_GITHUB_PAT",
		"GW_E2E_GITHUB_PAT_NOPROJECT",
	}

	rawRG, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "real-github.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rg struct {
		On struct {
			WorkflowCall struct {
				Secrets map[string]struct {
					Required bool `yaml:"required"`
				} `yaml:"secrets"`
			} `yaml:"workflow_call"`
		} `yaml:"on"`
		Concurrency *struct {
			Group            string `yaml:"group"`
			CancelInProgress any    `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs struct {
			RealGitHub struct {
				TimeoutMinutes int `yaml:"timeout-minutes"`
				Concurrency    struct {
					Group            string `yaml:"group"`
					CancelInProgress bool   `yaml:"cancel-in-progress"`
				} `yaml:"concurrency"`
				Steps []struct {
					Name           string            `yaml:"name"`
					If             string            `yaml:"if"`
					TimeoutMinutes int               `yaml:"timeout-minutes"`
					Uses           string            `yaml:"uses"`
					With           map[string]string `yaml:"with"`
					Env            map[string]string `yaml:"env"`
					Run            string            `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"real-github"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(rawRG, &rg); err != nil {
		t.Fatalf("parse real-github.yml: %v", err)
	}
	if rg.Concurrency != nil {
		t.Errorf("real-github.yml should not define top-level concurrency (found %+v); use single job-level serial group", *rg.Concurrency)
	}
	if got := rg.Jobs.RealGitHub.Concurrency; got.Group != "real-github-e2e-serial" || got.CancelInProgress {
		t.Errorf("real-github.yml jobs.real-github.concurrency = %+v, want {Group:real-github-e2e-serial CancelInProgress:false}", got)
	}
	for _, s := range wantSecrets {
		meta, ok := rg.On.WorkflowCall.Secrets[s]
		if !ok || !meta.Required {
			t.Errorf("real-github.yml workflow_call.secrets.%s: present=%v required=%v, want required=true", s, ok, meta.Required)
		}
	}

	provisionedGH := false
	checkedTestStep := false
	checkedCleanupStep := false
	checkedUploadStep := false
	var totalStepTimeouts, testStepTimeout, cleanupStepTimeout, uploadStepTimeout int
	var testManifestExpr string
	for _, step := range rg.Jobs.RealGitHub.Steps {
		if step.TimeoutMinutes <= 0 {
			t.Errorf("real-github.yml step %q must bound its own timeout-minutes", step.Name)
		}
		totalStepTimeouts += step.TimeoutMinutes
		if strings.Contains(step.Run, "provision-oracle-tools.py") && strings.Contains(step.Run, "--tool gh") {
			provisionedGH = true
		}
		if step.Env["GW_E2E_REAL_GITHUB"] == "1" {
			checkedTestStep = true
			testStepTimeout = step.TimeoutMinutes
			if testStepTimeout <= 0 {
				t.Error("real-github.yml test step must bound its own timeout-minutes")
			}
			for _, s := range wantSecrets {
				wantExpr := "${{ secrets." + s + " }}"
				if step.Env[s] != wantExpr {
					t.Errorf("real-github.yml test step env.%s = %q, want %q", s, step.Env[s], wantExpr)
				}
			}
			if got := step.Env["GW_E2E_GITHUB_COLLAB_REPO"]; got != "${{ vars.GW_E2E_GITHUB_COLLAB_REPO }}" {
				t.Errorf("real-github.yml env.GW_E2E_GITHUB_COLLAB_REPO = %q, want required variable with no default", got)
			}
			if !strings.HasSuffix(step.Env["GW_GH_ORACLE"], "/gw-oracle-tools/bin/gh") {
				t.Errorf("real-github.yml env.GW_GH_ORACLE = %q, want provisioned gh path", step.Env["GW_GH_ORACLE"])
			}
			testManifestExpr = step.Env["GW_E2E_CLEANUP_MANIFEST"]
			if !strings.Contains(testManifestExpr, "${{ github.run_id }}") || !strings.Contains(testManifestExpr, "${{ github.run_attempt }}") {
				t.Errorf("real-github.yml env.GW_E2E_CLEANUP_MANIFEST = %q, want per-run and per-attempt path", testManifestExpr)
			}
		}
		if strings.Contains(step.Run, "cleanup-real-github-e2e.py") {
			checkedCleanupStep = true
			cleanupStepTimeout = step.TimeoutMinutes
			if step.If != "always()" {
				t.Errorf("real-github.yml cleanup step if = %q, want always()", step.If)
			}
			if cleanupStepTimeout <= 0 {
				t.Error("real-github.yml cleanup step must bound timeout-minutes")
			}
			if strings.Contains(step.Run, "trap") {
				t.Error("real-github.yml cleanup step must not delete manifest on failure via EXIT trap")
			}
			if step.Env["GW_E2E_CLEANUP_MANIFEST"] != testManifestExpr {
				t.Errorf("real-github.yml cleanup step manifest = %q, want %q", step.Env["GW_E2E_CLEANUP_MANIFEST"], testManifestExpr)
			}
			for _, s := range []string{"GW_E2E_GITHUB_TOKEN", "GW_E2E_GITHUB_PAT", "GW_E2E_GITHUB_PAT_NOPROJECT"} {
				wantExpr := "${{ secrets." + s + " }}"
				if step.Env[s] != wantExpr {
					t.Errorf("real-github.yml cleanup step env.%s = %q, want %q", s, step.Env[s], wantExpr)
				}
			}
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			checkedUploadStep = true
			uploadStepTimeout = step.TimeoutMinutes
			if step.If != "always()" {
				t.Errorf("real-github.yml manifest upload step if = %q, want always()", step.If)
			}
			if step.With["path"] != testManifestExpr {
				t.Errorf("real-github.yml manifest upload path = %q, want %q", step.With["path"], testManifestExpr)
			}
			if step.With["if-no-files-found"] != "ignore" {
				t.Errorf("real-github.yml manifest upload if-no-files-found = %q, want ignore", step.With["if-no-files-found"])
			}
		}
	}
	if !provisionedGH {
		t.Error("real-github.yml does not provision pinned gh via scripts/provision-oracle-tools.py --tool gh")
	}
	if !checkedTestStep {
		t.Error("real-github.yml test step with GW_E2E_REAL_GITHUB=1 not found")
	}
	if !checkedCleanupStep {
		t.Error("real-github.yml if: always() cleanup step running scripts/cleanup-real-github-e2e.py not found")
	}
	if !checkedUploadStep {
		t.Error("real-github.yml if: always() manifest upload-artifact step not found")
	}
	// Every step is individually bounded and the sum of all step timeouts fits
	// inside the job timeout so slow setup can never exhaust the cleanup or
	// manifest-upload window.
	if cleanupStepTimeout <= 0 || uploadStepTimeout <= 0 {
		t.Errorf("real-github.yml cleanup(%d) and upload(%d) timeouts must both be positive", cleanupStepTimeout, uploadStepTimeout)
	}
	if rg.Jobs.RealGitHub.TimeoutMinutes < totalStepTimeouts {
		t.Errorf("real-github.yml job timeout-minutes (%d) is smaller than sum of all step timeouts (%d; test=%d cleanup=%d upload=%d)",
			rg.Jobs.RealGitHub.TimeoutMinutes, totalStepTimeouts, testStepTimeout, cleanupStepTimeout, uploadStepTimeout)
	}

	rawRel, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rel struct {
		Jobs struct {
			RealGitHub struct {
				Uses    string            `yaml:"uses"`
				Secrets map[string]string `yaml:"secrets"`
			} `yaml:"real-github"`
			OracleLatest struct {
				Uses string `yaml:"uses"`
			} `yaml:"oracle-latest"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(rawRel, &rel); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	if rel.Jobs.RealGitHub.Uses != "$/.github/workflows/real-github.yml" {
		t.Errorf("release.yml jobs.real-github.uses = %q, want $/.github/workflows/real-github.yml", rel.Jobs.RealGitHub.Uses)
	}
	if rel.Jobs.OracleLatest.Uses != "$/.github/workflows/oracle-latest.yml" {
		t.Errorf("release.yml jobs.oracle-latest.uses = %q, want $/.github/workflows/oracle-latest.yml", rel.Jobs.OracleLatest.Uses)
	}
	for _, s := range wantSecrets {
		wantExpr := "${{ secrets." + s + " }}"
		if rel.Jobs.RealGitHub.Secrets[s] != wantExpr {
			t.Errorf("release.yml jobs.real-github.secrets.%s = %q, want %q", s, rel.Jobs.RealGitHub.Secrets[s], wantExpr)
		}
	}
}

// TestIntegrationWorkflowBudget verifies that ci.yml's integration job bounds
// every step explicitly, fits the sum of all step timeouts inside the job
// timeout (reserving time for failure-log upload and container teardown), and
// gives the broad `-race -tags e2e` selector sufficient headroom above its
// ~10m+ local runtime with step timeout > `go test -timeout`.
func TestIntegrationWorkflowBudget(t *testing.T) {
	rawCI, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var ci struct {
		Jobs struct {
			Integration struct {
				TimeoutMinutes int `yaml:"timeout-minutes"`
				Steps          []struct {
					Name           string `yaml:"name"`
					If             string `yaml:"if"`
					TimeoutMinutes int    `yaml:"timeout-minutes"`
					Run            string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"integration"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(rawCI, &ci); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	job := ci.Jobs.Integration
	if job.TimeoutMinutes <= 0 {
		t.Fatalf("ci.yml jobs.integration.timeout-minutes = %d, want > 0", job.TimeoutMinutes)
	}
	timeoutFlagRe := regexp.MustCompile(`-timeout\s+(\S+)`)
	var totalStepTimeouts int
	foundBroadStep := false
	foundContainmentStep := false
	for _, step := range job.Steps {
		if step.TimeoutMinutes <= 0 {
			t.Errorf("ci.yml jobs.integration step %q must bound its own timeout-minutes", step.Name)
		}
		totalStepTimeouts += step.TimeoutMinutes
		if strings.Contains(step.Run, "go test") && strings.Contains(step.Run, "./e2e") {
			m := timeoutFlagRe.FindStringSubmatch(step.Run)
			if len(m) != 2 {
				t.Fatalf("ci.yml integration test step %q missing -timeout flag: %q", step.Name, step.Run)
			}
			goTimeout, err := time.ParseDuration(m[1])
			if err != nil {
				t.Fatalf("ci.yml integration test step -timeout %q: %v", m[1], err)
			}
			stepDur := time.Duration(step.TimeoutMinutes) * time.Minute
			if stepDur <= goTimeout {
				t.Errorf("ci.yml integration test step %q timeout-minutes (%v) must exceed go test -timeout (%v)", step.Name, stepDur, goTimeout)
			}
			if strings.Contains(step.Run, "TestGitProxyContainment") && strings.Contains(step.Run, "-run ") {
				foundContainmentStep = true
				if goTimeout < 3*time.Minute {
					t.Errorf("ci.yml containment go test -timeout = %v, want >= 3m", goTimeout)
				}
			} else {
				foundBroadStep = true
				if goTimeout < 15*time.Minute {
					t.Errorf("ci.yml integration go test -timeout = %v, want >= 15m headroom over ~10m broad selector", goTimeout)
				}
			}
		}
	}
	if !foundBroadStep {
		t.Fatal("ci.yml jobs.integration broad test step running ./e2e not found")
	}
	if !foundContainmentStep {
		t.Fatal("ci.yml jobs.integration containment test step running TestGitProxyContainment not found")
	}
	if job.TimeoutMinutes < totalStepTimeouts {
		t.Errorf("ci.yml jobs.integration.timeout-minutes (%d) is smaller than sum of step timeouts (%d)", job.TimeoutMinutes, totalStepTimeouts)
	}
}

// TestMacOSCIAndReleaseWiring checks that ci.yml runs unit and bx client tests
// on macos-latest with bounded steps, and that release.yml builds and attests
// both darwin amd64 and arm64 bx tarballs alongside the Linux assets.
func TestMacOSCIAndReleaseWiring(t *testing.T) {
	rawCI, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var ci struct {
		Jobs struct {
			MacOS struct {
				RunsOn         string `yaml:"runs-on"`
				TimeoutMinutes int    `yaml:"timeout-minutes"`
				Steps          []struct {
					Name           string `yaml:"name"`
					TimeoutMinutes int    `yaml:"timeout-minutes"`
					Run            string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"macos"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(rawCI, &ci); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	mac := ci.Jobs.MacOS
	if mac.RunsOn != "macos-latest" {
		t.Errorf("ci.yml jobs.macos.runs-on = %q, want macos-latest", mac.RunsOn)
	}
	var totalStepTimeouts int
	foundVet, foundTest := false, false
	for _, step := range mac.Steps {
		if step.TimeoutMinutes <= 0 {
			t.Errorf("ci.yml jobs.macos step %q must bound its own timeout-minutes", step.Name)
		}
		totalStepTimeouts += step.TimeoutMinutes
		if strings.Contains(step.Run, "go vet -tags=e2e ./...") {
			foundVet = true
		}
		if strings.Contains(step.Run, "go test -json -race") && strings.Contains(step.Run, "./...") {
			foundTest = true
			for _, want := range []string{
				"/private/tmp/bxci.",
				"export TMPDIR=",
				"unset GOTMPDIR",
				"scripts/check-test-json.py",
				"TestPlatformIsolatedOfflineHomeAndExecLimits",
				"TestWaitChildSingleOwnerPreservesExitAndRelaysStop/stops_on_SIGSTOP_then_exits_23",
				"TestExecKillSignalMatchesNativeTermination",
				"TestRunProcess/terminal_stop_and_resume",
				"TestAWSHelperSDKAndRun",
				"TestInheritedListenerRejectsNonListeningTCPSocket",
			} {
				if !strings.Contains(step.Run, want) {
					t.Errorf("ci.yml jobs.macos test step missing %q", want)
				}
			}
			if strings.Contains(step.Run, "export GOTMPDIR=") {
				t.Errorf("ci.yml jobs.macos test step must not export GOTMPDIR (would bypass wsguard TMPDIR containment)")
			}
		}
	}
	if !foundVet {
		t.Error("ci.yml jobs.macos missing `go vet -tags=e2e ./...` step")
	}
	if !foundTest {
		t.Error("ci.yml jobs.macos missing `go test -json -race ... ./...` step")
	}
	if mac.TimeoutMinutes < totalStepTimeouts {
		t.Errorf("ci.yml jobs.macos.timeout-minutes (%d) < sum of step timeouts (%d)", mac.TimeoutMinutes, totalStepTimeouts)
	}

	// Unit-test scripts/check-test-json.py against synthetic go test -json streams.
	script := filepath.Join("..", "scripts", "check-test-json.py")
	runCheck := func(t *testing.T, content string, specs ...string) (int, string) {
		t.Helper()
		logPath := filepath.Join(t.TempDir(), "test.json")
		if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{script, logPath}, specs...)
		cmd := exec.CommandContext(t.Context(), "python3", args...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), string(out)
		}
		t.Fatalf("run check-test-json.py: %v", err)
		return -1, ""
	}
	t.Run("check-test-json/passes_when_required_pass", func(t *testing.T) {
		stream := "{\"Action\":\"pass\",\"Package\":\"p/a\",\"Test\":\"TestOne\"}\n{\"Action\":\"pass\",\"Package\":\"p/a\"}\n"
		if code, out := runCheck(t, stream, "p/a:TestOne"); code != 0 {
			t.Fatalf("want exit 0, got %d: %s", code, out)
		}
	})
	t.Run("check-test-json/fails_when_filtered_empty", func(t *testing.T) {
		stream := "{\"Action\":\"pass\",\"Package\":\"p/a\"}\n"
		if code, out := runCheck(t, stream, "p/a:TestOne"); code == 0 || !strings.Contains(out, "MISSING pass event") {
			t.Fatalf("want nonzero missing error, got %d: %s", code, out)
		}
	})
	t.Run("check-test-json/fails_when_required_skipped", func(t *testing.T) {
		stream := "{\"Action\":\"skip\",\"Package\":\"p/a\",\"Test\":\"TestOne\"}\n{\"Action\":\"pass\",\"Package\":\"p/a\"}\n"
		if code, out := runCheck(t, stream, "p/a:TestOne"); code == 0 || !strings.Contains(out, "SKIPPED required test") {
			t.Fatalf("want nonzero skipped error, got %d: %s", code, out)
		}
	})
	t.Run("check-test-json/fails_when_other_test_failed", func(t *testing.T) {
		stream := "{\"Action\":\"pass\",\"Package\":\"p/a\",\"Test\":\"TestOne\"}\n{\"Action\":\"fail\",\"Package\":\"p/a\",\"Test\":\"TestOther\"}\n{\"Action\":\"fail\",\"Package\":\"p/a\"}\n"
		if code, out := runCheck(t, stream, "p/a:TestOne"); code == 0 || !strings.Contains(out, "reported failures") {
			t.Fatalf("want nonzero failure error, got %d: %s", code, out)
		}
	})
	t.Run("check-test-json/echoes_build_output_on_build_fail", func(t *testing.T) {
		stream := strings.Join([]string{
			`{"Action":"build-output","ImportPath":"p/broken","Output":"# p/broken\n"}`,
			`{"Action":"build-output","ImportPath":"p/broken","Output":"broken.go:12:5: undefined: nope\n"}`,
			`{"Action":"build-fail","ImportPath":"p/broken"}`,
			`{"Action":"fail","Package":"p/broken","FailedBuild":"p/broken"}`,
			"",
		}, "\n")
		code, out := runCheck(t, stream, "p/a:TestOne")
		if code == 0 || !strings.Contains(out, "broken.go:12:5: undefined: nope") || !strings.Contains(out, "reported failures") {
			t.Fatalf("want nonzero exit echoing compiler diagnostic, got %d: %s", code, out)
		}
	})

	rawRel, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	relText := string(rawRel)
	for _, want := range []string{
		"--os darwin",
		"bx_${{ github.ref_name }}_darwin_amd64.tar.gz",
		"bx_${{ github.ref_name }}_darwin_arm64.tar.gz",
	} {
		if !strings.Contains(relText, want) {
			t.Errorf("release.yml missing %q", want)
		}
	}
}
