package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const fakeReleaseCLI = `#!/bin/bash
set -euo pipefail

printf '%s\n' "$*" >>"$GH_TRACE"
case "$1/$2" in
  api/--paginate)
    printf '%s\n' "${GH_RELEASES-[]}"
    [[ "${GH_FAIL:-}" != release-list ]]
    ;;
  api/repos/*/git/tags)
    [[ "${GH_FAIL:-}" != tag ]]
    echo tag-object
    ;;
  api/repos/*/git/refs|release/list|run/list|workflow/run|release/create|release/edit)
    if [[ "$1/$2" == run/list ]]; then echo 0; fi
    if [[ "$1/$2" == workflow/run ]]; then [[ "${GH_FAIL:-}" != dispatch ]]; fi
    ;;
  release/download)
    shift 3
    dir=.
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --dir) dir="$2"; shift ;;
        -p) cp "$GH_ASSETS/$2" "$dir"; shift ;;
        --repo) shift ;;
      esac
      shift
    done
    ;;
  release/upload)
    shift 3
    clobber=false
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --repo) shift ;;
        --clobber) clobber=true ;;
        *)
          asset="$GH_ASSETS/${1##*/}"
          if [[ -e "$asset" && "$clobber" != true ]]; then
            echo "duplicate asset: $asset" >&2
            exit 1
          fi
          cp "$1" "$asset"
          ;;
      esac
      shift
    done
    ;;
  *) exit 2 ;;
esac
`

func mockReleaseCLI(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	fake := filepath.Join(tmp, "gh")
	if err := os.WriteFile(fake, []byte(fakeReleaseCLI), 0o700); err != nil {
		t.Fatal(err)
	}
	trace := filepath.Join(tmp, "calls")
	writeFile(t, trace, "")
	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GH_TRACE", trace)
	t.Setenv("GITHUB_REPOSITORY", "example/gateway")
	t.Setenv("GH_TOKEN", "test-token")
	t.Setenv("GH_FAIL", "")
	t.Setenv("GH_RELEASES", "[]")
	return trace
}

func readText(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func linkReleaseScripts(t *testing.T, root string) {
	t.Helper()
	for _, name := range []string{"scripts", "internal", "go.mod", "go.sum"} {
		if err := os.Symlink(filepath.Join(root, name), name); err != nil {
			t.Fatal(err)
		}
	}
}

func localMainRemote(t *testing.T, git func(...string) string) {
	t.Helper()
	remote := t.TempDir()
	git("init", "--bare", "-q", remote)
	git("remote", "add", "origin", remote)
	git("push", "-q", "origin", "main")
}

func TestTagReleaseDryRun(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	git := gitRepo(t)
	linkReleaseScripts(t, root)
	trace := mockReleaseCLI(t)

	const tag = "v0.4.0"
	base := git("rev-parse", "HEAD")
	writeFile(t, "release-notes/"+tag+".md", "release notes\n")
	git("add", "release-notes")
	git("commit", "-qm", "release")
	release := git("rev-parse", "HEAD")
	git("commit", "--allow-empty", "-qm", "later change")
	later := git("rev-parse", "HEAD")
	const newer = "v0.5.0"
	writeFile(t, "release-notes/"+newer+".md", "a newer release\n")
	git("add", "release-notes")
	git("commit", "-qm", "newer release")
	nextRelease := git("rev-parse", "HEAD")
	localMainRemote(t, git)
	t.Setenv("PUSH_FORCED", "false")

	run := func(before, after, simulatedFailure string, wantFailure bool) string {
		t.Helper()
		git("checkout", "-q", "--detach", after)
		writeFile(t, trace, "")
		t.Setenv("BEFORE_SHA", before)
		t.Setenv("GITHUB_SHA", after)
		t.Setenv("GH_FAIL", simulatedFailure)
		out, err := exec.CommandContext(t.Context(), "bash", "./scripts/tag-release.sh").CombinedOutput()
		if (err != nil) != wantFailure {
			t.Errorf("push %s..%s with failure %q: %v\n%s", before, after, simulatedFailure, err, out)
		}
		return readText(t, trace)
	}

	if calls := run(base, release, "tag", true); !strings.Contains(calls, "object="+release+" ") || strings.Contains(calls, "workflow run ") {
		t.Fatalf("failure before tagging: %s", calls)
	}
	if calls := run(release, later, "", false); calls != "" {
		t.Errorf("later push tried to release the earlier commit:\n%s", calls)
	}
	if calls := run(later, nextRelease, "", false); !strings.Contains(calls, "object="+nextRelease+" ") || !strings.Contains(calls, "--ref "+newer) {
		t.Errorf("a second release must use its own push even while the first is pending:\n%s", calls)
	}
	git("tag", "-a", "-m", newer, newer, nextRelease)
	if calls := run(base, release, "dispatch", true); !strings.Contains(calls, "object="+release+" ") || !strings.Contains(calls, "workflow run ") {
		t.Fatalf("failure after tagging: %s", calls)
	}

	git("tag", "-a", "-m", tag, tag, release)
	git("push", "-q", "origin", "refs/tags/"+tag)
	if calls := run(release, later, "", false); calls != "" {
		t.Errorf("later push tried to retry the earlier release:\n%s", calls)
	}
	if calls := run(base, release, "", false); strings.Contains(calls, "/git/refs") ||
		!strings.Contains(calls, "--ref "+tag+" -f expected_sha="+release) {
		t.Errorf("retry should dispatch the same tag without creating it:\n%s", calls)
	}

	// A lightweight remote tag advertises the commit directly.
	git("push", "-q", "--force", "origin", release+":refs/tags/"+tag)
	if calls := run(base, release, "", false); strings.Contains(calls, "/git/refs") ||
		!strings.Contains(calls, "--ref "+tag+" -f expected_sha="+release) {
		t.Errorf("retry should accept a lightweight tag at the expected commit:\n%s", calls)
	}

	// Change the remote tag without touching the event checkout's tag.
	git("tag", "-a", "-m", "remote tag move", "moved", later)
	git("push", "-q", "--force", "origin", "refs/tags/moved:refs/tags/"+tag)
	if got := git("rev-parse", "refs/tags/"+tag+"^{commit}"); got != release {
		t.Fatalf("the checkout tag should still point to the release: %s", got)
	}
	if calls := run(base, release, "", true); calls != "" {
		t.Errorf("tag on a different commit reached GitHub:\n%s", calls)
	}
}

func TestTagReleaseDryRunRequiresRemoteTagForExistingRelease(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	git := gitRepo(t)
	linkReleaseScripts(t, root)
	trace := mockReleaseCLI(t)

	const tag = "v0.4.0"
	before := git("rev-parse", "HEAD")
	writeFile(t, "release-notes/"+tag+".md", "notes\n")
	git("add", "release-notes")
	git("commit", "-qm", "release")
	head := git("rev-parse", "HEAD")
	localMainRemote(t, git)
	ref := "refs/tags/" + tag
	git("tag", "-a", "-m", tag, tag, head)
	git("push", "-q", "origin", ref)
	git("push", "-q", "origin", ":"+ref)
	if got := git("rev-parse", ref+"^{commit}"); got != head {
		t.Fatalf("local tag points to %s, want %s", got, head)
	}

	t.Setenv("BEFORE_SHA", before)
	t.Setenv("GITHUB_SHA", head)
	t.Setenv("PUSH_FORCED", "false")
	for _, tc := range []struct {
		name, releases string
		missing        bool
	}{
		{"draft with missing remote tag", `[{"tag_name":"v0.4.0","draft":true}]`, true},
		{"published with missing remote tag", `[{"tag_name":"v0.4.0","draft":false}]`, true},
		{"published with matching remote tag", `[{"tag_name":"v0.4.0","draft":false}]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.missing {
				git("push", "-q", "origin", ref)
			}
			t.Setenv("GH_RELEASES", tc.releases)
			writeFile(t, trace, "")
			out, err := exec.CommandContext(t.Context(), "bash", "./scripts/tag-release.sh").CombinedOutput()
			if tc.missing {
				if err == nil || !strings.Contains(string(out), "remote tag is missing") ||
					!strings.Contains(string(out), "Verify and restore the original tag") {
					t.Errorf("expected actionable missing-tag failure, got %v\n%s", err, out)
				}
			} else if err != nil || !strings.Contains(string(out), "Release "+tag+" is published.") {
				t.Errorf("expected a no-op for a published release with a matching tag, got %v\n%s", err, out)
			}
			if calls := readText(t, trace); calls != "api --paginate repos/example/gateway/releases?per_page=100\n" {
				t.Errorf("expected one status read and no mutation, got:\n%s", calls)
			}
		})
	}
}

func TestTagReleaseDryRunRejectsRewrittenMain(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	git := gitRepo(t)
	linkReleaseScripts(t, root)
	trace := mockReleaseCLI(t)
	base := git("rev-parse", "HEAD")
	writeFile(t, "release-notes/v0.6.0.md", "original notes\n")
	git("add", "release-notes")
	git("commit", "-qm", "discarded release")
	discarded := git("rev-parse", "HEAD")
	localMainRemote(t, git)

	git("checkout", "-q", "-b", "replacement", base)
	writeFile(t, "release-notes/v0.6.0.md", "replacement notes\n")
	git("add", "release-notes")
	git("commit", "-qm", "replacement release")
	replacement := git("rev-parse", "HEAD")
	git("push", "-q", "--force", "origin", replacement+":refs/heads/main")
	// Actions checkout can set origin/main to the event's SHA.
	git("update-ref", "refs/remotes/origin/main", discarded)

	for _, tc := range []struct {
		name, before, after, forced, want string
	}{
		{"original push retry", base, discarded, "false", "is no longer on main"},
		{"forced replacement", discarded, replacement, "true", "requires a fast-forward push"},
		{"non-fast-forward without forced flag", discarded, replacement, "false", "requires a fast-forward push"},
		{"unavailable before SHA", strings.Repeat("a", 40), replacement, "false", "requires a fast-forward push"},
		{"branch creation", strings.Repeat("0", 40), replacement, "false", "requires an existing main branch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			git("checkout", "-q", "--detach", tc.after)
			t.Setenv("BEFORE_SHA", tc.before)
			t.Setenv("GITHUB_SHA", tc.after)
			t.Setenv("PUSH_FORCED", tc.forced)
			writeFile(t, trace, "")
			out, err := exec.CommandContext(t.Context(), "bash", "./scripts/tag-release.sh").CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) || !strings.Contains(string(out), "release PR") {
				t.Errorf("expected actionable history error %q, got %v\n%s", tc.want, err, out)
			}
			if calls := readText(t, trace); calls != "" {
				t.Errorf("rejected push reached GitHub:\n%s", calls)
			}
		})
	}
}

type releaseWorkflowStep struct {
	Env  map[string]string
	Name string
	If   string
	Run  string
}

func releaseJobSteps(t *testing.T, job string) []releaseWorkflowStep {
	t.Helper()
	var workflow struct {
		Jobs map[string]struct {
			Steps []releaseWorkflowStep
		}
	}
	if err := yaml.Unmarshal([]byte(readText(t, "../../../.github/workflows/release.yml")), &workflow); err != nil {
		t.Fatal(err)
	}
	return workflow.Jobs[job].Steps
}

func releaseStep(t *testing.T, job, name string) string {
	t.Helper()
	for _, step := range releaseJobSteps(t, job) {
		if step.Name == name && step.Run != "" {
			return step.Run
		}
	}
	t.Fatalf("missing release workflow step %s/%s", job, name)
	return ""
}

func runReleaseStep(t *testing.T, script string) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("release step failed: %v\n%s", err, out)
	}
}

func TestDraftReleasePrerelease(t *testing.T) {
	script := releaseStep(t, "create", "Validate tag and create draft release")
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for tag, wantPrerelease := range map[string]bool{"v0.4.0-rc.1": true, "v0.4.0": false, "v0.4.0+build-metadata": false} {
		t.Run(tag, func(t *testing.T) {
			t.Chdir(t.TempDir())
			linkReleaseScripts(t, root)
			trace := mockReleaseCLI(t)
			t.Setenv("TAG", tag)
			writeFile(t, "release-notes/"+tag+".md", "notes\n")
			runReleaseStep(t, script)
			calls := readText(t, trace)
			prerelease := strings.Contains(calls, "--prerelease=true")
			if !strings.Contains(calls, "release create "+tag+" ") || prerelease != wantPrerelease {
				t.Errorf("prerelease flag should be %t for %s:\n%s", wantPrerelease, tag, calls)
			}
		})
	}
}

func TestDispatchChecksTagCommit(t *testing.T) {
	steps := releaseJobSteps(t, "check-release")
	step := steps[0]
	if step.Name != "Check dispatched release commit" ||
		step.If != "github.event_name == 'workflow_dispatch'" ||
		step.Env["EXPECTED_SHA"] != "${{ inputs.expected_sha }}" {
		t.Fatalf("dispatch commit must be checked before checkout, with manual tag pushes skipping the check, got %+v", step)
	}

	const expected = "0123456789abcdef0123456789abcdef01234567"
	t.Setenv("GITHUB_SHA", expected)
	t.Setenv("EXPECTED_SHA", expected)
	runReleaseStep(t, step.Run)
	for _, input := range []string{"", strings.Repeat("a", 40)} {
		t.Setenv("EXPECTED_SHA", input)
		out, err := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", step.Run).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "does not match the expected release commit") {
			t.Errorf("input %q: expected dispatch rejection, got %v\n%s", input, err, out)
		}
	}
}

func TestPublishedReleaseCheck(t *testing.T) {
	script := releaseStep(t, "check-release", "Check whether the release is published")
	mockReleaseCLI(t)
	t.Chdir("../../..")

	t.Setenv("TAG", "v0.4.0")
	for _, tc := range []struct {
		releases string
		want     string
	}{
		{`[{"tag_name":"v0.4.0","draft":false}]`, "published=true\n"},
		{`[{"tag_name":"v0.4.0","draft":true}]`, "published=false\n"},
		{`[{"tag_name":"snapshot/β","draft":false},{"tag_name":"v0.4.0","draft":false}]`, "published=true\n"},
		{`[{"tag_name":"v0.3.2","draft":false}]`, "published=false\n"},
		{`[]`, "published=false\n"},
		{`[{"tag_name":"v0.3.2","draft":false}]` + "\n" + `[{"tag_name":"v0.4.0","draft":false}]`, "published=true\n"},
	} {
		t.Setenv("GH_RELEASES", tc.releases)
		output := filepath.Join(t.TempDir(), "output")
		t.Setenv("GITHUB_OUTPUT", output)
		runReleaseStep(t, script)
		if got := readText(t, output); got != tc.want {
			t.Errorf("release state %s: output %q, want %q", tc.releases, got, tc.want)
		}
	}
}

func TestRetryAfterBundleUpload(t *testing.T) {
	guard := releaseStep(t, "publish", "Check for a draft release")
	checksums := releaseStep(t, "publish", "Upload checksums")
	bundle := releaseStep(t, "publish", "Upload Sigstore bundle")
	trace := mockReleaseCLI(t)
	t.Chdir("../../..")

	const tag = "v0.4.0"
	bundleName := "bastion_" + tag + ".sigstore.json"
	assets := t.TempDir()
	t.Setenv("GH_ASSETS", assets)
	t.Setenv("TAG", tag)
	t.Setenv("GH_RELEASES", `[{"tag_name":"v0.4.0","draft":true}]`)
	for _, arch := range []string{"amd64", "arm64"} {
		writeFile(t, filepath.Join(assets, "bastion_"+tag+"_linux_"+arch), arch)
		writeFile(t, filepath.Join(assets, "bx_"+tag+"_linux_"+arch+".tar.gz"), arch)
		writeFile(t, filepath.Join(assets, "bx_"+tag+"_darwin_"+arch+".tar.gz"), arch)
	}

	for _, attempt := range []string{"first run", "retry after uploading bundle"} {
		t.Run(attempt, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("RUNNER_TEMP", tmp)
			sourceBundle := filepath.Join(tmp, "attestation.json")
			writeFile(t, sourceBundle, attempt)
			t.Setenv("BUNDLE_PATH", sourceBundle)
			output := filepath.Join(tmp, "output")
			t.Setenv("GITHUB_OUTPUT", output)
			runReleaseStep(t, guard)
			if got := readText(t, output); got != "draft=true\n" {
				t.Fatalf("release output = %q, want draft=true", got)
			}
			runReleaseStep(t, checksums)
			runReleaseStep(t, bundle)
			if got := readText(t, filepath.Join(assets, bundleName)); got != attempt {
				t.Errorf("uploaded bundle = %q, want %q; calls:\n%s", got, attempt, readText(t, trace))
			}
		})
	}
}

func TestPartialReleaseRerunsReadLiveState(t *testing.T) {
	for _, tc := range []struct {
		name, job string
	}{
		{"rerun failed publish job", "publish"},
		{"rerun single build job", "build"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := releaseJobSteps(t, tc.job)
			trace := mockReleaseCLI(t)
			t.Chdir("../../..")
			const tag = "v0.4.0"
			t.Setenv("TAG", tag)
			runner := t.TempDir()
			t.Setenv("RUNNER_TEMP", runner)
			assets := t.TempDir()
			t.Setenv("GH_ASSETS", assets)
			t.Setenv("BUNDLE_PATH", filepath.Join(runner, "bundle.json"))
			writeFile(t, os.Getenv("BUNDLE_PATH"), "unpublished attempt")
			writeFile(t, filepath.Join(runner, "dist", "bx_"+tag+"_linux_amd64.tar.gz"), "unpublished binary")
			for _, arch := range []string{"amd64", "arm64"} {
				writeFile(t, filepath.Join(assets, "bastion_"+tag+"_linux_"+arch), arch)
				writeFile(t, filepath.Join(assets, "bx_"+tag+"_linux_"+arch+".tar.gz"), arch)
				writeFile(t, filepath.Join(assets, "bx_"+tag+"_darwin_"+arch+".tar.gz"), arch)
			}
			for _, status := range []struct {
				name, response string
				wantFailure    bool
			}{
				{"published by another run", `[{"tag_name":"v0.4.0","draft":false}]`, false},
				{"missing release", `[]`, true},
				{"multiple matches", `[{"tag_name":"v0.4.0","draft":true},{"tag_name":"v0.4.0","draft":false}]`, true},
				{"malformed draft status", `[{"tag_name":"v0.4.0","draft":null}]`, true},
			} {
				t.Run(status.name, func(t *testing.T) {
					t.Setenv("GH_RELEASES", status.response)
					writeFile(t, trace, "")
					output := filepath.Join(t.TempDir(), "output")
					writeFile(t, output, "")
					t.Setenv("GITHUB_OUTPUT", output)
					// Partial reruns start inside this job even when earlier
					// jobs returned outputs from a previous attempt.
					var failure error
					for _, step := range steps {
						if step.If != "" {
							if step.If != "steps.release.outputs.draft == 'true'" {
								t.Fatalf("unexpected step condition: %s", step.If)
							}
							if readText(t, output) != "draft=true\n" {
								continue
							}
						}
						if step.Run == "" || step.Name == "Build and verify static release binaries" {
							continue
						}
						out, err := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", step.Run).CombinedOutput()
						if err != nil {
							t.Logf("%s: %v\n%s", step.Name, err, out)
							failure = err
							break
						}
					}
					if (failure != nil) != status.wantFailure {
						t.Errorf("workflow job failed = %t, want %t", failure != nil, status.wantFailure)
					}
					calls := readText(t, trace)
					if !strings.HasPrefix(calls, "api --paginate ") || strings.Count(calls, "\n") != 1 {
						t.Errorf("expected only a fresh release state read, got:\n%s", calls)
					}
				})
			}
		})
	}
}

func TestMalformedReleaseStatusStopsAllCallers(t *testing.T) {
	callers := []struct {
		name, script string
	}{
		{"entry", releaseStep(t, "check-release", "Check whether the release is published")},
		{"create", releaseStep(t, "create", "Validate tag and create draft release")},
		{"build", releaseStep(t, "build", "Check for a draft release")},
		{"publish", releaseStep(t, "publish", "Check for a draft release")},
		{"tag-release", "./scripts/tag-release.sh"},
	}

	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	git := gitRepo(t)
	linkReleaseScripts(t, root)
	trace := mockReleaseCLI(t)
	const tag = "v0.4.0"
	before := git("rev-parse", "HEAD")
	writeFile(t, "release-notes/"+tag+".md", "notes\n")
	git("add", "release-notes")
	git("commit", "-qm", "release")
	t.Setenv("GITHUB_SHA", git("rev-parse", "HEAD"))
	t.Setenv("BEFORE_SHA", before)
	t.Setenv("PUSH_FORCED", "false")
	t.Setenv("TAG", tag)
	localMainRemote(t, git)

	const matching = `{"tag_name":"v0.4.0","draft":true}`
	for _, tc := range []struct {
		name, response, failure string
	}{
		{"no output", "", ""},
		{"empty object", `{}`, ""},
		{"JSON null", `null`, ""},
		{"JSON string", `"releases"`, ""},
		{"JSON number", `1`, ""},
		{"object containing draft", `{"result":` + matching + `}`, ""},
		{"null record", `[` + matching + `,null]`, ""},
		{"untagged record", `[` + matching + `,{"draft":true}]`, ""},
		{"blank tag name", `[{"tag_name":"","draft":true}]`, ""},
		{"padded tag name beside draft", `[` + matching + `,{"tag_name":" v0.4.0 ","draft":false}]`, ""},
		{"whitespace tag name beside draft", `[` + matching + `,{"tag_name":"   ","draft":false}]`, ""},
		{"embedded whitespace beside draft", `[` + matching + `,{"tag_name":"nightly\tbuild","draft":false}]`, ""},
		{"Unicode whitespace beside draft", `[` + matching + `,{"tag_name":"nightly\u00a0build","draft":false}]`, ""},
		{"control character beside draft", `[` + matching + `,{"tag_name":"nightly\u007fbuild","draft":false}]`, ""},
		{"numeric tag name", `[{"tag_name":123,"draft":true}]`, ""},
		{"missing draft status", `[{"tag_name":"v0.4.0"}]`, ""},
		{"null draft status", `[{"tag_name":"v0.4.0","draft":null}]`, ""},
		{"numeric draft status", `[{"tag_name":"v0.4.0","draft":1}]`, ""},
		{"string draft status", `[{"tag_name":"v0.4.0","draft":"true"}]`, ""},
		{"duplicate draft", `[` + matching + `,` + matching + `]`, ""},
		{"conflicting statuses", `[` + matching + `,{"tag_name":"v0.4.0","draft":false}]`, ""},
		{"later malformed page", "[ " + matching + " ]\n{}", ""},
		{"invalid JSON", `[`, ""},
		{"CLI fails after valid page", `[` + matching + `]`, "release-list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GH_RELEASES", tc.response)
			t.Setenv("GH_FAIL", tc.failure)
			for _, caller := range callers {
				t.Run(caller.name, func(t *testing.T) {
					output := filepath.Join(t.TempDir(), "output")
					writeFile(t, output, "")
					t.Setenv("GITHUB_OUTPUT", output)
					writeFile(t, trace, "")
					out, err := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", caller.script).CombinedOutput()
					if err == nil {
						t.Errorf("malformed response was accepted: %s", out)
					}
					calls := readText(t, trace)
					if !strings.HasPrefix(calls, "api --paginate ") || strings.Count(calls, "\n") != 1 || readText(t, output) != "" {
						t.Errorf("malformed response allowed another call or output:\n%s", calls)
					}
				})
			}
		})
	}
}
