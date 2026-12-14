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
    printf '%s\n' "${GH_RELEASES:-[]}"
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
	if calls := run(release, later, "", false); calls != "" {
		t.Errorf("later push tried to retry the earlier release:\n%s", calls)
	}
	if calls := run(base, release, "", false); strings.Contains(calls, "/git/refs") || !strings.Contains(calls, "--ref "+tag) {
		t.Errorf("retry should dispatch the same tag without creating it:\n%s", calls)
	}

	git("tag", "-f", "-m", tag, tag, later)
	if calls := run(base, release, "", true); calls != "" {
		t.Errorf("tag on a different commit reached GitHub:\n%s", calls)
	}
}

func releaseStep(t *testing.T, job, name string) string {
	t.Helper()
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string
				Run  string
			}
		}
	}
	if err := yaml.Unmarshal([]byte(readText(t, "../../../.github/workflows/release.yml")), &workflow); err != nil {
		t.Fatal(err)
	}
	for _, step := range workflow.Jobs[job].Steps {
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
		{`[{"tag_name":"v0.3.2","draft":false}]`, "published=false\n"},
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
	checksums := releaseStep(t, "publish", "Upload checksums")
	bundle := releaseStep(t, "publish", "Upload Sigstore bundle")
	trace := mockReleaseCLI(t)
	t.Chdir("../../..")

	const tag = "v0.4.0"
	bundleName := "agent-oidc-gateway_" + tag + ".sigstore.json"
	assets := t.TempDir()
	t.Setenv("GH_ASSETS", assets)
	t.Setenv("TAG", tag)
	for _, arch := range []string{"amd64", "arm64"} {
		writeFile(t, filepath.Join(assets, "agent-oidc-gateway_"+tag+"_linux_"+arch), arch)
		writeFile(t, filepath.Join(assets, "gw_"+tag+"_linux_"+arch+".tar.gz"), arch)
	}

	for _, attempt := range []string{"first run", "retry after uploading bundle"} {
		t.Run(attempt, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("RUNNER_TEMP", tmp)
			sourceBundle := filepath.Join(tmp, "attestation.json")
			writeFile(t, sourceBundle, attempt)
			t.Setenv("BUNDLE_PATH", sourceBundle)
			runReleaseStep(t, checksums)
			runReleaseStep(t, bundle)
			if got := readText(t, filepath.Join(assets, bundleName)); got != attempt {
				t.Errorf("uploaded bundle = %q, want %q; calls:\n%s", got, attempt, readText(t, trace))
			}
		})
	}
}
