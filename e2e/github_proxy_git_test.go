//go:build e2e

package e2e_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testNativeGitLookup(t *testing.T, env []string, gw, gh string) {
	t.Helper()
	t.Run("Git lookup", func(t *testing.T) {
		root := t.TempDir()
		path := func(rel string) string { return filepath.Join(root, rel) }
		link := func(target, name string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, name); err != nil {
				t.Fatal(err)
			}
		}
		write := func(name, script string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		for _, dir := range []string{"sdk/versions/v1/share", "tmpdir"} {
			if err := os.MkdirAll(path(dir), 0700); err != nil {
				t.Fatal(err)
			}
		}
		link(gw, path("wrappers/git"))
		link(gw, path("other-wrappers/git"))
		link(gh, path("preferred/gh"))
		link("versions/v1/share", path("sdk/active"))
		link("../versions/v1/share", path("sdk/no-decoy/link"))
		const noBootstrap = `if [ "${GW_CLIENT_TOKEN+x}${GW_CLIENT_TOKEN_FILE+x}${GATEWAY_MCP_TOKEN+x}" ]; then
    echo 'bootstrap environment reached native tool' >&2
    exit 1
fi`
		write(path("sdk/versions/v1/bin/git"), noBootstrap+"\necho sdk-git")
		write(path("sdk/bin/git"), "echo other-git")
		write(path("tools/git"), "echo root-git")
		write(path("sub/tools/git"), "echo project-git")
		write(path("sub/project-tools/git"), "echo sub-only-git")
		write(path("preferred/fixture-formatter"), "echo caller-formatter")
		write(path("sdk/versions/v1/bin/fixture-formatter"), "echo sdk-formatter")
		write(path("data/gh/extensions/gh-fixture-lookup/gh-fixture-lookup"), noBootstrap+`
if [ -n "$FIXTURE_GIT_SUBDIR" ]; then cd "$FIXTURE_GIT_SUBDIR" || exit; fi
printf 'path=%s\n' "$PATH"
printf 'selected=%s\n' "$(command -v git)"
git --version
status=$?
fixture-formatter
exit "$status"`)

		for _, tc := range []struct {
			name, lookup, subdir, tmpDir, selected, version string
			code                                            int
		}{
			{name: "native first", lookup: path("sdk/versions/v1/bin") + ":" + path("wrappers"), selected: path("sdk/versions/v1/bin/git"), version: "sdk-git"},
			{name: "wrapper first", lookup: path("wrappers") + ":" + path("sdk/versions/v1/bin"), selected: path("wrappers/git"), version: "sdk-git"},
			{name: "absolute symlink then parent", lookup: path("wrappers") + ":" + path("sdk") + "/active/../bin", selected: path("wrappers/git"), version: "sdk-git"},
			{name: "relative symlink then parent", lookup: path("wrappers") + ":sdk/active/../bin", selected: path("wrappers/git"), version: "sdk-git"},
			{name: "symlink then parent without decoy", lookup: path("wrappers") + ":sdk/no-decoy/link/../bin", selected: path("wrappers/git"), version: "sdk-git"},
			{name: "relative PATH after cd", lookup: path("wrappers") + ":tools", subdir: "sub", selected: path("wrappers/git"), version: "project-git"},
			{name: "relative PATH only after cd", lookup: path("wrappers") + ":project-tools", subdir: "sub", selected: path("wrappers/git"), version: "sub-only-git"},
			{name: "relative TMPDIR after cd", lookup: path("wrappers") + ":" + path("sdk/versions/v1/bin"), subdir: "sub", tmpDir: "tmpdir", selected: path("wrappers/git"), version: "sdk-git"},
			{name: "one wrapper only", lookup: path("wrappers"), selected: path("wrappers/git"), code: 127},
			{name: "two wrappers only", lookup: path("wrappers") + ":" + path("other-wrappers"), selected: path("wrappers/git"), code: 127},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmpDir := tc.tmpDir
				if tmpDir == "" {
					tmpDir = path("tmpdir")
				}
				// The native reference sees the same PATH, including the
				// caller's git -> gw links. The comparison needs no gateway grant.
				pathEnv := path("preferred") + ":" + tc.lookup
				childEnv := append(append([]string(nil), env...),
					"PATH="+pathEnv,
					"TMPDIR="+tmpDir, "XDG_DATA_HOME="+path("data"),
					"GW_CEILING_DIRECTORIES="+root, "FIXTURE_GIT_SUBDIR="+tc.subdir,
					"GH_TOKEN=offline-fixture", "GH_NO_UPDATE_NOTIFIER=1", "GH_NO_EXTENSION_UPDATE_NOTIFIER=1",
				)
				want := runCommand(t, root, childEnv, gh, "fixture-lookup")
				out := "path=" + pathEnv + "\nselected=" + tc.selected + "\n"
				if tc.version != "" {
					out += tc.version + "\n"
				}
				out += "caller-formatter\n"
				if want.code != tc.code || want.out != out {
					t.Fatalf("native fixture: got %+v, want exit %d and %q", want, tc.code, out)
				}
				wrappedEnv := append(append([]string(nil), childEnv...),
					"GW_CLIENT_TOKEN=fixture", "GW_CLIENT_TOKEN_FILE=/unused", "GATEWAY_MCP_TOKEN=fixture")
				if got := runCommand(t, root, wrappedEnv, gw, "run", "gh", "fixture-lookup"); got != want {
					t.Errorf("wrapped gh: got %+v, want %+v", got, want)
				}
			})
		}
		t.Run("forged marker preserves bootstrap scrubbing", func(t *testing.T) {
			marked := append(append([]string(nil), env...),
				"PATH="+path("wrappers")+":"+path("sdk/versions/v1/bin"),
				"GW_INTERNAL_NATIVE_GH_GIT=1", "GW_CLIENT_TOKEN=fixture",
				"GW_CLIENT_TOKEN_FILE=/unused", "GATEWAY_MCP_TOKEN=fixture")
			if got := runCommand(t, root, marked, path("wrappers/git"), "--version"); got.code != 0 || got.out != "sdk-git\n" {
				t.Errorf("marked bare Git did not preserve bootstrap scrubbing: %+v", got)
			}
		})
	})
}

func nestedGitExtensionEnv(t *testing.T, env []string, work, gw string) []string {
	t.Helper()
	root := t.TempDir()
	data := filepath.Join(root, "data")
	extension := filepath.Join(data, "gh/extensions/gh-fixture-remote/gh-fixture-remote")
	for _, dir := range []string{filepath.Dir(extension), filepath.Join(work, "nested-git"), filepath.Join(work, "nested-tmp")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(gw, filepath.Join(root, "git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extension, []byte("#!/bin/sh\ncd nested-git || exit\nexec git ls-remote \"$1\" HEAD\n"), 0700); err != nil {
		t.Fatal(err)
	}
	var path string
	for _, kv := range env {
		if value, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = value
		}
	}
	return append(append([]string(nil), env...), "PATH="+root+":"+path,
		"XDG_DATA_HOME="+data, "TMPDIR=nested-tmp",
		"GH_NO_UPDATE_NOTIFIER=1", "GH_NO_EXTENSION_UPDATE_NOTIFIER=1")
}
