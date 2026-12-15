package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestGHAPIRefused verifies rule 97's no-fallback refusal for `bx gh api`
// (and the `gh` symlink): it exits 1 with empty stdout and exact Bxtion
// guidance without invoking a native `gh` binary on PATH, while preserving
// exit 3 for a foreign GH_HOST.
func TestGHAPIRefused(t *testing.T) {
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	wsDir := filepath.Join(root, "ws")
	stubDir := filepath.Join(root, "stub")
	linkDir := filepath.Join(root, "links")
	for _, d := range []string{wsDir, stubDir, linkDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	stubScript := "#!/bin/sh\nprintf 'native gh stub: %s\\n' \"$*\" >&2\nexit 97\n"
	if err := os.WriteFile(filepath.Join(stubDir, "gh"), []byte(stubScript), 0o700); err != nil {
		t.Fatal(err)
	}
	ghLink := filepath.Join(linkDir, "gh")
	if err := os.Symlink(gwBin, ghLink); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + root,
		"BX_DIR=" + filepath.Join(root, "gw-state"),
	}
	const wantErr = "bx gh: gh api is not supported through Bxtion; \"bx gh --help\" lists the commands bx gh serves\n"

	for _, tc := range []struct {
		name string
		bin  string
		args []string
	}{
		{"gw_gh_api_repo", gwBin, []string{"gh", "api", "repos/Acme/widgets"}},
		{"gw_gh_api_post", gwBin, []string{"gh", "api", "repos/Acme/widgets/dispatches", "--method", "POST"}},
		{"gw_gh_api_bare", gwBin, []string{"gh", "api"}},
		{"symlink_gh_api", ghLink, []string{"api", "/user"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runSubprocess(t, wsDir, env, nil, tc.bin, tc.args...)
			if exitCode(code) != exitGHError || len(out) != 0 || string(errOut) != wantErr {
				t.Fatalf("%s: got code=%d out=%q err=%q, want code=%d out=\"\" err=%q",
					tc.name, code, out, errOut, exitGHError, wantErr)
			}
		})
	}

	// Non-github.com GH_HOST still takes precedence with exit 3.
	code, out, errOut := runSubprocess(t, wsDir, append(env, "GH_HOST=ghe.example.com"), nil, gwBin, "gh", "api", "/user")
	const wantHostErr = "bx gh: Bxtion supports github.com only; run gh directly for ghe.example.com\n"
	if exitCode(code) != exitGHUnsupportedHost || len(out) != 0 || string(errOut) != wantHostErr {
		t.Fatalf("foreign GH_HOST: got code=%d out=%q err=%q, want code=%d out=\"\" err=%q",
			code, out, errOut, exitGHUnsupportedHost, wantHostErr)
	}
}
