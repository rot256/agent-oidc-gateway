package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression: piped `bx gh pr diff` refused a diff carrying escape sequences
// and told the agent to pass --allow-escape-sequences, but that flag was not
// registered, so passing it executed native gh, which holds no credentials.
func TestGHPRDiffAllowEscapeSequences(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	h.upstream.state.mu.Lock()
	h.upstream.state.prMode = "escape_diff"
	h.upstream.state.mu.Unlock()

	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	binDir := filepath.Join(root, "bin")
	for _, d := range []string{wsDir, binDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	poison := installPoisonGH(t, binDir)
	h.enrollWorkspace(t, wsDir, "agent")
	h.grantPairs(t, wsDir, "github:pull-requests:read="+testGHRepo)

	diff := func(args ...string) (exitCode, string, string) {
		var out, errOut bytes.Buffer
		code := runWithOptions(t.Context(), append([]string{"gh", "pr", "diff", "42", "-R", testGHRepo}, args...), cliOptions{
			cwd: wsDir, getenv: h.getenvMap(map[string]string{"PATH": binDir + ":/usr/bin:/bin"}),
			stdin: strings.NewReader(""), stdout: &out, stderr: &errOut, nowFn: h.Now,
		})
		return code, out.String(), errOut.String()
	}

	code, out, errOut := diff()
	if code != exitGHError || out != "" || errOut != errGHDiffEscapeSequence.Error()+"\n" {
		t.Fatalf("pr diff with escapes: code=%d out=%q err=%q, want the refusal", code, out, errOut)
	}
	code, out, errOut = diff("--allow-escape-sequences")
	if code != exitOK || out != testGHEscapeDiff || errOut != "" {
		t.Fatalf("pr diff --allow-escape-sequences: code=%d out=%q err=%q, want the verbatim diff", code, out, errOut)
	}
	code, out, errOut = diff("--allow-escape-sequences", "--name-only")
	if code != exitOK || out != "colors.go\n" || errOut != "" {
		t.Fatalf("pr diff --allow-escape-sequences --name-only: code=%d out=%q err=%q", code, out, errOut)
	}
	// Piped colored output is sanitized like gh's: escapes become caret
	// notation, with or without the flag.
	for _, args := range [][]string{{"--color", "always"}, {"--color", "always", "--allow-escape-sequences"}} {
		code, out, errOut = diff(args...)
		if code != exitOK || errOut != "" || !strings.Contains(out, `"^[[31mred^[[0m"`) || !strings.Contains(out, `"^[32m"`) {
			t.Fatalf("pr diff %v: code=%d out=%q err=%q, want caret-escaped colored diff", args, code, out, errOut)
		}
	}
	if _, err := os.Stat(poison); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pr diff --allow-escape-sequences ran native gh")
	}
}
