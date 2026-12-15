package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunGitHubNativeExitCodes(t *testing.T) {
	t.Run("signal_exit_128_plus_n", func(t *testing.T) {
		binDir := t.TempDir()
		script := filepath.Join(binDir, "gh")
		if err := os.WriteFile(script, []byte("#!/bin/sh\nkill -KILL $$\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		opts := cliOptions{
			cwd: t.TempDir(),
			getenv: func(k string) string {
				if k == "PATH" {
					return binDir + ":/usr/bin:/bin"
				}
				return ""
			},
			stdin:  strings.NewReader(""),
			stdout: &stdout,
			stderr: &stderr,
			nowFn:  time.Now,
		}
		code := runGitHubNative(t.Context(), []string{"gh"}, opts)
		want := 128 + int(syscall.SIGKILL)
		if code != want {
			t.Fatalf("exit code = %d, want %d (stderr=%q)", code, want, stderr.String())
		}
	})

	t.Run("ctx_cancel_sends_sigterm_not_sigkill", func(t *testing.T) {
		binDir := t.TempDir()
		readyFile := filepath.Join(t.TempDir(), "ready")
		script := filepath.Join(binDir, "git")
		// Trap SIGTERM, reap the sleeper so stdout/stderr pipes close, and exit 42
		// to prove the child receives SIGTERM rather than SIGKILL.
		body := "#!/bin/sh\ntrap 'kill $pid 2>/dev/null; exit 42' TERM\ntouch '" + readyFile + "'\nsleep 30 </dev/null >/dev/null 2>&1 &\npid=$!\nwait $pid\n"
		if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var stdout, stderr bytes.Buffer
		opts := cliOptions{
			cwd: t.TempDir(),
			getenv: func(k string) string {
				if k == "PATH" {
					return binDir + ":/usr/bin:/bin"
				}
				return ""
			},
			stdin:  strings.NewReader(""),
			stdout: &stdout,
			stderr: &stderr,
			nowFn:  time.Now,
		}
		codeCh := make(chan int, 1)
		go func() {
			codeCh <- runGitHubNative(ctx, []string{"git"}, opts)
		}()

		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(readyFile); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("child script did not become ready")
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()

		select {
		case code := <-codeCh:
			if code != 42 {
				t.Fatalf("exit code = %d, want 42 (child trapped SIGTERM); stderr=%q", code, stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("runGitHubNative did not exit after cancel")
		}
	})

	t.Run("exec_failure_returns_126", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			content []byte
		}{
			{name: "bad_interpreter", content: []byte("#!/nonexistent/interpreter/for/bx-test\n")},
			{name: "enoexec_binary", content: []byte("\x7fELFnot-a-valid-binary")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				binDir := t.TempDir()
				script := filepath.Join(binDir, "gh")
				if err := os.WriteFile(script, tc.content, 0o755); err != nil {
					t.Fatal(err)
				}
				var stdout, stderr bytes.Buffer
				opts := cliOptions{
					cwd: t.TempDir(),
					getenv: func(k string) string {
						if k == "PATH" {
							return binDir
						}
						return ""
					},
					stdin:  strings.NewReader(""),
					stdout: &stdout,
					stderr: &stderr,
					nowFn:  time.Now,
				}
				code := runGitHubNative(t.Context(), []string{"gh"}, opts)
				if code != 126 {
					t.Fatalf("exit code = %d, want 126 (stderr=%q)", code, stderr.String())
				}
			})
		}
	})
}

func TestRunGHNestedMarkerPassesThroughAPI(t *testing.T) {
	bxBin := filepath.Join(t.TempDir(), "bx")
	build := exec.Command("go", "build", "-o", bxBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bx: %v\n%s", err, out)
	}

	wrapperDir := filepath.Join(t.TempDir(), "wrap")
	nativeDir := filepath.Join(t.TempDir(), "native")
	if err := os.MkdirAll(wrapperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nativeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bxBin, filepath.Join(wrapperDir, "gh")); err != nil {
		t.Fatal(err)
	}

	// Native gh stand-in: when called as `gh outer`, invokes nested `gh api /user`
	// through PATH (hitting the bx symlink first). When called as `gh api ...`,
	// prints its args and verifies HTTPS_PROXY is inherited.
	nativeGH := filepath.Join(nativeDir, "gh")
	ghScript := `#!/bin/sh
if [ "$1" = "outer" ]; then
  exec gh api /user
fi
printf 'NATIVE_GH args=%s has_proxy=%s\n' "$*" "${HTTPS_PROXY:+yes}"
`
	if err := os.WriteFile(nativeGH, []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}

	pathEnv := wrapperDir + ":" + nativeDir + ":/usr/bin:/bin"

	// 1. Direct `gh api /user` without the marker MUST still be refused (rule 97).
	direct := exec.Command(filepath.Join(wrapperDir, "gh"), "api", "/user")
	direct.Env = []string{"PATH=" + pathEnv}
	directOut, err := direct.CombinedOutput()
	if err == nil || !strings.Contains(string(directOut), "gh api is not supported") {
		t.Fatalf("unmarked gh api = (%v, %q), want rule-97 refusal", err, directOut)
	}

	// 2. Nested `gh api /user` inside `bx run gh outer` passes straight through
	// to native gh with the outer proxy environment intact.
	nested := exec.Command(bxBin, "run", "gh", "outer")
	nested.Env = []string{"PATH=" + pathEnv}
	nestedOut, err := nested.CombinedOutput()
	if err != nil {
		t.Fatalf("nested gh api via bx run gh failed: %v\n%s", err, nestedOut)
	}
	if !strings.Contains(string(nestedOut), "NATIVE_GH args=api /user has_proxy=yes") {
		t.Fatalf("unexpected nested output: %q", nestedOut)
	}
}

func TestRunGitHubNativeBrowserDoesNotReceiveProxyCredentials(t *testing.T) {
	bxBin := filepath.Join(t.TempDir(), "bx")
	build := exec.Command("go", "build", "-o", bxBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bx: %v\n%s", err, out)
	}

	binDir := t.TempDir()
	browserBin := filepath.Join(binDir, "dump-browser")
	browserScript := `#!/bin/sh
printf 'ARGS=%s\n' "$*"
printf 'HTTPS_PROXY=%s\n' "$HTTPS_PROXY"
printf 'HTTP_PROXY=%s\n' "$HTTP_PROXY"
printf 'GH_TOKEN=%s\n' "$GH_TOKEN"
printf 'SSL_CERT_FILE=%s\n' "$SSL_CERT_FILE"
printf 'GIT_CONFIG_COUNT=%s\n' "$GIT_CONFIG_COUNT"
printf 'GH_BROWSER=%s\n' "$GH_BROWSER"
printf 'BROWSER=%s\n' "$BROWSER"
`
	if err := os.WriteFile(browserBin, []byte(browserScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Native gh stand-in invokes $GH_BROWSER and $BROWSER just like gh browse / --web.
	ghScript := `#!/bin/sh
echo "=== GH_BROWSER ==="
eval "$GH_BROWSER https://github.com/acme/widgets"
echo "=== BROWSER ==="
eval "$BROWSER https://github.com/acme/other"
`
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bxBin, "run", "gh", "browse")
	cmd.Env = []string{
		"PATH=" + binDir + ":/usr/bin:/bin",
		"GH_BROWSER=" + browserBin + " --gh-flag",
		"BROWSER=" + browserBin + " --env-flag",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bx run gh browse failed: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{
		"ARGS=--gh-flag https://github.com/acme/widgets\n",
		"ARGS=--env-flag https://github.com/acme/other\n",
		"HTTPS_PROXY=\n",
		"HTTP_PROXY=\n",
		"GH_TOKEN=\n",
		"SSL_CERT_FILE=\n",
		"GIT_CONFIG_COUNT=\n",
		"GH_BROWSER=" + browserBin + " --gh-flag\n",
		"BROWSER=" + browserBin + " --env-flag\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("browser output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "127.0.0.1:") {
		t.Errorf("browser output leaked loopback proxy URL:\n%s", text)
	}
}
