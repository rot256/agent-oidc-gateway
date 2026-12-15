package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildBXForProxyTest(t *testing.T) string {
	t.Helper()
	bxBin := filepath.Join(t.TempDir(), "bx")
	build := exec.Command("go", "build", "-o", bxBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bx: %v\n%s", err, out)
	}
	return bxBin
}

func TestRunGitHubNativeExitCodes(t *testing.T) {
	bxBin := buildBXForProxyTest(t)

	t.Run("signal_exit_terminates_with_same_signal", func(t *testing.T) {
		binDir := t.TempDir()
		script := filepath.Join(binDir, "gh")
		if err := os.WriteFile(script, []byte("#!/bin/sh\nkill -KILL $$\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bxBin, "run", "gh")
		cmd.Env = []string{"PATH=" + binDir + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("bx run gh = (%v, %q), want ExitError", err, out)
		}
		ws, ok := exitErr.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("wait status = %#v (exit=%d, out=%q), want signaled SIGKILL", ws, exitErr.ExitCode(), out)
		}
	})

	for _, tc := range []struct {
		name     string
		sig      syscall.Signal
		trapName string
		wantCode int
	}{
		{name: "sigterm_forwarded_to_child", sig: syscall.SIGTERM, trapName: "TERM", wantCode: 42},
		{name: "sigusr1_forwarded_to_child", sig: syscall.SIGUSR1, trapName: "USR1", wantCode: 43},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			readyFile := filepath.Join(t.TempDir(), "ready")
			script := filepath.Join(binDir, "git")
			// Trap the signal, reap the sleeper so stdout/stderr pipes close, and exit
			// with a sentinel code to prove superviseChild forwards the signal.
			body := "#!/bin/sh\ntrap 'kill $pid 2>/dev/null; exit " +
				string(rune('0'+tc.wantCode/10)) + string(rune('0'+tc.wantCode%10)) +
				"' " + tc.trapName + "\ntouch '" + readyFile + "'\nsleep 30 </dev/null >/dev/null 2>&1 &\npid=$!\nwait $pid\n"
			if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(bxBin, "run", "git")
			cmd.Env = []string{"PATH=" + binDir + ":/usr/bin:/bin"}
			if err := cmd.Start(); err != nil {
				t.Fatalf("start bx: %v", err)
			}

			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(readyFile); err == nil {
					break
				}
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatal("child script did not become ready")
				}
				time.Sleep(10 * time.Millisecond)
			}
			// Give the shell a brief moment to enter wait after touching readyFile.
			time.Sleep(25 * time.Millisecond)
			if err := cmd.Process.Signal(tc.sig); err != nil {
				t.Fatalf("signal bx (%v): %v", tc.sig, err)
			}

			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != tc.wantCode {
					t.Fatalf("bx exit = %v, want code %d", err, tc.wantCode)
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("bx did not exit after %v", tc.sig)
			}
		})
	}

	t.Run("exec_failure_exit_codes", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			content  []byte
			mode     os.FileMode
			wantCode int
		}{
			{name: "enoexec_binary", content: []byte("\x7fELFnot-a-valid-binary"), mode: 0o755, wantCode: 126},
			{name: "not_executable", content: []byte("#!/bin/sh\n"), mode: 0o644, wantCode: 126},
			{name: "bad_interpreter", content: []byte("#!/nonexistent/interpreter/for/bx-test\n"), mode: 0o755, wantCode: 127},
		} {
			t.Run(tc.name, func(t *testing.T) {
				binDir := t.TempDir()
				script := filepath.Join(binDir, "gh")
				if err := os.WriteFile(script, tc.content, tc.mode); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(bxBin, "run", "gh")
				cmd.Env = []string{"PATH=" + binDir}
				out, err := cmd.CombinedOutput()
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != tc.wantCode {
					t.Fatalf("exit = (%v, %q), want code %d", err, out, tc.wantCode)
				}
			})
		}
	})
}

func TestRunGHNestedMarkerPassesThroughAPI(t *testing.T) {
	bxBin := buildBXForProxyTest(t)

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
	bxBin := buildBXForProxyTest(t)

	const dumpBrowserScript = `#!/bin/sh
printf 'ARGS=%s\n' "$*"
printf 'HTTPS_PROXY=%s\n' "$HTTPS_PROXY"
printf 'HTTP_PROXY=%s\n' "$HTTP_PROXY"
printf 'NO_PROXY=%s\n' "$NO_PROXY"
printf 'GH_TOKEN=%s\n' "$GH_TOKEN"
printf 'SSL_CERT_FILE=%s\n' "$SSL_CERT_FILE"
printf 'GIT_CONFIG_COUNT=%s\n' "$GIT_CONFIG_COUNT"
printf 'GH_BROWSER=%s\n' "$GH_BROWSER"
printf 'BROWSER=%s\n' "$BROWSER"
`

	t.Run("explicit_env_and_user_proxy_restored", func(t *testing.T) {
		binDir := t.TempDir()
		browserBin := filepath.Join(binDir, "dump-browser")
		if err := os.WriteFile(browserBin, []byte(dumpBrowserScript), 0o755); err != nil {
			t.Fatal(err)
		}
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
			"HTTPS_PROXY=http://corp-proxy:8080",
			"NO_PROXY=corp.internal",
			"SSL_CERT_FILE=/etc/corp/ca.pem",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("bx run gh browse failed: %v\n%s", err, out)
		}
		text := string(out)
		for _, want := range []string{
			"ARGS=--gh-flag https://github.com/acme/widgets\n",
			"ARGS=--env-flag https://github.com/acme/other\n",
			"HTTPS_PROXY=http://corp-proxy:8080\n",
			"HTTP_PROXY=\n",
			"NO_PROXY=corp.internal\n",
			"GH_TOKEN=\n",
			"SSL_CERT_FILE=/etc/corp/ca.pem\n",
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
	})

	t.Run("gh_config_browser_when_env_unset", func(t *testing.T) {
		binDir := t.TempDir()
		cfgDir := t.TempDir()
		browserBin := filepath.Join(binDir, "dump-browser")
		if err := os.WriteFile(browserBin, []byte(dumpBrowserScript), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "config.yml"), []byte("browser: "+browserBin+" --cfg-flag\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ghScript := "#!/bin/sh\neval \"$GH_BROWSER https://github.com/acme/cfg\"\n"
		if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(bxBin, "run", "gh", "browse")
		cmd.Env = []string{
			"PATH=" + binDir + ":/usr/bin:/bin",
			"GH_CONFIG_DIR=" + cfgDir,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("bx run gh browse failed: %v\n%s", err, out)
		}
		text := string(out)
		for _, want := range []string{
			"ARGS=--cfg-flag https://github.com/acme/cfg\n",
			"HTTPS_PROXY=\n",
			"GH_TOKEN=\n",
			"GH_BROWSER=\n",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("browser output missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "127.0.0.1:") {
			t.Errorf("browser output leaked loopback proxy URL:\n%s", text)
		}
	})

	t.Run("platform_default_when_all_unset", func(t *testing.T) {
		binDir := t.TempDir()
		cfgDir := t.TempDir()
		defaultName := "xdg-open"
		if runtime.GOOS == "darwin" {
			defaultName = "open"
		}
		if err := os.WriteFile(filepath.Join(binDir, defaultName), []byte(dumpBrowserScript), 0o755); err != nil {
			t.Fatal(err)
		}
		ghScript := "#!/bin/sh\neval \"$GH_BROWSER https://github.com/acme/default\"\n"
		if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(bxBin, "run", "gh", "browse")
		cmd.Env = []string{
			"PATH=" + binDir + ":/usr/bin:/bin",
			"GH_CONFIG_DIR=" + cfgDir,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("bx run gh browse failed: %v\n%s", err, out)
		}
		text := string(out)
		for _, want := range []string{
			"ARGS=https://github.com/acme/default\n",
			"HTTPS_PROXY=\n",
			"GH_TOKEN=\n",
			"GH_BROWSER=\n",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("browser output missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "127.0.0.1:") {
			t.Errorf("browser output leaked loopback proxy URL:\n%s", text)
		}
	})

	t.Run("nested_bx_run_gh_preserves_original_browser_and_proxy", func(t *testing.T) {
		binDir := t.TempDir()
		browserBin := filepath.Join(binDir, "dump-browser")
		if err := os.WriteFile(browserBin, []byte(dumpBrowserScript), 0o755); err != nil {
			t.Fatal(err)
		}
		ghScript := "#!/bin/sh\nif [ \"$1\" = \"outer\" ]; then\n  exec \"" + bxBin + "\" run gh inner\nfi\neval \"$GH_BROWSER https://github.com/acme/nested\"\n"
		if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(bxBin, "run", "gh", "outer")
		cmd.Env = []string{
			"PATH=" + binDir + ":/usr/bin:/bin",
			"GH_BROWSER=" + browserBin + " --orig",
			"HTTPS_PROXY=http://orig-corp:8080",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nested bx run gh failed: %v\n%s", err, out)
		}
		text := string(out)
		for _, want := range []string{
			"ARGS=--orig https://github.com/acme/nested\n",
			"HTTPS_PROXY=http://orig-corp:8080\n",
			"GH_TOKEN=\n",
			"GIT_CONFIG_COUNT=\n",
			"GH_BROWSER=" + browserBin + " --orig\n",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("nested browser output missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "127.0.0.1:") {
			t.Errorf("nested browser output leaked loopback proxy URL:\n%s", text)
		}
	})
}
