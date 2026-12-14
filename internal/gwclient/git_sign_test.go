package gwclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestStripInjectedSignProgramEnv(t *testing.T) {
	isGW := func(v string) bool { return v == "/usr/local/bin/gw" }

	t.Run("drops-last-entry-and-decrements-count", func(t *testing.T) {
		env := []string{
			"PATH=/usr/bin:/bin",
			"SSH_AUTH_SOCK=/tmp/agent.sock",
			EnvClientToken + "=secret",
			envGitBin + "=/usr/bin/git",
			"GIT_CONFIG_COUNT=2",
			"GIT_CONFIG_KEY_0=gpg.ssh.program",
			"GIT_CONFIG_VALUE_0=/opt/custom/op-ssh-sign",
			"GIT_CONFIG_KEY_1=gpg.ssh.program",
			"GIT_CONFIG_VALUE_1=/usr/local/bin/gw",
		}
		got := stripInjectedSignProgramEnvMatch(env, isGW)
		if cnt, ok := lookupEnvSlice(got, "GIT_CONFIG_COUNT"); !ok || cnt != "1" {
			t.Fatalf("GIT_CONFIG_COUNT = (%q, %v), want 1", cnt, ok)
		}
		if k, _ := lookupEnvSlice(got, "GIT_CONFIG_KEY_0"); k != "gpg.ssh.program" {
			t.Fatalf("GIT_CONFIG_KEY_0 = %q", k)
		}
		if v, _ := lookupEnvSlice(got, "GIT_CONFIG_VALUE_0"); v != "/opt/custom/op-ssh-sign" {
			t.Fatalf("GIT_CONFIG_VALUE_0 = %q", v)
		}
		for _, dropped := range []string{
			"GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_1", EnvClientToken, envGitBin,
		} {
			if v, ok := lookupEnvSlice(got, dropped); ok {
				t.Fatalf("%s unexpectedly remained (%q)", dropped, v)
			}
		}
		if sock, ok := lookupEnvSlice(got, "SSH_AUTH_SOCK"); !ok || sock != "/tmp/agent.sock" {
			t.Fatalf("SSH_AUTH_SOCK = (%q, %v), want /tmp/agent.sock", sock, ok)
		}
	})

	t.Run("drops-middle-and-git-case-rules-multiple-entries", func(t *testing.T) {
		env := []string{
			"GIT_CONFIG_COUNT=5",
			"GIT_CONFIG_KEY_0=GPG.ssh.PROGRAM",
			"GIT_CONFIG_VALUE_0=/usr/local/bin/gw",
			"GIT_CONFIG_KEY_1=user.name",
			"GIT_CONFIG_VALUE_1=Alice",
			"GIT_CONFIG_KEY_2=gpg.ssh.program",
			"GIT_CONFIG_VALUE_2=/usr/local/bin/gw",
			"GIT_CONFIG_KEY_3=gpg.ssh.program",
			"GIT_CONFIG_VALUE_3=/opt/custom/op-ssh-sign",
			"GIT_CONFIG_KEY_4=core.editor",
			"GIT_CONFIG_VALUE_4=vim",
		}
		got := stripInjectedSignProgramEnvMatch(env, isGW)
		if cnt, _ := lookupEnvSlice(got, "GIT_CONFIG_COUNT"); cnt != "3" {
			t.Fatalf("GIT_CONFIG_COUNT = %q, want 3", cnt)
		}
		want := [][2]string{
			{"user.name", "Alice"},
			{"gpg.ssh.program", "/opt/custom/op-ssh-sign"},
			{"core.editor", "vim"},
		}
		for i, kv := range want {
			if k, _ := lookupEnvSlice(got, "GIT_CONFIG_KEY_"+strconv.Itoa(i)); k != kv[0] {
				t.Fatalf("KEY_%d = %q, want %q", i, k, kv[0])
			}
			if v, _ := lookupEnvSlice(got, "GIT_CONFIG_VALUE_"+strconv.Itoa(i)); v != kv[1] {
				t.Fatalf("VALUE_%d = %q, want %q", i, v, kv[1])
			}
		}
		for _, idx := range []string{"3", "4"} {
			if _, ok := lookupEnvSlice(got, "GIT_CONFIG_KEY_"+idx); ok {
				t.Fatalf("KEY_%s unexpectedly remained", idx)
			}
			if _, ok := lookupEnvSlice(got, "GIT_CONFIG_VALUE_"+idx); ok {
				t.Fatalf("VALUE_%s unexpectedly remained", idx)
			}
		}
	})

	t.Run("drops-sole-entry-and-omits-count", func(t *testing.T) {
		env := []string{
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=gpg.ssh.program",
			"GIT_CONFIG_VALUE_0=/usr/local/bin/gw",
		}
		got := stripInjectedSignProgramEnvMatch(env, isGW)
		for _, k := range []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"} {
			if v, ok := lookupEnvSlice(got, k); ok {
				t.Fatalf("%s unexpectedly remained (%q)", k, v)
			}
		}
	})

	t.Run("preserves-non-gw-program-and-other-keys-with-gw-value", func(t *testing.T) {
		env := []string{
			"GIT_CONFIG_COUNT=2",
			"GIT_CONFIG_KEY_0=user.name",
			"GIT_CONFIG_VALUE_0=/usr/local/bin/gw",
			"GIT_CONFIG_KEY_1=gpg.ssh.program",
			"GIT_CONFIG_VALUE_1=/opt/custom/op-ssh-sign",
		}
		got := stripInjectedSignProgramEnvMatch(env, isGW)
		if cnt, _ := lookupEnvSlice(got, "GIT_CONFIG_COUNT"); cnt != "2" {
			t.Fatalf("GIT_CONFIG_COUNT = %q, want 2", cnt)
		}
		if v, _ := lookupEnvSlice(got, "GIT_CONFIG_VALUE_0"); v != "/usr/local/bin/gw" {
			t.Fatalf("VALUE_0 = %q, want /usr/local/bin/gw", v)
		}
		if v, _ := lookupEnvSlice(got, "GIT_CONFIG_VALUE_1"); v != "/opt/custom/op-ssh-sign" {
			t.Fatalf("VALUE_1 = %q, want /opt/custom/op-ssh-sign", v)
		}
	})
}

func TestClassifySignHelperArgs(t *testing.T) {
	signCases := []struct {
		args     []string
		keyFile  string
		dataFile string
		useAgent bool
	}{
		{[]string{"-Y", "sign", "-n", "git", "-f", "/tmp/k.pub", "-U", "/tmp/buf"}, "/tmp/k.pub", "/tmp/buf", true},
		{[]string{"-Y", "sign", "-n", "git", "-f", "/tmp/k.pub", "/tmp/buf"}, "/tmp/k.pub", "/tmp/buf", false},
	}
	for _, tc := range signCases {
		inv := ClassifySignHelperArgs(tc.args)
		if inv.Action != SignHelperActionSign {
			t.Fatalf("ClassifySignHelperArgs(%v) = %+v, want Sign", tc.args, inv)
		}
		if inv.KeyFile != tc.keyFile || inv.DataFile != tc.dataFile || inv.UseAgent != tc.useAgent {
			t.Fatalf("ClassifySignHelperArgs(%v) = %+v, want key=%q data=%q U=%v",
				tc.args, inv, tc.keyFile, tc.dataFile, tc.useAgent)
		}
	}

	// Everything other than Git's exact two signing shapes execs native ssh-keygen.
	nativeCases := [][]string{
		{},
		{"-Y", "verify", "-n", "git", "-f", "/tmp/allowed", "-I", "a@e.com", "-s", "/tmp/sig"},
		{"-Y", "find-principals", "-f", "/tmp/allowed", "-s", "/tmp/sig", "-Overify-time=20261207120000"},
		{"-Y", "check-novalidate", "-n", "git", "-s", "/tmp/sig"},
		{"-Y", "match-principals", "-f", "/tmp/allowed", "-I", "a@e.com"},
		{"-h", "-Y", "check-novalidate", "-n", "git", "-s", "/tmp/sig"},
		{"-K", "-Y", "check-novalidate", "-n", "git", "-s", "/tmp/sig"},
		{"-Y", "verify", "-n", "file", "-f", "/tmp/k", "-h", "-Ysign", "/tmp/buf"},
		{"-Y", "sign", "-n", "file", "-f", "/tmp/k.pub", "/tmp/buf"},
		{"-Y", "sign", "-n", "git", "-f", "/tmp/k.pub", "-"},
		{"-Y", "sign", "-n", "git", "-f", "/tmp/k.pub", "-U", "-Ofoo"},
		{"-Y", "sign", "-n", "git", "-f", "/tmp/k.pub", "/tmp/a", "/tmp/b"},
		{"-Y", "sign", "-n", "git", "-f", "/tmp/k.pub"},
		{"-t", "ed25519"},
	}
	for _, args := range nativeCases {
		inv := ClassifySignHelperArgs(args)
		if inv.Action != SignHelperActionNative {
			t.Fatalf("ClassifySignHelperArgs(%v) = %+v, want Native", args, inv)
		}
	}
}

func TestWriteSignatureFileAtomicNoClobber(t *testing.T) {
	dir := t.TempDir()
	sigPath := filepath.Join(dir, "commit.sig")
	want := "-----BEGIN SSH SIGNATURE-----\nDATA\n-----END SSH SIGNATURE-----\n"
	if err := writeSignatureFileAtomicNoClobber(sigPath, []byte(want)); err != nil {
		t.Fatalf("first write: %v", err)
	}
	got, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("sig content = %q, want %q", got, want)
	}
	// Second write must fail without clobbering existing file.
	err = writeSignatureFileAtomicNoClobber(sigPath, []byte("OVERWRITE"))
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second write err = %v, want already exists", err)
	}
	gotAfter, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotAfter) != want {
		t.Fatalf("existing sig was modified: %q", gotAfter)
	}
}

func TestInspectSignCommitGrant(t *testing.T) {
	cases := []struct {
		name      string
		rawJSON   string
		wantSign  bool
		wantErr   string
		wantRemed string
	}{
		{
			name:      "omitted live_grants",
			rawJSON:   `{"principal_id":"p"}`,
			wantErr:   "omitted live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "null live_grants",
			rawJSON:   `{"live_grants":null}`,
			wantErr:   "omitted live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed null element",
			rawJSON:   `{"live_grants":[null]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed empty object",
			rawJSON:   `{"live_grants":[{}]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed whitespace permission",
			rawJSON:   `{"live_grants":[{"permission":"  "}]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed element after sign:commit",
			rawJSON:   `{"live_grants":[{"permission":"sign:commit"},{}]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed targeted sign:commit alone",
			rawJSON:   `{"live_grants":[{"permission":"sign:commit","target":"octo/widgets"}]}`,
			wantErr:   "malformed sign:commit",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed targeted sign:commit alongside valid sign:commit",
			rawJSON:   `{"live_grants":[{"permission":"sign:commit"},{"permission":"sign:commit","target":"octo/widgets"}]}`,
			wantErr:   "malformed sign:commit",
			wantRemed: "gateway operator",
		},
		{
			name:     "genuine empty array",
			rawJSON:  `{"live_grants":[]}`,
			wantSign: false,
		},
		{
			name:     "well-formed unfamiliar permission",
			rawJSON:  `{"live_grants":[{"permission":"future:perm","target":"foo"}]}`,
			wantSign: false,
		},
		{
			name:     "sign:commit held",
			rawJSON:  `{"live_grants":[{"permission":"github:contents:read","target":"o/r"},{"permission":"sign:commit"}]}`,
			wantSign: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var caps CapabilitiesResponse
			if err := json.Unmarshal([]byte(tc.rawJSON), &caps); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			got, err := inspectSignGrant(caps.LiveGrants, sshpolicy.PermSignCommit)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("inspectSignGrant = (%v, nil), want error containing %q", got, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), tc.wantRemed) {
					t.Fatalf("err = %q, want %q and %q", err.Error(), tc.wantErr, tc.wantRemed)
				}
				return
			}
			if err != nil {
				t.Fatalf("inspectSignGrant unexpected err: %v", err)
			}
			if got != tc.wantSign {
				t.Fatalf("inspectSignGrant = %v, want %v", got, tc.wantSign)
			}
		})
	}
}

func TestInspectSignGrantSeparation(t *testing.T) {
	commitOnly := []RequestPairResult{{Permission: sshpolicy.PermSignCommit}}
	tagOnly := []RequestPairResult{{Permission: sshpolicy.PermSignTag}}

	if got, err := inspectSignGrant(commitOnly, sshpolicy.PermSignTag); err != nil || got {
		t.Fatalf("commit grant inspected for sign:tag = (%v, %v), want (false, nil)", got, err)
	}
	if got, err := inspectSignGrant(tagOnly, sshpolicy.PermSignCommit); err != nil || got {
		t.Fatalf("tag grant inspected for sign:commit = (%v, %v), want (false, nil)", got, err)
	}
	if got, err := inspectSignGrant(tagOnly, sshpolicy.PermSignTag); err != nil || !got {
		t.Fatalf("tag grant inspected for sign:tag = (%v, %v), want (true, nil)", got, err)
	}
	if _, err := inspectSignGrant([]RequestPairResult{{Permission: sshpolicy.PermSignTag, Target: "v1"}}, sshpolicy.PermSignTag); err == nil {
		t.Fatal("sign:tag live grant with target unexpectedly accepted")
	}
}

func TestPrepareGitExecEmptyGWDirVsUnset(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	ceiling := "GW_CEILING_DIRECTORIES=" + root

	// PrepareGitExec never inspects workspace state, so unset GW_DIR, empty
	// GW_DIR, nonexistent GW_DIR, and damaged .gw all succeed without blocking
	// local git commands (status/diff/log).
	for _, tc := range []struct {
		name string
		env  []string
	}{
		{"unset-gw-dir", []string{ceiling}},
		{"empty-gw-dir", []string{ceiling, EnvDir + "="}},
		{"missing-gw-dir", []string{ceiling, EnvDir + "=" + filepath.Join(root, "no-such-gw")}},
	} {
		t.Run("prepare/"+tc.name, func(t *testing.T) {
			if _, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
				Cwd:     work,
				Getenv:  func(k string) string { v, _ := lookupEnvSlice(tc.env, k); return v },
				Environ: tc.env,
			}); err != nil {
				t.Fatalf("PrepareGitExec(%s) failed: %v", tc.name, err)
			}
		})
	}

	// At sentinel sign time inside RunSignHelper, a missing
	// explicit GW_DIR report typed errors with clear remedies.
	buf := filepath.Join(work, "commit.buf")
	if err := os.WriteFile(buf, testUnsignedCommitPayload("Signer", "signer@example.com"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingPath := filepath.Join(root, "no-such-gw")
	missingEnv := []string{ceiling, EnvDir + "=" + missingPath}
	_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
		Cwd:     work,
		Getenv:  func(k string) string { v, _ := lookupEnvSlice(missingEnv, k); return v },
		Environ: missingEnv,
	})
	if !errors.Is(err, ErrWorkspaceNotFound) || !strings.Contains(err.Error(), missingPath) || !strings.Contains(err.Error(), "gw init") {
		t.Fatalf("RunSignHelper missing GW_DIR err = %v, want ErrWorkspaceNotFound naming %q and gw init", err, missingPath)
	}
}

func TestDiscoverCandidateDisappearedFailsClosed(t *testing.T) {
	root := t.TempDir()
	outerDir := filepath.Join(root, "outer")
	innerDir := filepath.Join(outerDir, "inner")
	if err := os.MkdirAll(innerDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Create an outer workspace AND an inner workspace, each named, so
	// neither reuses a workspace above the test.
	outerGWPath := filepath.Join(outerDir, ".gw")
	outerWS, err := ResolveForInit(context.Background(), outerDir, func(k string) string {
		if k == EnvDir {
			return outerGWPath
		}
		return ""
	})
	if err != nil {
		t.Fatalf("ResolveForInit outer: %v", err)
	}
	_ = outerWS.Close()

	innerGWPath := filepath.Join(innerDir, ".gw")
	innerInitGetenv := func(k string) string {
		if k == EnvDir {
			return innerGWPath
		}
		return ""
	}
	innerWS, err := ResolveForInit(context.Background(), innerDir, innerInitGetenv)
	if err != nil {
		t.Fatalf("ResolveForInit inner: %v", err)
	}
	_ = innerWS.Close()

	// Remove the discovered inner .gw right after walkForStateDir finds it
	// and before openValidatedExistingWorkspace opens it.
	t.Cleanup(func() { afterDiscoverCandidateHook = nil })
	afterDiscoverCandidateHook = func(cand string) {
		if cand == innerGWPath {
			_ = os.RemoveAll(cand)
		}
	}

	env := []string{"GW_CEILING_DIRECTORIES=" + root}
	getenv := func(k string) string { v, _ := lookupEnvSlice(env, k); return v }

	_, err = DiscoverExisting(context.Background(), innerDir, getenv)
	if err == nil {
		t.Fatal("DiscoverExisting unexpectedly succeeded after candidate disappeared")
	}
	if errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("DiscoverExisting collapsed disappeared candidate into ErrWorkspaceNotFound: %v", err)
	}
	if !errors.Is(err, ErrWorkspaceDisappeared) {
		t.Fatalf("disappeared candidate error = %v, want ErrWorkspaceDisappeared", err)
	}
	if !hasRemediationHint(err) {
		t.Fatalf("disappeared candidate error missing remediation hint marker: %v", err)
	}

	// Recreate inner .gw and verify PrepareGitExec does not block local git,
	// while RunSignHelper fails closed on sentinel signing (never silently walks
	// up to outer .gw).
	innerWS2, err := ResolveForInit(context.Background(), innerDir, innerInitGetenv)
	if err != nil {
		t.Fatalf("recreate inner: %v", err)
	}
	_ = innerWS2.Close()

	if _, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     innerDir,
		Getenv:  getenv,
		Environ: env,
	}); err != nil {
		t.Fatalf("PrepareGitExec unexpectedly failed: %v", err)
	}

	buf := filepath.Join(innerDir, "commit.buf")
	if err := os.WriteFile(buf, testUnsignedCommitPayload("Signer", "signer@example.com"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
		Cwd:     innerDir,
		Getenv:  getenv,
		Environ: env,
	})
	if err == nil {
		t.Fatal("RunSignHelper unexpectedly succeeded when discovered candidate disappeared")
	}
	if !errors.Is(err, ErrWorkspaceDisappeared) {
		t.Fatalf("RunSignHelper disappeared candidate error = %v, want ErrWorkspaceDisappeared", err)
	}
	if strings.Contains(err.Error(), "fix workspace permissions") {
		t.Fatalf("RunSignHelper appended duplicate fallback hint to already-hinted error: %q", err.Error())
	}
}

func TestBuildRoutedGitEnvLeavesInvalidGitConfigCountUntouched(t *testing.T) {
	for _, badCount := range []string{"bogus", "-1", "2147483647", "2147483644"} {
		env := []string{"PATH=/usr/bin", "GIT_CONFIG_COUNT=" + badCount}
		out := buildRoutedGitEnv(env, t.TempDir(), func(string) string { return "" }, "'/usr/bin/gw' --gw-ssh", "/usr/bin/gw", "/usr/bin/git")
		if got, ok := lookupEnvSlice(out, "GIT_CONFIG_COUNT"); !ok || got != badCount {
			t.Fatalf("GIT_CONFIG_COUNT=%q changed to (%q, %v)", badCount, got, ok)
		}
		for _, kv := range out {
			if strings.HasPrefix(kv, "GIT_CONFIG_KEY_") || strings.HasPrefix(kv, "GIT_CONFIG_VALUE_") {
				t.Fatalf("GIT_CONFIG_COUNT=%q unexpectedly added config entry %q", badCount, kv)
			}
		}
	}

	// Without signing entries, invalid GIT_CONFIG_COUNT also passes through untouched.
	out := buildRoutedGitEnv([]string{"PATH=/usr/bin", "GIT_CONFIG_COUNT=bogus"}, t.TempDir(), func(string) string { return "" }, "'/usr/bin/gw' --gw-ssh", "", "/usr/bin/git")
	if got, ok := lookupEnvSlice(out, "GIT_CONFIG_COUNT"); !ok || got != "bogus" {
		t.Fatalf("without signEntries GIT_CONFIG_COUNT = (%q, %v), want bogus", got, ok)
	}
}

func TestSignHelperWorkspaceLockTimeoutDoesNotBlockPrepareGitExec(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	if err := os.Mkdir(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	gwDir := filepath.Join(wsDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    wsDir,
		Slug:   "lock-timeout",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	ws, err := DiscoverExisting(context.Background(), wsDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatalf("DiscoverExisting: %v", err)
	}
	defer ws.Close()

	// Hold an exclusive workspace lock so LoadCurrentGenerationContext blocks until deadline.
	lock, err := ws.LockExclusive()
	if err != nil {
		t.Fatalf("LockExclusive: %v", err)
	}
	defer lock.Unlock()

	env := []string{
		"GW_CEILING_DIRECTORIES=" + root,
		EnvOrigin + "=" + gw.origin,
		EnvServerCert + "=" + gw.pinFile,
	}
	getenv := func(k string) string { v, _ := lookupEnvSlice(env, k); return v }

	// PrepareGitExec MUST NOT block on the workspace lock.
	prepCtx, prepCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer prepCancel()
	if _, err := PrepareGitExec(prepCtx, []string{"status"}, GitExecOptions{
		Cwd:     wsDir,
		Getenv:  getenv,
		Environ: env,
	}); err != nil {
		t.Fatalf("PrepareGitExec blocked on exclusive workspace lock: %v", err)
	}

	// RunSignHelper for a sentinel commit MUST wait on the lock and time out
	// with context.DeadlineExceeded and the concurrent-gw remedy.
	buf := filepath.Join(wsDir, "commit.buf")
	if err := os.WriteFile(buf, testUnsignedCommitPayload("Signer", "signer@example.com"), 0o600); err != nil {
		t.Fatal(err)
	}
	signCtx, signCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer signCancel()
	_, err = RunSignHelper(signCtx, []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
		Cwd:     wsDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	if err == nil {
		t.Fatal("RunSignHelper unexpectedly succeeded while exclusive workspace lock was held")
	}
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "concurrent gw command") {
		t.Fatalf("lock timeout error = %q, want DeadlineExceeded and concurrent gw command remedy", err.Error())
	}
}

func TestGitPreflightAndGetCapabilitiesUseSharedLockWhenUnchanged(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	gw.mu.Lock()
	gw.liveGrants = []RequestPairResult{{Permission: "github:contents:read", Target: "acme/widgets"}}
	gw.mu.Unlock()

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")

	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "git-lock",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Hold a shared workspace lock (matching concurrent gw aws / bearer / gw git readers).
	readerWS, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatalf("DiscoverExisting: %v", err)
	}
	defer readerWS.Close()

	shLock, err := readerWS.LockShared()
	if err != nil {
		t.Fatalf("LockShared: %v", err)
	}
	locked := true
	defer func() {
		if locked {
			_ = shLock.Unlock()
		}
	}()

	env := []string{
		"PATH=/usr/bin:/bin",
		EnvDir + "=" + gwDir,
		EnvOrigin + "=" + gw.origin,
		EnvServerCert + "=" + gw.pinFile,
	}
	getenv := func(k string) string {
		v, _ := lookupEnvSlice(env, k)
		return v
	}

	// PrepareGitExec (gw git preflight) must succeed under LOCK_SH without
	// attempting LOCK_EX when expiry and capabilities cache are unchanged.
	preflightCtx, cancelPreflight := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelPreflight()
	if _, err := PrepareGitExec(preflightCtx, []string{"status"}, GitExecOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	}); err != nil {
		t.Fatalf("PrepareGitExec blocked or failed under concurrent shared lock: %v", err)
	}

	sess, err := OpenGatewaySession(preflightCtx, SessionOptions{
		Cwd:    workDir,
		Getenv: getenv,
		Now:    gw.Now,
		Mode:   CallModeWrapper,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession under shared lock: %v", err)
	}
	defer sess.Close()

	if _, err := sess.GetCapabilities(preflightCtx); err != nil {
		t.Fatalf("GetCapabilities blocked or failed under concurrent shared lock: %v", err)
	}

	// Changing enrollment_expires_at on the gateway is reflected live without
	// needing an exclusive workspace lock.
	gw.mu.Lock()
	gw.maxAge = 20 * 24 * time.Hour
	gw.mu.Unlock()
	wantNewExp := baseNow.Add(20 * 24 * time.Hour)

	caps, err := sess.GetCapabilities(preflightCtx)
	if err != nil {
		t.Fatalf("GetCapabilities after maxAge change under shared lock: %v", err)
	}
	if !caps.EnrollmentExpiresAt.Equal(wantNewExp) {
		t.Fatalf("caps.EnrollmentExpiresAt = %s, want %s", caps.EnrollmentExpiresAt, wantNewExp)
	}
}

func TestHasRemediationHintTyped(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "plain error containing semicolon", err: errors.New("path /tmp/a; b rejected"), want: false},
		{name: "wrapped plain error with hint", err: withHint(errors.New("custom; retry")), want: true},
		{name: "ErrWorkspaceNotFound", err: ErrWorkspaceNotFound, want: true},
		{name: "ErrNotEnrolled", err: ErrNotEnrolled, want: true},
		{name: "ErrGenerationRetired", err: ErrGenerationRetired, want: true},
		{name: "ErrGatewayLocked", err: ErrGatewayLocked, want: true},
		{name: "ErrWorkspaceDisappeared", err: &workspaceDisappearedError{path: "/tmp/.gw"}, want: true},
		{name: "ErrOriginMismatch", err: &originMismatchError{enrolled: "https://a", configured: "https://b"}, want: true},
		{name: "ErrWorkspaceRelocated", err: &workspaceRelocatedError{createdAt: "/a", openedAt: "/b"}, want: true},
		{name: "bare ErrCertificateExpired without hint", err: ErrCertificateExpired, want: false},
		{name: "wrapped ErrCertificateExpired with hint", err: withHint(fmt.Errorf("%w at now; run gw init", ErrCertificateExpired)), want: true},
		{name: "RemoteAPIError locked", err: &RemoteAPIError{Status: http.StatusServiceUnavailable, Code: "locked"}, want: true},
		{name: "RemoteAPIError upgrade required with version", err: &RemoteAPIError{Status: http.StatusUpgradeRequired, minGWVersion: "v1.2.3"}, want: true},
		{name: "RemoteAPIError upgrade required without version", err: &RemoteAPIError{Status: http.StatusUpgradeRequired}, want: true},
		{name: "RemoteAPIError certificate_expired", err: &RemoteAPIError{Status: http.StatusUnauthorized, Code: "certificate_expired"}, want: true},
		{name: "RemoteAPIError unauthorized", err: &RemoteAPIError{Status: http.StatusUnauthorized, Code: "unauthorized"}, want: false},
		{name: "RemoteAPIError unknown", err: &RemoteAPIError{Status: http.StatusInternalServerError, Code: "unknown"}, want: false},
		{name: "MissingSignCommitGrantError", err: &MissingSignCommitGrantError{Operation: "commit signing"}, want: true},
		{name: "MissingSignTagGrantError", err: &MissingSignTagGrantError{Operation: "tag signing"}, want: true},
		{name: "UnsupportedSignPayloadError invalid tag", err: &UnsupportedSignPayloadError{Kind: SignPayloadInvalidTag}, want: false},
		{name: "UnsupportedSignPayloadError invalid", err: &UnsupportedSignPayloadError{Kind: SignPayloadInvalid}, want: false},
		{name: "CommitIdentityMismatchError", err: &CommitIdentityMismatchError{WantName: "A", WantEmail: "a@example.com"}, want: true},
		{name: "TagIdentityMismatchError", err: &TagIdentityMismatchError{WantName: "A", WantEmail: "a@example.com"}, want: true},
		{name: "SigningNotConfiguredError", err: &SigningNotConfiguredError{}, want: true},
		{name: "SigningNotConfiguredError tag", err: &SigningNotConfiguredError{Tag: true}, want: true},
		{name: "InvalidGatewaySigningKeyError", err: &InvalidGatewaySigningKeyError{Cause: errors.New("bad key")}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasRemediationHint(tc.err); got != tc.want {
				t.Fatalf("hasRemediationHint(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestRunSignHelperIgnoresSemicolonInPath(t *testing.T) {
	// A rejected GW_DIR whose path literally contains "; " must still get the
	// fallback remediation hint because hint detection uses typed errors rather
	// than matching "; " in error text.
	dir := t.TempDir()
	badDir := filepath.Join(dir, "dir; with semicolon", ".gw")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	buf := filepath.Join(dir, "commit.buf")
	if err := os.WriteFile(buf, testUnsignedCommitPayload("Signer", "signer@example.com"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{EnvDir + "=" + badDir}
	_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf}, SignHelperOptions{
		Cwd:     dir,
		Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
		Environ: env,
	})
	if err == nil {
		t.Fatal("RunSignHelper unexpectedly succeeded for non-0700 GW_DIR")
	}
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("err = %v, want ErrPathRejected", err)
	}
	if !strings.Contains(err.Error(), "fix or unset "+EnvDir) {
		t.Fatalf("err = %q, want fallback hint %q", err.Error(), "fix or unset "+EnvDir)
	}
}

func testSigningPublicKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func testUnsignedCommitPayload(name, email string) []byte {
	return []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author " + name + " <" + email + "> 1700000000 +0000\n" +
		"committer " + name + " <" + email + "> 1700000000 +0000\n\n" +
		"test commit\n")
}

func TestRunSignHelperUpgradeRequiredNoGenericSuffix(t *testing.T) {
	// HTTP 426 carries its own "Upgrade gw..." remediation without a semicolon;
	// RemoteAPIError.hasRemediationHint treats 426 as hinted so RunSignHelper
	// must not append the generic origin/status suffix.
	for _, tc := range []struct {
		name       string
		minVersion string
		wantSubstr string
	}{
		{name: "without_min_version", minVersion: "", wantSubstr: "Upgrade gw."},
		{name: "with_min_version", minVersion: "v9.9.9", wantSubstr: "Upgrade gw to v9.9.9 or later."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
			gw := startTestGateway(t, baseNow)

			workDir := t.TempDir()
			gwDir := filepath.Join(workDir, ".gw")
			if _, err := Init(context.Background(), InitOptions{
				Cwd:    workDir,
				Slug:   "git-upgrade",
				Getenv: gw.env(gwDir),
				Now:    gw.Now,
			}); err != nil {
				t.Fatalf("Init: %v", err)
			}

			// Advance past renewAgeThreshold so OpenGatewaySession calls /gw/v1/renew.
			gw.Advance(25 * time.Hour)
			gw.mu.Lock()
			gw.renewHandler = func(w http.ResponseWriter, r *http.Request) {
				if tc.minVersion != "" {
					w.Header().Set(gwcompat.MinimumHeader, tc.minVersion)
				}
				w.WriteHeader(http.StatusUpgradeRequired)
			}
			gw.mu.Unlock()

			dataFile := filepath.Join(workDir, "commit.buf")
			if err := os.WriteFile(dataFile, testUnsignedCommitPayload("Signer", "signer@example.com"), 0o600); err != nil {
				t.Fatal(err)
			}

			env := []string{
				"PATH=/usr/bin:/bin",
				EnvDir + "=" + gwDir,
				EnvOrigin + "=" + gw.origin,
				EnvServerCert + "=" + gw.pinFile,
			}
			_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, dataFile}, SignHelperOptions{
				Cwd:     workDir,
				Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
				Environ: env,
				Now:     gw.Now,
			})
			if err == nil {
				t.Fatal("RunSignHelper unexpectedly succeeded on HTTP 426")
			}
			var apiErr *RemoteAPIError
			if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUpgradeRequired {
				t.Fatalf("err = %v, want *RemoteAPIError with status 426", err)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err = %q, want %q", err.Error(), tc.wantSubstr)
			}
			if strings.Contains(err.Error(), "gw status") || strings.Contains(err.Error(), EnvOrigin) {
				t.Fatalf("err = %q, unexpectedly appended generic fallback suffix", err.Error())
			}
		})
	}
}

func TestPrepareGitExecOfflineAndNoForcedSigningFlags(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	gw.mu.Lock()
	gw.signingPublicKey = testSigningPublicKey(t)
	gw.commitIdentity = &CommitIdentityCapability{Name: "Gateway Signer", Email: "signer@example.com"}
	gw.liveGrants = []RequestPairResult{} // no sign:commit grant
	gw.mu.Unlock()

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "lazy-git",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Lock the gateway (with no capabilities cache at all) and verify
	// PrepareGitExec makes ZERO network calls and emits only minimal routing
	// settings (never user.signingKey, user.name/email, or *gpgSign).
	gw.svc.Lock()
	gw.requestHits.Store(0)
	gw.capsHits.Store(0)

	for _, tc := range []struct {
		name string
		env  []string
	}{
		{
			name: "locked-gateway",
			env: []string{
				"PATH=/usr/bin:/bin",
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_CONFIG_GLOBAL=/dev/null",
				EnvDir + "=" + gwDir,
				EnvOrigin + "=" + gw.origin,
				EnvServerCert + "=" + gw.pinFile,
			},
		},
		{
			name: "unreachable-and-missing-origin",
			env: []string{
				"PATH=/usr/bin:/bin",
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_CONFIG_GLOBAL=/dev/null",
				EnvDir + "=" + gwDir,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
				Cwd:     workDir,
				Getenv:  func(k string) string { v, _ := lookupEnvSlice(tc.env, k); return v },
				Environ: tc.env,
				Now:     gw.Now,
			})
			if err != nil {
				t.Fatalf("PrepareGitExec: %v", err)
			}
			if gw.requestHits.Load() != 0 || gw.capsHits.Load() != 0 {
				t.Fatalf("PrepareGitExec contacted gateway: requests=%d caps=%d", gw.requestHits.Load(), gw.capsHits.Load())
			}

			got := map[string]string{}
			cntStr, _ := lookupEnvSlice(plan.Env, "GIT_CONFIG_COUNT")
			cnt, err := parseGitConfigCount(cntStr)
			if err != nil {
				t.Fatalf("parse GIT_CONFIG_COUNT %q: %v", cntStr, err)
			}
			for i := range cnt {
				k, _ := lookupEnvSlice(plan.Env, fmt.Sprintf("GIT_CONFIG_KEY_%d", i))
				v, _ := lookupEnvSlice(plan.Env, fmt.Sprintf("GIT_CONFIG_VALUE_%d", i))
				got[k] = v
			}
			if got["gpg.ssh.program"] == "" {
				t.Fatalf("missing gpg.ssh.program in injected config: %+v", got)
			}
			for _, forbidden := range []string{
				"gpg.format", "gpg.ssh.defaultKeyCommand",
				"user.signingKey", "user.name", "user.email",
				"commit.gpgSign", "tag.gpgSign", "push.gpgSign",
			} {
				if _, ok := got[forbidden]; ok {
					t.Fatalf("PrepareGitExec must not inject %s (got %q)", forbidden, got[forbidden])
				}
			}
			allowedKeys := map[string]bool{
				"gpg.ssh.program": true,
				"url." + GitGatewayAliasPrefix + ".insteadOf": true,
			}
			for k := range got {
				if !allowedKeys[k] {
					t.Fatalf("PrepareGitExec injected unexpected git config key %q=%q", k, got[k])
				}
			}
		})
	}
}

func TestRunSignHelperPayloadClassificationTypedErrors(t *testing.T) {
	dir := t.TempDir()
	sentinelFile := filepath.Join(dir, "sentinel.key")
	if err := os.WriteFile(sentinelFile, []byte(GitSigningKeySentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		payload     []byte
		wantTarget  error
		wantSubstrs []string
	}{
		{
			name: "presigned-tag",
			payload: []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
				"type commit\n" +
				"tag v1.0.0\n" +
				"tagger Gateway Signer <signer@example.com> 1700000000 +0000\n\n" +
				"release v1.0.0\n-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n"),
			wantTarget:  sshpolicy.ErrInvalidTag,
			wantSubstrs: []string{"not an unsigned git tag"},
		},
		{
			name: "mergetag",
			payload: []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
				"author Gateway Signer <signer@example.com> 1700000000 +0000\n" +
				"committer Gateway Signer <signer@example.com> 1700000000 +0000\n" +
				"mergetag object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nmsg\n"),
			wantTarget:  sshpolicy.ErrInvalidCommit,
			wantSubstrs: []string{"not an unsigned git commit"},
		},
	}

	keyForms := []struct {
		name string
		args func(bufPath string) []string
	}{
		{
			name: "direct-sentinel",
			args: func(bufPath string) []string {
				return []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, bufPath}
			},
		},
		{
			name: "sentinel-file-with-U",
			args: func(bufPath string) []string {
				return []string{"-Y", "sign", "-n", "git", "-f", sentinelFile, "-U", bufPath}
			},
		},
	}

	for _, kf := range keyForms {
		for _, tc := range cases {
			t.Run(kf.name+"/"+tc.name, func(t *testing.T) {
				bufPath := filepath.Join(dir, kf.name+"-"+tc.name+".buf")
				if err := os.WriteFile(bufPath, tc.payload, 0o600); err != nil {
					t.Fatal(err)
				}
				// No GW_ORIGIN/GW_DIR at all: proves local classification runs before any gateway access.
				_, err := RunSignHelper(context.Background(), kf.args(bufPath), SignHelperOptions{
					Cwd:    dir,
					Getenv: func(string) string { return "" },
				})
				if err == nil {
					t.Fatalf("RunSignHelper unexpectedly succeeded for %s", tc.name)
				}
				if !errors.Is(err, tc.wantTarget) {
					t.Fatalf("err = %v, want errors.Is(_, %v)", err, tc.wantTarget)
				}
				for _, sub := range tc.wantSubstrs {
					if !strings.Contains(err.Error(), sub) {
						t.Fatalf("err = %q, missing %q", err.Error(), sub)
					}
				}
			})
		}
	}
}

func TestRunSignHelperSentinelAndPersonalKeyPassthrough(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	key1 := testSigningPublicKey(t)
	key2 := testSigningPublicKey(t)
	personalPub := testSigningPublicKey(t)

	gw.mu.Lock()
	gw.signingPublicKey = key1
	gw.commitIdentity = &CommitIdentityCapability{Name: "Signer One", Email: "one@example.com"}
	gw.liveGrants = []RequestPairResult{} // no sign:commit
	gw.mu.Unlock()

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "sign-unit",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	env := []string{
		"PATH=/usr/bin:/bin",
		"SSH_AUTH_SOCK=/tmp/test-agent.sock",
		EnvClientToken + "=should-be-scrubbed",
		EnvDir + "=" + gwDir,
		EnvOrigin + "=" + gw.origin,
		EnvServerCert + "=" + gw.pinFile,
	}
	getenv := func(k string) string { v, _ := lookupEnvSlice(env, k); return v }

	writeBuf := func(name string, payload []byte) string {
		p := filepath.Join(workDir, name+".buf")
		if err := os.WriteFile(p, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sentinelFile := filepath.Join(workDir, "sentinel.key")
	if err := os.WriteFile(sentinelFile, []byte(" "+GitSigningKeySentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Personal keys (private key file, .pub file, temp agent key file with -U,
	//    or nonexistent key path) return SignHelperActionNative with SSH_AUTH_SOCK
	//    preserved, bootstrap credentials scrubbed, and ZERO gateway calls (even
	//    when the gateway is locked).
	personalPrivFile := filepath.Join(workDir, "id_ed25519")
	if err := os.WriteFile(personalPrivFile, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	personalPubFile := filepath.Join(workDir, "id_ed25519.pub")
	if err := os.WriteFile(personalPubFile, []byte(personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	personalBuf := writeBuf("personal", testUnsignedCommitPayload("Local Dev", "local@example.com"))

	gw.svc.Lock()
	gw.capsHits.Store(0)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"private-key-file", []string{"-Y", "sign", "-n", "git", "-f", personalPrivFile, personalBuf}},
		{"public-key-file", []string{"-Y", "sign", "-n", "git", "-f", personalPubFile, personalBuf}},
		{"agent-key-with-U", []string{"-Y", "sign", "-n", "git", "-f", personalPubFile, "-U", personalBuf}},
		{"nonexistent-key-file", []string{"-Y", "sign", "-n", "git", "-f", filepath.Join(workDir, "missing.key"), personalBuf}},
	} {
		t.Run("personal-passthrough/"+tc.name, func(t *testing.T) {
			res, err := RunSignHelper(context.Background(), tc.args, SignHelperOptions{
				Cwd:     workDir,
				Getenv:  getenv,
				Environ: env,
				Now:     gw.Now,
			})
			if err != nil {
				t.Fatalf("RunSignHelper(%s) err = %v, want nil", tc.name, err)
			}
			if res.Action != SignHelperActionNative {
				t.Fatalf("RunSignHelper(%s) action = %v, want SignHelperActionNative", tc.name, res.Action)
			}
			if sock, ok := lookupEnvSlice(res.NativeEnv, "SSH_AUTH_SOCK"); !ok || sock != "/tmp/test-agent.sock" {
				t.Fatalf("SSH_AUTH_SOCK not preserved in NativeEnv: ok=%v val=%q", ok, sock)
			}
			if _, ok := lookupEnvSlice(res.NativeEnv, EnvClientToken); ok {
				t.Fatalf("%s was not scrubbed from NativeEnv", EnvClientToken)
			}
		})
	}
	if gw.capsHits.Load() != 0 {
		t.Fatalf("personal key passthrough contacted gateway: capsHits=%d", gw.capsHits.Load())
	}
	if err := gw.svc.Unlock(gw.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)); err != nil {
		t.Fatalf("gw.svc.Unlock: %v", err)
	}

	// 2. Missing sign:commit grant via both sentinel forms -> typed ErrMissingSignCommitGrant.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"direct-sentinel", []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, writeBuf("no-grant-direct", testUnsignedCommitPayload("Signer One", "one@example.com"))}},
		{"sentinel-file", []string{"-Y", "sign", "-n", "git", "-f", sentinelFile, "-U", writeBuf("no-grant-file", testUnsignedCommitPayload("Signer One", "one@example.com"))}},
	} {
		t.Run("missing-grant/"+tc.name, func(t *testing.T) {
			_, err := RunSignHelper(context.Background(), tc.args, SignHelperOptions{
				Cwd:     workDir,
				Getenv:  getenv,
				Environ: env,
				Now:     gw.Now,
			})
			var missingGrantErr *MissingSignCommitGrantError
			if !errors.As(err, &missingGrantErr) || !errors.Is(err, ErrMissingSignCommitGrant) {
				t.Fatalf("missing grant err = %v, want *MissingSignCommitGrantError", err)
			}
			for _, want := range []string{"commit signing", "gw add sign:commit", "git commit --no-gpg-sign", "commit.gpgSign=false"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("missing grant message %q missing %q", err.Error(), want)
				}
			}
		})
	}

	// Grant sign:commit for remaining cases.
	gw.mu.Lock()
	gw.liveGrants = []RequestPairResult{{Permission: sshpolicy.PermSignCommit}}
	gw.mu.Unlock()

	// 3. Identity mismatches (author, committer, or both) -> typed CommitIdentityMismatchError.
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{
			name:    "both-mismatch",
			payload: testUnsignedCommitPayload("Wrong Person", "wrong@example.com"),
		},
		{
			name: "author-only-mismatch",
			payload: []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
				"author Wrong Author <wrong@example.com> 1700000000 +0000\n" +
				"committer Signer One <one@example.com> 1700000000 +0000\n\nmsg\n"),
		},
		{
			name: "committer-only-mismatch",
			payload: []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
				"author Signer One <one@example.com> 1700000000 +0000\n" +
				"committer Wrong Committer <wrong@example.com> 1700000000 +0000\n\nmsg\n"),
		},
	} {
		t.Run("identity-mismatch/"+tc.name, func(t *testing.T) {
			df := writeBuf("bad-ident-"+tc.name, tc.payload)
			_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, df}, SignHelperOptions{
				Cwd:     workDir,
				Getenv:  getenv,
				Environ: env,
				Now:     gw.Now,
			})
			var identErr *CommitIdentityMismatchError
			if !errors.As(err, &identErr) || !errors.Is(err, sshpolicy.ErrCommitIdentityMismatch) {
				t.Fatalf("bad identity err = %v, want *CommitIdentityMismatchError", err)
			}
			if identErr.WantName != "Signer One" || identErr.WantEmail != "one@example.com" {
				t.Fatalf("identErr = %+v, want Signer One <one@example.com>", identErr)
			}
			for _, want := range []string{
				"both author and committer must be Signer One <one@example.com>",
				`git config user.name "Signer One"`,
				`git config user.email "one@example.com"`,
				"-c user.name=",
				"--author",
				"--reset-author",
				"cherry-picking/rebasing",
				"--no-gpg-sign",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("identity mismatch message %q missing %q", err.Error(), want)
				}
			}
		})
	}

	// 4. Gateway disables commit signing -> typed SigningNotConfiguredError.
	gw.mu.Lock()
	gw.signingPublicKey = ""
	gw.liveGrants = []RequestPairResult{}
	gw.mu.Unlock()

	_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, writeBuf("disabled-signing", testUnsignedCommitPayload("Signer One", "one@example.com"))}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	var notCfgErr *SigningNotConfiguredError
	if !errors.As(err, &notCfgErr) || !errors.Is(err, sshpolicy.ErrSigningNotConfigured) {
		t.Fatalf("disabled signing err = %v, want *SigningNotConfiguredError", err)
	}
	for _, want := range []string{"no signing key", "signing.key", "--no-gpg-sign"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("disabled signing message %q missing %q", err.Error(), want)
		}
	}

	// 5. Gateway rotates/enables key2 -> RunSignHelper fetches live key2 directly
	//    with no stale-cache retry error.
	gw.mu.Lock()
	gw.signingPublicKey = key2
	gw.commitIdentity = &CommitIdentityCapability{Name: "Signer Two", Email: "two@example.com"}
	gw.liveGrants = []RequestPairResult{{Permission: sshpolicy.PermSignCommit}}
	gw.mu.Unlock()

	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", sentinelFile, "-U", writeBuf("rotated", testUnsignedCommitPayload("Signer Two", "two@example.com"))}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	if errors.Is(err, sshpolicy.ErrSigningNotConfigured) || errors.Is(err, ErrInvalidGatewaySigningKey) || errors.Is(err, ErrMissingSignCommitGrant) || errors.Is(err, sshpolicy.ErrCommitIdentityMismatch) {
		t.Fatalf("rotated signing unexpectedly refused before SSH dial: %v", err)
	}

	// 6. Unparseable gateway signing key -> typed InvalidGatewaySigningKeyError.
	gw.mu.Lock()
	gw.signingPublicKey = "not-a-valid-ssh-key"
	gw.mu.Unlock()
	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, writeBuf("bad-gw-key", testUnsignedCommitPayload("Signer Two", "two@example.com"))}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	var badKeyErr *InvalidGatewaySigningKeyError
	if !errors.As(err, &badKeyErr) || !errors.Is(err, ErrInvalidGatewaySigningKey) {
		t.Fatalf("bad gateway key RunSignHelper err = %v, want *InvalidGatewaySigningKeyError", err)
	}
}

func TestRunSignHelperUserProgramLookup(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not found")
	}
	dir := t.TempDir()
	personalKey := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(personalKey, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf := filepath.Join(dir, "buf")
	if err := os.WriteFile(buf, []byte("payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfLink := filepath.Join(dir, "gw-self-link")
	if err := os.Symlink(selfExe, selfLink); err != nil {
		t.Fatal(err)
	}

	writeCfg := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Create a repo with repo-local gpg.ssh.program.
	repoDir := filepath.Join(dir, "repo")
	initCmd := exec.Command(gitBin, "init", "-b", "main", repoDir)
	initCmd.Env = []string{"PATH=" + filepath.Dir(gitBin) + ":/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	cfgCmd := exec.Command(gitBin, "-C", repoDir, "config", "--local", "gpg.ssh.program", "/opt/repo-local/ssh-sign")
	cfgCmd.Env = initCmd.Env
	if out, err := cfgCmd.CombinedOutput(); err != nil {
		t.Fatalf("git config --local: %v\n%s", err, out)
	}

	globalProgCfg := writeCfg("global-prog.gitconfig", "[gpg \"ssh\"]\n\tprogram = /opt/1password/op-ssh-sign\n")
	selfExeCfg := writeCfg("self-exe.gitconfig", "[gpg \"ssh\"]\n\tprogram = "+selfExe+"\n")
	selfLinkCfg := writeCfg("self-link.gitconfig", "[gpg \"ssh\"]\n\tprogram = "+selfLink+"\n")

	gitPATH := filepath.Dir(gitBin) + ":/usr/bin:/bin"
	cases := []struct {
		name      string
		cwd       string
		globalCfg string
		args      []string
		extraEnv  []string
		wantProg  string
		wantCount string // expected GIT_CONFIG_COUNT in NativeEnv ("" means absent)
	}{
		{
			name:      "unset-falls-back-to-default",
			cwd:       dir,
			globalCfg: "/dev/null",
			args:      []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			extraEnv: []string{
				"GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=gpg.ssh.program",
				"GIT_CONFIG_VALUE_0=" + selfExe,
			},
			wantProg:  "",
			wantCount: "",
		},
		{
			name:      "global-config-program-personal-sign",
			cwd:       dir,
			globalCfg: globalProgCfg,
			args:      []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			extraEnv: []string{
				"GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=gpg.ssh.program",
				"GIT_CONFIG_VALUE_0=" + selfExe,
			},
			wantProg:  "/opt/1password/op-ssh-sign",
			wantCount: "",
		},
		{
			name:      "global-config-program-verify",
			cwd:       dir,
			globalCfg: globalProgCfg,
			args:      []string{"-Y", "verify", "-n", "git", "-f", "/tmp/allowed", "-I", "a@b", "-s", "/tmp/sig"},
			extraEnv: []string{
				"GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=gpg.ssh.program",
				"GIT_CONFIG_VALUE_0=" + selfExe,
			},
			wantProg:  "/opt/1password/op-ssh-sign",
			wantCount: "",
		},
		{
			name:      "repo-local-config-program",
			cwd:       repoDir,
			globalCfg: globalProgCfg,
			args:      []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			extraEnv: []string{
				"GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=gpg.ssh.program",
				"GIT_CONFIG_VALUE_0=" + selfExe,
			},
			wantProg:  "/opt/repo-local/ssh-sign",
			wantCount: "",
		},
		{
			name:      "caller-GIT_CONFIG_COUNT-program-preserved",
			cwd:       repoDir,
			globalCfg: globalProgCfg,
			args:      []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			extraEnv: []string{
				"GIT_CONFIG_COUNT=2",
				"GIT_CONFIG_KEY_0=gpg.ssh.program",
				"GIT_CONFIG_VALUE_0=/opt/env-caller/ssh-sign",
				"GIT_CONFIG_KEY_1=gpg.ssh.program",
				"GIT_CONFIG_VALUE_1=" + selfExe,
			},
			wantProg:  "/opt/env-caller/ssh-sign",
			wantCount: "1",
		},
		{
			name:      "parent-dash-c-via-GIT_CONFIG_PARAMETERS",
			cwd:       repoDir,
			globalCfg: globalProgCfg,
			args:      []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			extraEnv: []string{
				"GIT_CONFIG_PARAMETERS='gpg.ssh.program'='/opt/dash-c/ssh-sign'",
				"GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=gpg.ssh.program",
				"GIT_CONFIG_VALUE_0=" + selfExe,
			},
			wantProg:  "/opt/dash-c/ssh-sign",
			wantCount: "",
		},
		{
			name:      "self-path-avoids-recursion",
			cwd:       dir,
			globalCfg: selfExeCfg,
			args:      []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			wantProg:  "",
			wantCount: "",
		},
		{
			name:      "self-symlink-avoids-recursion",
			cwd:       dir,
			globalCfg: selfLinkCfg,
			args:      []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			wantProg:  "",
			wantCount: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := append([]string{
				"PATH=" + gitPATH,
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_CONFIG_GLOBAL=" + tc.globalCfg,
				"SSH_AUTH_SOCK=/tmp/agent.sock",
				EnvClientToken + "=should-be-scrubbed",
			}, tc.extraEnv...)
			res, err := RunSignHelper(context.Background(), tc.args, SignHelperOptions{
				Cwd:     tc.cwd,
				Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
				Environ: env,
			})
			if err != nil {
				t.Fatalf("RunSignHelper: %v", err)
			}
			if res.Action != SignHelperActionNative {
				t.Fatalf("Action = %v, want SignHelperActionNative", res.Action)
			}
			if res.NativeProgram != tc.wantProg {
				t.Fatalf("NativeProgram = %q, want %q", res.NativeProgram, tc.wantProg)
			}
			if _, leaked := lookupEnvSlice(res.NativeEnv, EnvClientToken); leaked {
				t.Fatalf("%s leaked into NativeEnv", EnvClientToken)
			}
			if sock, ok := lookupEnvSlice(res.NativeEnv, "SSH_AUTH_SOCK"); !ok || sock != "/tmp/agent.sock" {
				t.Fatalf("SSH_AUTH_SOCK = (%q, %v), want /tmp/agent.sock", sock, ok)
			}
			gotCount, hasCount := lookupEnvSlice(res.NativeEnv, "GIT_CONFIG_COUNT")
			if tc.wantCount == "" {
				if hasCount {
					t.Fatalf("GIT_CONFIG_COUNT = %q in NativeEnv, want absent", gotCount)
				}
			} else if !hasCount || gotCount != tc.wantCount {
				t.Fatalf("GIT_CONFIG_COUNT = (%q, %v), want %q", gotCount, hasCount, tc.wantCount)
			}
		})
	}
}

func TestRunSignHelperUnexpectedSentinelArgsTypedError(t *testing.T) {
	dir := t.TempDir()
	sentinelFile := filepath.Join(dir, "sentinel.key")
	if err := os.WriteFile(sentinelFile, []byte(" "+GitSigningKeySentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf := filepath.Join(dir, "buf")
	if err := os.WriteFile(buf, []byte("payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{"wrong-namespace-direct", []string{"-Y", "sign", "-n", "file", "-f", GitSigningKeySentinel, buf}},
		{"wrong-namespace-file", []string{"-Y", "sign", "-n", "file", "-f", sentinelFile, buf}},
		{"extra-option-direct", []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, "-Ohashalg=sha512", buf}},
		{"extra-option-file", []string{"-Y", "sign", "-n", "git", "-f", sentinelFile, "-U", "-Ofoo"}},
		{"missing-data-file-direct", []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel}},
		{"missing-data-file-file", []string{"-Y", "sign", "-n", "git", "-f", sentinelFile}},
		{"extra-positional", []string{"-Y", "sign", "-n", "git", "-f", GitSigningKeySentinel, buf, buf}},
		{"attached-Ysign", []string{"-Ysign", "-n", "git", "-f", GitSigningKeySentinel, buf}},
		{"attached-f-direct", []string{"-Y", "sign", "-n", "git", "-f" + GitSigningKeySentinel, buf}},
		{"attached-f-file", []string{"-Y", "sign", "-n", "git", "-f" + sentinelFile, buf}},
		{"bare-sentinel-without-f", []string{"-Y", "sign", "-n", "git", GitSigningKeySentinel, buf}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := RunSignHelper(context.Background(), tc.args, SignHelperOptions{
				Cwd:    dir,
				Getenv: func(string) string { return "" },
			})
			if err == nil {
				t.Fatalf("RunSignHelper(%v) unexpectedly succeeded with action=%v", tc.args, res.Action)
			}
			if res.Action != SignHelperActionDone || res.ExitCode == 0 {
				t.Fatalf("res = %+v, want Action=Done ExitCode!=0", res)
			}
			var unexpectedErr *UnexpectedSignHelperArgsError
			if !errors.As(err, &unexpectedErr) || !errors.Is(err, ErrUnexpectedSignHelperArgs) {
				t.Fatalf("err = %v, want *UnexpectedSignHelperArgsError", err)
			}
			if strings.Join(unexpectedErr.Args, "\x00") != strings.Join(tc.args, "\x00") {
				t.Fatalf("unexpectedErr.Args = %q, want %q", unexpectedErr.Args, tc.args)
			}
			if !strings.Contains(err.Error(), GitSigningKeySentinel) || !strings.Contains(err.Error(), strings.Join(tc.args, " ")) {
				t.Fatalf("err = %q, expected sentinel and args %q", err.Error(), strings.Join(tc.args, " "))
			}
		})
	}
}

func TestRunSignHelperNonSignActionsPassThroughWithoutReadingF(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not found")
	}
	dir := t.TempDir()
	sentinelFile := filepath.Join(dir, "sentinel.key")
	if err := os.WriteFile(sentinelFile, []byte(GitSigningKeySentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dir, "sig")
	if err := os.WriteFile(sig, []byte("sig\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"PATH=" + filepath.Dir(gitBin) + ":/usr/bin:/bin",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	getenv := func(k string) string { v, _ := lookupEnvSlice(env, k); return v }

	cases := []struct {
		name string
		args []string
	}{
		{"verify-sentinel-file", []string{"-Y", "verify", "-n", "git", "-f", sentinelFile, "-I", "a@b", "-s", sig}},
		{"verify-sentinel-literal", []string{"-Y", "verify", "-n", "git", "-f", GitSigningKeySentinel, "-I", "a@b", "-s", sig}},
		{"find-principals-sentinel-file", []string{"-Y", "find-principals", "-f", sentinelFile, "-s", sig}},
		{"check-novalidate-sentinel-file", []string{"-Y", "check-novalidate", "-n", "git", "-f", sentinelFile, "-s", sig}},
		{"match-principals-sentinel-file", []string{"-Y", "match-principals", "-f", sentinelFile, "-I", "a@b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := RunSignHelper(context.Background(), tc.args, SignHelperOptions{
				Cwd:     dir,
				Getenv:  getenv,
				Environ: env,
			})
			if err != nil {
				t.Fatalf("RunSignHelper(%v) err = %v, want nil passthrough", tc.args, err)
			}
			if res.Action != SignHelperActionNative {
				t.Fatalf("RunSignHelper(%v) action = %v, want SignHelperActionNative", tc.args, res.Action)
			}
		})
	}
}

func TestLookupUserSSHSignProgramTypedErrors(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not found")
	}
	dir := t.TempDir()
	personalKey := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(personalKey, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf := filepath.Join(dir, "buf")
	if err := os.WriteFile(buf, []byte("payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("exit-1-means-unset", func(t *testing.T) {
		env := []string{
			"PATH=" + filepath.Dir(gitBin) + ":/usr/bin:/bin",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		prog, err := lookupUserSSHSignProgram(context.Background(), dir, env, func(k string) string { v, _ := lookupEnvSlice(env, k); return v }, env)
		if err != nil || prog != "" {
			t.Fatalf("lookupUserSSHSignProgram unset = (%q, %v), want (\"\", nil)", prog, err)
		}
	})

	t.Run("git-not-found", func(t *testing.T) {
		emptyBin := filepath.Join(dir, "empty-bin")
		if err := os.Mkdir(emptyBin, 0o700); err != nil {
			t.Fatal(err)
		}
		env := []string{"PATH=" + emptyBin}
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf}, SignHelperOptions{
			Cwd:     dir,
			Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
			Environ: env,
		})
		if res.Action != SignHelperActionDone || res.ExitCode == 0 {
			t.Fatalf("res = %+v, want Action=Done ExitCode!=0", res)
		}
		var lookupErr *SignProgramLookupError
		if !errors.As(err, &lookupErr) || !errors.Is(err, ErrSignProgramLookup) || !errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("err = %v, want *SignProgramLookupError wrapping exec.ErrNotFound", err)
		}
		if !strings.Contains(err.Error(), "not found") {
			t.Fatalf("err = %q, want cause naming git not found", err.Error())
		}
	})

	t.Run("git-relative-path", func(t *testing.T) {
		relDir := filepath.Join(dir, "rel-path")
		if err := os.Mkdir(relDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(gitBin, filepath.Join(relDir, "git")); err != nil {
			t.Fatal(err)
		}
		t.Chdir(relDir)

		env := []string{
			"PATH=.",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		got, err := lookupUserSSHSignProgram(context.Background(), relDir, env, func(k string) string { v, _ := lookupEnvSlice(env, k); return v }, env)
		if err != nil || got != "" {
			t.Fatalf("lookupUserSSHSignProgram(PATH=.) = (%q, %v), want (\"\", nil)", got, err)
		}
	})

	t.Run("passed-git-bin-avoids-dot-path-repo-git", func(t *testing.T) {
		repoDir := filepath.Join(dir, "repo-with-fake-git")
		if err := os.Mkdir(repoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(repoDir, "fake-git-ran")
		fakeGit := filepath.Join(repoDir, "git")
		if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\necho PWNED > "+strconv.Quote(marker)+"\nexit 99\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(repoDir)

		env := []string{
			"PATH=.:" + filepath.Dir(gitBin),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			envGitBin + "=" + gitBin,
		}
		res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf}, SignHelperOptions{
			Cwd:     repoDir,
			Environ: env,
		})
		if err != nil {
			t.Fatalf("RunSignHelper with %s: %v", envGitBin, err)
		}
		if res.Action != SignHelperActionNative {
			t.Fatalf("Action = %v, want SignHelperActionNative", res.Action)
		}
		if _, leaked := lookupEnvSlice(res.NativeEnv, envGitBin); leaked {
			t.Fatalf("%s leaked into NativeEnv", envGitBin)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("repo-supplied fake git was executed (marker stat err=%v)", err)
		}
	})

	t.Run("relative-passed-git-bin-rejected", func(t *testing.T) {
		env := []string{
			"PATH=" + filepath.Dir(gitBin),
			envGitBin + "=./git",
		}
		_, err := lookupUserSSHSignProgram(context.Background(), dir, env, func(k string) string { v, _ := lookupEnvSlice(env, k); return v }, env)
		var lookupErr *SignProgramLookupError
		var gitBinErr *InvalidGitBinError
		if !errors.As(err, &lookupErr) || !errors.Is(err, ErrSignProgramLookup) ||
			!errors.Is(err, ErrInvalidGitBin) || !errors.As(err, &gitBinErr) || gitBinErr.Reason != GitBinReasonNotAbsolute {
			t.Fatalf("err = %v, want *SignProgramLookupError wrapping *InvalidGitBinError(NotAbsolute)", err)
		}
	})

	t.Run("routed-invalid-git-bin-fails-typed-without-path-fallback", func(t *testing.T) {
		selfExe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		selfLinkDir := filepath.Join(dir, "self-link-dir")
		if err := os.Mkdir(selfLinkDir, 0o700); err != nil {
			t.Fatal(err)
		}
		selfLink := filepath.Join(selfLinkDir, "git")
		if err := os.Symlink(selfExe, selfLink); err != nil {
			t.Fatal(err)
		}

		fakePathDir := filepath.Join(dir, "routed-fake-path")
		if err := os.Mkdir(fakePathDir, 0o700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, "routed-fallback-git-ran")
		fakeGit := filepath.Join(fakePathDir, "git")
		if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\necho FALLBACK > "+strconv.Quote(marker)+"\nexit 99\n"), 0o700); err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name       string
			extraEnv   []string
			wantReason GitBinErrorReason
		}{
			{
				name:       "missing",
				extraEnv:   []string{envGitRouted + "=1"},
				wantReason: GitBinReasonMissing,
			},
			{
				name:       "missing-empty-routed-marker",
				extraEnv:   []string{envGitRouted + "="},
				wantReason: GitBinReasonMissing,
			},
			{
				name:       "empty",
				extraEnv:   []string{envGitRouted + "=1", envGitBin + "="},
				wantReason: GitBinReasonEmpty,
			},
			{
				name:       "not-absolute",
				extraEnv:   []string{envGitRouted + "=1", envGitBin + "=./git"},
				wantReason: GitBinReasonNotAbsolute,
			},
			{
				name:       "self-exe",
				extraEnv:   []string{envGitRouted + "=1", envGitBin + "=" + selfExe},
				wantReason: GitBinReasonResolvesToSelf,
			},
			{
				name:       "self-symlink",
				extraEnv:   []string{envGitRouted + "=1", envGitBin + "=" + selfLink},
				wantReason: GitBinReasonResolvesToSelf,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := append([]string{
					"PATH=" + fakePathDir + ":" + filepath.Dir(gitBin),
					"GIT_CONFIG_NOSYSTEM=1",
					"GIT_CONFIG_GLOBAL=/dev/null",
				}, tc.extraEnv...)
				res, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf}, SignHelperOptions{
					Cwd:     dir,
					Environ: env,
				})
				if res.Action != SignHelperActionDone || res.ExitCode == 0 {
					t.Fatalf("res = %+v, want Action=Done ExitCode!=0", res)
				}
				var lookupErr *SignProgramLookupError
				var gitBinErr *InvalidGitBinError
				if !errors.As(err, &lookupErr) || !errors.Is(err, ErrSignProgramLookup) ||
					!errors.Is(err, ErrInvalidGitBin) || !errors.As(err, &gitBinErr) ||
					gitBinErr.Reason != tc.wantReason {
					t.Fatalf("err = %v, want *SignProgramLookupError wrapping *InvalidGitBinError(reason=%d)", err, tc.wantReason)
				}
				if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("helper searched PATH fallback git (stat err=%v)", statErr)
				}
			})
		}
	})

	t.Run("broken-git-config-exit-128", func(t *testing.T) {
		brokenCfg := filepath.Join(dir, "broken.gitconfig")
		if err := os.WriteFile(brokenCfg, []byte("[gpg \"ssh\"\n\tprogram = /bin/true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := []string{
			"PATH=" + filepath.Dir(gitBin) + ":/usr/bin:/bin",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=" + brokenCfg,
		}
		_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf}, SignHelperOptions{
			Cwd:     dir,
			Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
			Environ: env,
		})
		var lookupErr *SignProgramLookupError
		if !errors.As(err, &lookupErr) || !errors.Is(err, ErrSignProgramLookup) {
			t.Fatalf("err = %v, want *SignProgramLookupError", err)
		}
		if lookupErr.ExitCode != 128 {
			t.Fatalf("ExitCode = %d, want 128 (err=%v)", lookupErr.ExitCode, err)
		}
		if got, want := FormatClientError(err), "look up user gpg.ssh.program: git config exited with status 128"; got != want {
			t.Fatalf("FormatClientError = %q, want %q", got, want)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		slowBin := filepath.Join(dir, "slow-bin")
		if err := os.Mkdir(slowBin, 0o700); err != nil {
			t.Fatal(err)
		}
		slowGit := filepath.Join(slowBin, "git")
		if err := os.WriteFile(slowGit, []byte("#!/bin/sh\nexec sleep 5\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		env := []string{"PATH=" + slowBin + ":/usr/bin:/bin"}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := lookupUserSSHSignProgram(ctx, dir, env, func(k string) string { v, _ := lookupEnvSlice(env, k); return v }, env)
		var lookupErr *SignProgramLookupError
		if !errors.As(err, &lookupErr) || !errors.Is(err, ErrSignProgramLookup) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want *SignProgramLookupError wrapping DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("err = %q, want timed out cause", err.Error())
		}
	})
}

func TestParseSigningPublicKeyNoAlgorithmValidation(t *testing.T) {
	// Parse Ed25519 key.
	edAuth := testSigningPublicKey(t)
	if pub, err := parseSigningPublicKey([]byte(edAuth)); err != nil || pub.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("parseSigningPublicKey(ed25519) = (%v, %v)", pub, err)
	}

	// Parse a 2048-bit RSA key (below sshpolicy's 3072-bit server floor) without
	// client-side algorithm/size rejection.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaAuth := ssh.MarshalAuthorizedKey(rsaPub)
	if pub, err := parseSigningPublicKey(rsaAuth); err != nil || pub.Type() != ssh.KeyAlgoRSA {
		t.Fatalf("parseSigningPublicKey(rsa-2048) = (%v, %v), want parsed ssh-rsa key", pub, err)
	}

	// Empty, malformed, and multi-key inputs still fail to parse.
	for _, bad := range []string{"", "   \n", "not-a-key", edAuth + "\n" + edAuth + "\n"} {
		if pub, err := parseSigningPublicKey([]byte(bad)); err == nil {
			t.Fatalf("parseSigningPublicKey(%q) = %v, want error", bad, pub)
		}
	}
}

func TestIsGPGSSHProgramKey(t *testing.T) {
	for key, want := range map[string]bool{
		"gpg.ssh.program":   true,
		"GPG.ssh.PROGRAM":   true,
		"gpg.SSH.program":   false, // git treats the subsection case-sensitively
		"gpg.program":       false,
		"gpg.ssh.x.program": false,
		"gpgssh.program":    false,
	} {
		if got := isGPGSSHProgramKey(key); got != want {
			t.Errorf("isGPGSSHProgramKey(%q) = %v, want %v", key, got, want)
		}
	}
}
