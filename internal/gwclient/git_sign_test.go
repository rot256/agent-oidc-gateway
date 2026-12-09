package gwclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestPrependGitConfigEnvPreservesCallerPrecedence(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=user.name",
		"GIT_CONFIG_VALUE_0=Caller Name",
		"GIT_CONFIG_KEY_1=url.ssh://custom/.insteadOf",
		"GIT_CONFIG_VALUE_1=https://github.com/",
	}
	prepended, err := PrependGitConfigEnv(base, []GitConfigEntry{
		{Key: "user.name", Value: "Gateway Name"},
		{Key: "commit.gpgSign", Value: "true"},
	})
	if err != nil {
		t.Fatalf("PrependGitConfigEnv: %v", err)
	}
	gotCount, _ := lookupEnvSlice(prepended, "GIT_CONFIG_COUNT")
	if gotCount != "4" {
		t.Fatalf("GIT_CONFIG_COUNT = %q, want 4", gotCount)
	}
	want := [][2]string{
		{"user.name", "Gateway Name"},
		{"commit.gpgSign", "true"},
		{"user.name", "Caller Name"},
		{"url.ssh://custom/.insteadOf", "https://github.com/"},
	}
	for i, w := range want {
		k, okK := lookupEnvSlice(prepended, "GIT_CONFIG_KEY_"+string(rune('0'+i)))
		v, okV := lookupEnvSlice(prepended, "GIT_CONFIG_VALUE_"+string(rune('0'+i)))
		if !okK || !okV || k != w[0] || v != w[1] {
			t.Fatalf("entry %d = (%q=%q), want (%q=%q)", i, k, v, w[0], w[1])
		}
	}

	// Appending insteadOf afterwards places gw's insteadOf AFTER caller's
	// insteadOf so caller keeps equal-length tie precedence.
	finalEnv, err := AppendGitConfigEnv(prepended, []GitConfigEntry{
		{Key: "url." + GitGatewayAliasPrefix + ".insteadOf", Value: "https://github.com/"},
	})
	if err != nil {
		t.Fatalf("AppendGitConfigEnv: %v", err)
	}
	if c, _ := lookupEnvSlice(finalEnv, "GIT_CONFIG_COUNT"); c != "5" {
		t.Fatalf("final GIT_CONFIG_COUNT = %q, want 5", c)
	}
	if k, _ := lookupEnvSlice(finalEnv, "GIT_CONFIG_KEY_4"); k != "url."+GitGatewayAliasPrefix+".insteadOf" {
		t.Fatalf("GIT_CONFIG_KEY_4 = %q", k)
	}

	// Huge sparse GIT_CONFIG_COUNT must stay O(len(environ)) and preserve holes.
	huge := []string{
		"GIT_CONFIG_COUNT=2000000000",
		"GIT_CONFIG_KEY_0=user.name",
	}
	shifted, err := PrependGitConfigEnv(huge, []GitConfigEntry{
		{Key: "gpg.format", Value: "ssh"},
		{Key: "commit.gpgSign", Value: "true"},
	})
	if err != nil {
		t.Fatalf("PrependGitConfigEnv huge: %v", err)
	}
	if c, _ := lookupEnvSlice(shifted, "GIT_CONFIG_COUNT"); c != "2000000002" {
		t.Fatalf("huge GIT_CONFIG_COUNT = %q, want 2000000002", c)
	}
	if k, ok := lookupEnvSlice(shifted, "GIT_CONFIG_KEY_2"); !ok || k != "user.name" {
		t.Fatalf("shifted KEY_2 = (%q, %v), want (user.name, true)", k, ok)
	}
	if _, ok := lookupEnvSlice(shifted, "GIT_CONFIG_VALUE_2"); ok {
		t.Fatal("missing VALUE_0 hole was unexpectedly filled")
	}

	// Invalid caller GIT_CONFIG_COUNT fails without mutating.
	if _, err := PrependGitConfigEnv([]string{"GIT_CONFIG_COUNT=bogus"}, []GitConfigEntry{{Key: "a", Value: "b"}}); err == nil {
		t.Fatal("expected error for invalid GIT_CONFIG_COUNT")
	}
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
			rawJSON:  `{"live_grants":[{"permission":"github:read","target":"o/r"},{"permission":"sign:commit"}]}`,
			wantSign: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var caps CapabilitiesResponse
			if err := json.Unmarshal([]byte(tc.rawJSON), &caps); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			got, err := inspectSignCommitGrant(caps.LiveGrants)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("inspectSignCommitGrant = (%v, nil), want error containing %q", got, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), tc.wantRemed) {
					t.Fatalf("err = %q, want %q and %q", err.Error(), tc.wantErr, tc.wantRemed)
				}
				return
			}
			if err != nil {
				t.Fatalf("inspectSignCommitGrant unexpected err: %v", err)
			}
			if got != tc.wantSign {
				t.Fatalf("inspectSignCommitGrant = %v, want %v", got, tc.wantSign)
			}
		})
	}
}

func TestPrepareGitExecEmptyGWDirVsUnset(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	ceiling := "GW_CEILING_DIRECTORIES=" + root

	// Genuinely unset GW_DIR in a directory with no .gw -> case (a) plain git.
	unsetEnv := []string{ceiling}
	if _, err := PrepareGitExec(context.Background(), []string{"--version"}, GitExecOptions{
		Cwd:     work,
		Getenv:  func(k string) string { v, _ := lookupEnvSlice(unsetEnv, k); return v },
		Environ: unsetEnv,
	}); err != nil {
		t.Fatalf("PrepareGitExec with unset GW_DIR failed: %v", err)
	}

	// Explicitly set but empty GW_DIR -> MUST stop with clear remedy.
	emptyEnv := []string{ceiling, EnvDir + "="}
	_, err := PrepareGitExec(context.Background(), []string{"--version"}, GitExecOptions{
		Cwd:     work,
		Getenv:  func(k string) string { v, _ := lookupEnvSlice(emptyEnv, k); return v },
		Environ: emptyEnv,
	})
	if err == nil {
		t.Fatal("PrepareGitExec unexpectedly succeeded with empty GW_DIR=")
	}
	if !strings.Contains(err.Error(), "GW_DIR is empty") || !strings.Contains(err.Error(), "unset it") {
		t.Fatalf("empty GW_DIR error = %q, want empty diagnostic and unset remedy", err.Error())
	}
}

func TestDiscoverCandidateDisappearedFailsClosed(t *testing.T) {
	root := t.TempDir()
	outerDir := filepath.Join(root, "outer")
	innerDir := filepath.Join(outerDir, "inner")
	if err := os.MkdirAll(innerDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Create an outer workspace AND an inner workspace.
	outerWS, err := ResolveForInit(context.Background(), outerDir, func(string) string { return "" })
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

	// Recreate inner .gw and verify PrepareGitExec also fails closed (never falls
	// back to plain git or silently walks up to outer .gw).
	innerWS2, err := ResolveForInit(context.Background(), innerDir, innerInitGetenv)
	if err != nil {
		t.Fatalf("recreate inner: %v", err)
	}
	_ = innerWS2.Close()

	_, err = PrepareGitExec(context.Background(), []string{"--version"}, GitExecOptions{
		Cwd:     innerDir,
		Getenv:  getenv,
		Environ: env,
	})
	if err == nil {
		t.Fatal("PrepareGitExec unexpectedly fell back to plain git when discovered candidate disappeared")
	}
	if !errors.Is(err, ErrWorkspaceDisappeared) {
		t.Fatalf("PrepareGitExec disappeared candidate error = %v, want ErrWorkspaceDisappeared", err)
	}
	if strings.Contains(err.Error(), "fix workspace permissions") {
		t.Fatalf("PrepareGitExec appended duplicate fallback hint to already-hinted error: %q", err.Error())
	}
}

func TestBuildRoutedGitEnvLeavesInvalidGitConfigCountUntouched(t *testing.T) {
	signEntries := []GitConfigEntry{
		{Key: "gpg.format", Value: "ssh"},
		{Key: "gpg.ssh.program", Value: "/usr/bin/gw"},
		{Key: "user.signingKey", Value: "key::ssh-ed25519 AAAA"},
	}
	for _, badCount := range []string{"bogus", "-1", "2147483647", "2147483644"} {
		env := []string{"PATH=/usr/bin", "GIT_CONFIG_COUNT=" + badCount}
		out := buildRoutedGitEnv(env, t.TempDir(), func(string) string { return "" }, "'/usr/bin/gw' --gw-ssh", transientSigningConfig{
			prependEntries: signEntries,
			genID:          "gen1",
			origSSHProgram: "/opt/op-ssh-sign",
		})
		if got, ok := lookupEnvSlice(out, "GIT_CONFIG_COUNT"); !ok || got != badCount {
			t.Fatalf("GIT_CONFIG_COUNT=%q changed to (%q, %v)", badCount, got, ok)
		}
		if _, ok := lookupEnvSlice(out, envGitSignGen); ok {
			t.Fatalf("GIT_CONFIG_COUNT=%q unexpectedly set %s", badCount, envGitSignGen)
		}
		if _, ok := lookupEnvSlice(out, envGitOrigSSHProgram); ok {
			t.Fatalf("GIT_CONFIG_COUNT=%q unexpectedly set %s", badCount, envGitOrigSSHProgram)
		}
		for _, kv := range out {
			if strings.HasPrefix(kv, "GIT_CONFIG_KEY_") || strings.HasPrefix(kv, "GIT_CONFIG_VALUE_") {
				t.Fatalf("GIT_CONFIG_COUNT=%q unexpectedly added config entry %q", badCount, kv)
			}
		}
	}

	// Without signing entries, invalid GIT_CONFIG_COUNT also passes through untouched.
	out := buildRoutedGitEnv([]string{"PATH=/usr/bin", "GIT_CONFIG_COUNT=bogus"}, t.TempDir(), func(string) string { return "" }, "'/usr/bin/gw' --gw-ssh", transientSigningConfig{})
	if got, ok := lookupEnvSlice(out, "GIT_CONFIG_COUNT"); !ok || got != "bogus" {
		t.Fatalf("without signEntries GIT_CONFIG_COUNT = (%q, %v), want bogus", got, ok)
	}
}

func TestResolveTransientSigningConfigTimeoutRemedy(t *testing.T) {
	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	if err := os.Mkdir(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ws, err := ResolveForInit(context.Background(), wsDir, func(string) string { return "" })
	if err != nil {
		t.Fatalf("ResolveForInit: %v", err)
	}
	defer ws.Close()

	// Hold an exclusive workspace lock so LoadCurrentGenerationContext blocks until deadline.
	lock, err := ws.LockExclusive()
	if err != nil {
		t.Fatalf("LockExclusive: %v", err)
	}
	defer lock.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	env := []string{"GW_CEILING_DIRECTORIES=" + root}
	_, err = resolveTransientSigningConfig(ctx, nil, GitExecOptions{
		Cwd:     wsDir,
		Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
		Environ: env,
	})
	if err == nil {
		t.Fatal("resolveTransientSigningConfig unexpectedly succeeded while workspace lock was held")
	}
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "concurrent gw command") {
		t.Fatalf("lock timeout error = %q, want DeadlineExceeded and concurrent gw command remedy", err.Error())
	}
}

func TestGitPreflightAndGetCapabilitiesUseSharedLockWhenUnchanged(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	gw.mu.Lock()
	gw.liveGrants = []RequestPairResult{{Permission: "github:read", Target: "acme/widgets"}}
	gw.mu.Unlock()

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")

	initRes, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "git-lock",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	CacheCapabilitiesBestEffort(context.Background(), workDir, gw.envNoToken(gwDir), gw.Now)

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
	if err := sess.UpdateEnrollmentExpiresAtContext(preflightCtx, initRes.EnrollmentExpiresAt); err != nil {
		t.Fatalf("UpdateEnrollmentExpiresAtContext(unchanged) blocked under concurrent shared lock: %v", err)
	}

	// Change enrollment_expires_at on the gateway, release LOCK_SH, and verify
	// GetCapabilities upgrades to LOCK_EX and persists the new deadline.
	gw.mu.Lock()
	gw.maxAge = 20 * 24 * time.Hour
	gw.mu.Unlock()
	wantNewExp := baseNow.Add(20 * 24 * time.Hour)

	_ = shLock.Unlock()
	locked = false

	caps, err := sess.GetCapabilities(context.Background())
	if err != nil {
		t.Fatalf("GetCapabilities after maxAge change: %v", err)
	}
	if !caps.EnrollmentExpiresAt.Equal(wantNewExp) {
		t.Fatalf("caps.EnrollmentExpiresAt = %s, want %s", caps.EnrollmentExpiresAt, wantNewExp)
	}
	reloaded, err := readerWS.LoadCurrentGeneration()
	if err != nil {
		t.Fatalf("LoadCurrentGeneration: %v", err)
	}
	if !reloaded.EnrollmentExpiresAt.Equal(wantNewExp) {
		t.Fatalf("persisted EnrollmentExpiresAt = %s, want %s", reloaded.EnrollmentExpiresAt, wantNewExp)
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
		{name: "UnsupportedSignPayloadError tag", err: &UnsupportedSignPayloadError{Kind: SignPayloadTag}, want: true},
		{name: "UnsupportedSignPayloadError invalid", err: &UnsupportedSignPayloadError{Kind: SignPayloadInvalid}, want: false},
		{name: "CommitIdentityMismatchError", err: &CommitIdentityMismatchError{WantName: "A", WantEmail: "a@example.com"}, want: true},
		{name: "SigningNotConfiguredError", err: &SigningNotConfiguredError{}, want: true},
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

func TestResolveTransientSigningConfigIgnoresSemicolonInPath(t *testing.T) {
	// A rejected GW_DIR whose path literally contains "; " must still get the
	// fallback remediation hint because hint detection uses typed errors rather
	// than matching "; " in error text.
	badDir := filepath.Join(t.TempDir(), "dir; with semicolon", ".gw")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	env := []string{EnvDir + "=" + badDir}
	_, err := resolveTransientSigningConfig(context.Background(), nil, GitExecOptions{
		Cwd:     t.TempDir(),
		Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
		Environ: env,
	})
	if err == nil {
		t.Fatal("resolveTransientSigningConfig unexpectedly succeeded for non-0700 GW_DIR")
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
			if got["gpg.format"] != "ssh" ||
				got["gpg.ssh.program"] == "" ||
				got["gpg.ssh.defaultKeyCommand"] != shellQuote(got["gpg.ssh.program"])+" "+GitDefaultSigningKeyInternalFlag {
				t.Fatalf("unexpected signing config entries: %+v", got)
			}
			for _, forbidden := range []string{"user.signingKey", "user.name", "user.email", "commit.gpgSign", "tag.gpgSign", "push.gpgSign"} {
				if _, ok := got[forbidden]; ok {
					t.Fatalf("PrepareGitExec must not inject %s (got %q)", forbidden, got[forbidden])
				}
			}
			allowedKeys := map[string]bool{
				"gpg.format":                true,
				"gpg.ssh.program":           true,
				"gpg.ssh.defaultKeyCommand": true,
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
			name: "signed-tag",
			payload: []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
				"type commit\n" +
				"tag v1.0.0\n" +
				"tagger Gateway Signer <signer@example.com> 1700000000 +0000\n\n" +
				"release v1.0.0\n"),
			wantTarget:  ErrTagSigningUnsupported,
			wantSubstrs: []string{"tag signing", "--no-sign", "tag.gpgSign=false"},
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
				if !errors.Is(err, sshpolicy.ErrInvalidCommit) {
					t.Fatalf("err = %v, want errors.Is(_, sshpolicy.ErrInvalidCommit)", err)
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
			for _, want := range []string{"commit signing", "gw request sign:commit", "git commit --no-gpg-sign", "commit.gpgSign=false"} {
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

func TestExtractGitConfigFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "plain-subcmd",
			args: []string{"commit", "-S", "-m", "hi"},
			want: nil,
		},
		{
			name: "C-c-config-env-git-dir-bare",
			args: []string{"-P", "-C", "/repo", "-c", "gpg.format=openpgp", "--config-env=gpg.ssh.program=MY_PROG", "--git-dir=/g", "--work-tree", "/w", "--bare", "commit", "-c", "ignored"},
			want: []string{"-C", "/repo", "-c", "gpg.format=openpgp", "--config-env=gpg.ssh.program=MY_PROG", "--git-dir=/g", "--work-tree", "/w", "--bare"},
		},
		{
			name: "stops-at-double-dash",
			args: []string{"-c", "a=b", "--", "-c", "c=d"},
			want: []string{"-c", "a=b"},
		},
		{
			name: "skips-namespace-and-no-pager",
			args: []string{"--no-pager", "--namespace", "ns", "-c", "gpg.format=x509", "status"},
			want: []string{"-c", "gpg.format=x509"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractGitConfigFlags(tc.args)
			if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
				t.Fatalf("extractGitConfigFlags(%q) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}

func TestPrepareGitExecPreservesUserSigningConfig(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "user-cfg",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	gw.svc.Lock()
	gw.capsHits.Store(0)
	gw.requestHits.Store(0)

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfLink := filepath.Join(workDir, "gw-link")
	if err := os.Symlink(selfExe, selfLink); err != nil {
		t.Fatal(err)
	}

	readPlanConfig := func(t *testing.T, plan GitExecPlan) map[string]string {
		t.Helper()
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
		return got
	}

	writeCfg := func(name, body string) string {
		p := filepath.Join(workDir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	runCase := func(t *testing.T, cfgPath string, args []string, extraEnv ...string) GitExecPlan {
		t.Helper()
		env := append([]string{
			"PATH=/usr/bin:/bin",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=" + cfgPath,
			EnvDir + "=" + gwDir,
		}, extraEnv...)
		plan, err := PrepareGitExec(context.Background(), args, GitExecOptions{
			Cwd:     workDir,
			Getenv:  func(k string) string { v, _ := lookupEnvSlice(env, k); return v },
			Environ: env,
			Now:     gw.Now,
		})
		if err != nil {
			t.Fatalf("PrepareGitExec: %v", err)
		}
		return plan
	}

	t.Run("default-unset", func(t *testing.T) {
		plan := runCase(t, "/dev/null", []string{"status"})
		got := readPlanConfig(t, plan)
		if got["gpg.format"] != "ssh" || got["gpg.ssh.program"] == "" || got["gpg.ssh.defaultKeyCommand"] == "" {
			t.Fatalf("default case missing expected signing entries: %+v", got)
		}
		if v, ok := lookupEnvSlice(plan.Env, envGitOrigSSHProgram); ok {
			t.Fatalf("default case unexpectedly set %s=%q", envGitOrigSSHProgram, v)
		}
	})

	t.Run("user-defaultKeyCommand-in-global-config", func(t *testing.T) {
		cfg := writeCfg("dkc.gitconfig", "[gpg \"ssh\"]\n\tdefaultKeyCommand = echo key::ssh-ed25519 AAAA\n")
		plan := runCase(t, cfg, []string{"commit", "-S"})
		got := readPlanConfig(t, plan)
		if _, ok := got["gpg.ssh.defaultKeyCommand"]; ok {
			t.Fatalf("overrode user gpg.ssh.defaultKeyCommand: %+v", got)
		}
		if got["gpg.format"] != "ssh" || got["gpg.ssh.program"] == "" {
			t.Fatalf("expected gpg.format=ssh and gpg.ssh.program: %+v", got)
		}
	})

	t.Run("user-defaultKeyCommand-via-dash-c", func(t *testing.T) {
		plan := runCase(t, "/dev/null", []string{"-c", "gpg.ssh.defaultKeyCommand=ssh-add -L", "commit", "-S"})
		got := readPlanConfig(t, plan)
		if _, ok := got["gpg.ssh.defaultKeyCommand"]; ok {
			t.Fatalf("overrode -c gpg.ssh.defaultKeyCommand: %+v", got)
		}
	})

	t.Run("user-gpg-ssh-program-in-global-config", func(t *testing.T) {
		cfg := writeCfg("prog.gitconfig", "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tprogram = /opt/1password/op-ssh-sign\n")
		plan := runCase(t, cfg, []string{"commit", "-S"})
		got := readPlanConfig(t, plan)
		if _, ok := got["gpg.format"]; ok {
			t.Fatalf("unexpectedly injected gpg.format when already set: %+v", got)
		}
		if got["gpg.ssh.program"] == "" || got["gpg.ssh.program"] == "/opt/1password/op-ssh-sign" {
			t.Fatalf("expected gpg.ssh.program=gw, got %q", got["gpg.ssh.program"])
		}
		if orig, ok := lookupEnvSlice(plan.Env, envGitOrigSSHProgram); !ok || orig != "/opt/1password/op-ssh-sign" {
			t.Fatalf("%s = (%q, %v), want /opt/1password/op-ssh-sign", envGitOrigSSHProgram, orig, ok)
		}
	})

	t.Run("user-gpg-ssh-program-in-GIT_CONFIG_COUNT", func(t *testing.T) {
		plan := runCase(t, "/dev/null", []string{"commit", "-S"},
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=gpg.ssh.program",
			"GIT_CONFIG_VALUE_0=/opt/custom/ssh-sign",
		)
		got := readPlanConfig(t, plan)
		// Last entry wins for gpg.ssh.program so gw intercepts gw:gateway while
		// forwarding non-sentinel invocations via envGitOrigSSHProgram.
		if got["gpg.ssh.program"] == "/opt/custom/ssh-sign" || got["gpg.ssh.program"] == "" {
			t.Fatalf("expected gw to take gpg.ssh.program, got %q", got["gpg.ssh.program"])
		}
		if orig, ok := lookupEnvSlice(plan.Env, envGitOrigSSHProgram); !ok || orig != "/opt/custom/ssh-sign" {
			t.Fatalf("%s = (%q, %v), want /opt/custom/ssh-sign", envGitOrigSSHProgram, orig, ok)
		}
	})

	t.Run("user-gpg-ssh-program-resolves-to-self-avoids-recursion", func(t *testing.T) {
		for _, selfPath := range []string{selfExe, selfLink} {
			cfg := writeCfg("self-"+filepath.Base(selfPath)+".gitconfig", "[gpg \"ssh\"]\n\tprogram = "+selfPath+"\n")
			plan := runCase(t, cfg, []string{"commit", "-S"})
			if orig, ok := lookupEnvSlice(plan.Env, envGitOrigSSHProgram); ok {
				t.Fatalf("self gpg.ssh.program %q unexpectedly set %s=%q", selfPath, envGitOrigSSHProgram, orig)
			}
		}
	})

	for _, fmtVal := range []string{"openpgp", "x509"} {
		t.Run("user-gpg-format-"+fmtVal+"-global", func(t *testing.T) {
			cfg := writeCfg(fmtVal+".gitconfig", "[gpg]\n\tformat = "+fmtVal+"\n")
			plan := runCase(t, cfg, []string{"commit", "-S"})
			got := readPlanConfig(t, plan)
			if _, ok := got["gpg.format"]; ok {
				t.Fatalf("overrode user gpg.format=%s: %+v", fmtVal, got)
			}
		})
		t.Run("user-gpg-format-"+fmtVal+"-dash-c", func(t *testing.T) {
			plan := runCase(t, "/dev/null", []string{"-c", "gpg.format=" + fmtVal, "commit", "-S"})
			got := readPlanConfig(t, plan)
			if _, ok := got["gpg.format"]; ok {
				t.Fatalf("overrode -c gpg.format=%s: %+v", fmtVal, got)
			}
		})
	}

	if gw.capsHits.Load() != 0 || gw.requestHits.Load() != 0 {
		t.Fatalf("PrepareGitExec contacted gateway while reading user config: caps=%d reqs=%d",
			gw.capsHits.Load(), gw.requestHits.Load())
	}
}

func TestRunSignHelperOrigSSHProgramPassthrough(t *testing.T) {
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

	cases := []struct {
		name     string
		args     []string
		origProg string
		wantProg string
	}{
		{
			name:     "unset-falls-back-to-default",
			args:     []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			origProg: "",
			wantProg: "",
		},
		{
			name:     "custom-program-personal-sign",
			args:     []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			origProg: "/opt/1password/op-ssh-sign",
			wantProg: "/opt/1password/op-ssh-sign",
		},
		{
			name:     "custom-program-verify",
			args:     []string{"-Y", "verify", "-n", "git", "-f", "/tmp/allowed", "-I", "a@b", "-s", "/tmp/sig"},
			origProg: "/opt/1password/op-ssh-sign",
			wantProg: "/opt/1password/op-ssh-sign",
		},
		{
			name:     "self-path-avoids-recursion",
			args:     []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			origProg: selfExe,
			wantProg: "",
		},
		{
			name:     "self-symlink-avoids-recursion",
			args:     []string{"-Y", "sign", "-n", "git", "-f", personalKey, buf},
			origProg: selfLink,
			wantProg: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				"PATH=/usr/bin:/bin",
				"SSH_AUTH_SOCK=/tmp/agent.sock",
				EnvClientToken + "=should-be-scrubbed",
			}
			if tc.origProg != "" {
				env = append(env, envGitOrigSSHProgram+"="+tc.origProg)
			}
			res, err := RunSignHelper(context.Background(), tc.args, SignHelperOptions{
				Cwd:     dir,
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
			if _, leaked := lookupEnvSlice(res.NativeEnv, envGitOrigSSHProgram); leaked {
				t.Fatalf("%s leaked into NativeEnv", envGitOrigSSHProgram)
			}
			if _, leaked := lookupEnvSlice(res.NativeEnv, EnvClientToken); leaked {
				t.Fatalf("%s leaked into NativeEnv", EnvClientToken)
			}
			if sock, ok := lookupEnvSlice(res.NativeEnv, "SSH_AUTH_SOCK"); !ok || sock != "/tmp/agent.sock" {
				t.Fatalf("SSH_AUTH_SOCK = (%q, %v), want /tmp/agent.sock", sock, ok)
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
		{"verify-action-direct", []string{"-Y", "verify", "-n", "git", "-f", GitSigningKeySentinel, "-I", "a@b", "-s", buf}},
		{"verify-action-file", []string{"-Y", "verify", "-n", "git", "-f", sentinelFile, "-I", "a@b", "-s", buf}},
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
