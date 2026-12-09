package gwclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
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
		out := buildRoutedGitEnv(env, t.TempDir(), func(string) string { return "" }, "'/usr/bin/gw' --gw-ssh", signEntries, "gen1")
		if got, ok := lookupEnvSlice(out, "GIT_CONFIG_COUNT"); !ok || got != badCount {
			t.Fatalf("GIT_CONFIG_COUNT=%q changed to (%q, %v)", badCount, got, ok)
		}
		if _, ok := lookupEnvSlice(out, envGitSignGen); ok {
			t.Fatalf("GIT_CONFIG_COUNT=%q unexpectedly set %s", badCount, envGitSignGen)
		}
		for _, kv := range out {
			if strings.HasPrefix(kv, "GIT_CONFIG_KEY_") || strings.HasPrefix(kv, "GIT_CONFIG_VALUE_") {
				t.Fatalf("GIT_CONFIG_COUNT=%q unexpectedly added config entry %q", badCount, kv)
			}
		}
	}

	// Without signing entries, invalid GIT_CONFIG_COUNT also passes through untouched.
	out := buildRoutedGitEnv([]string{"PATH=/usr/bin", "GIT_CONFIG_COUNT=bogus"}, t.TempDir(), func(string) string { return "" }, "'/usr/bin/gw' --gw-ssh", nil, "")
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
	_, _, err = resolveTransientSigningConfig(ctx, GitExecOptions{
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
		{name: "UnsupportedSignPayloadError push cert", err: &UnsupportedSignPayloadError{Kind: SignPayloadPushCert}, want: true},
		{name: "UnsupportedSignPayloadError tag", err: &UnsupportedSignPayloadError{Kind: SignPayloadTag}, want: true},
		{name: "UnsupportedSignPayloadError invalid", err: &UnsupportedSignPayloadError{Kind: SignPayloadInvalid}, want: false},
		{name: "SigningCacheStaleError", err: &SigningCacheStaleError{}, want: true},
		{name: "SigningKeyMismatchError", err: &SigningKeyMismatchError{}, want: true},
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
	_, _, err := resolveTransientSigningConfig(context.Background(), GitExecOptions{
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
			pub := testSigningPublicKey(t)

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

			keyFile := filepath.Join(workDir, "key.pub")
			dataFile := filepath.Join(workDir, "commit.buf")
			if err := os.WriteFile(keyFile, []byte(pub+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dataFile, testUnsignedCommitPayload("Signer", "signer@example.com"), 0o600); err != nil {
				t.Fatal(err)
			}

			env := []string{
				"PATH=/usr/bin:/bin",
				EnvDir + "=" + gwDir,
				EnvOrigin + "=" + gw.origin,
				EnvServerCert + "=" + gw.pinFile,
			}
			_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", keyFile, "-U", dataFile}, SignHelperOptions{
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
	pub := testSigningPublicKey(t)
	gw.mu.Lock()
	gw.signingPublicKey = pub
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
	CacheCapabilitiesBestEffort(context.Background(), workDir, gw.envNoToken(gwDir), gw.Now)

	// Lock the gateway and verify PrepareGitExec makes ZERO network calls and
	// still supplies cached signing routing without forcing commit/tag/push.gpgSign.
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
				EnvDir + "=" + gwDir,
				EnvOrigin + "=" + gw.origin,
				EnvServerCert + "=" + gw.pinFile,
			},
		},
		{
			name: "unreachable-and-missing-origin",
			env: []string{
				"PATH=/usr/bin:/bin",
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
				got["user.signingKey"] != "key::"+pub ||
				got["gpg.ssh.program"] == "" {
				t.Fatalf("unexpected signing config entries: %+v", got)
			}
			for _, forbidden := range []string{"user.name", "user.email", "commit.gpgSign", "tag.gpgSign", "push.gpgSign"} {
				if _, ok := got[forbidden]; ok {
					t.Fatalf("PrepareGitExec must not inject %s (got %q)", forbidden, got[forbidden])
				}
			}
			// Verify the complete set of injected config keys is strictly minimal:
			// only signing routing (gpg.format, gpg.ssh.program, user.signingKey)
			// plus GitHub url.*.insteadOf.
			allowedKeys := map[string]bool{
				"gpg.format":      true,
				"gpg.ssh.program": true,
				"user.signingKey": true,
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
	pub := testSigningPublicKey(t)
	keyFile := filepath.Join(dir, "gw.pub")
	if err := os.WriteFile(keyFile, []byte(pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		payload     []byte
		wantTarget  error
		wantSubstrs []string
	}{
		{
			name: "push-certificate",
			payload: []byte("certificate version 0.1\n" +
				"pusher SHA256:abc 1700000000 +0000\n" +
				"pushee ssh://git@github.com/octo/widgets.git\n" +
				"nonce 1700000000-deadbeef\n\n" +
				"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/main\n"),
			wantTarget:  ErrPushCertUnsupported,
			wantSubstrs: []string{"push certificate", "push.gpgSign", "--no-signed", "push.gpgSign=false"},
		},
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

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bufPath := filepath.Join(dir, tc.name+".buf")
			if err := os.WriteFile(bufPath, tc.payload, 0o600); err != nil {
				t.Fatal(err)
			}
			// No GW_ORIGIN/GW_DIR at all: proves local classification runs before any gateway access.
			_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", keyFile, "-U", bufPath}, SignHelperOptions{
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

func TestRunSignHelperMissingGrantStaleCacheAndIdentityMismatch(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	key1 := testSigningPublicKey(t)
	key2 := testSigningPublicKey(t)
	altKey := testSigningPublicKey(t)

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
	CacheCapabilitiesBestEffort(context.Background(), workDir, gw.envNoToken(gwDir), gw.Now)

	env := []string{
		"PATH=/usr/bin:/bin",
		EnvDir + "=" + gwDir,
		EnvOrigin + "=" + gw.origin,
		EnvServerCert + "=" + gw.pinFile,
	}
	getenv := func(k string) string { v, _ := lookupEnvSlice(env, k); return v }

	writePair := func(prefix, keyContent string, payload []byte) (string, string) {
		k := filepath.Join(workDir, prefix+".pub")
		p := filepath.Join(workDir, prefix+".buf")
		if err := os.WriteFile(k, []byte(keyContent+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		return k, p
	}

	// 1. Missing sign:commit grant -> typed ErrMissingSignCommitGrant with both remedies.
	kFile, dFile := writePair("no-grant", key1, testUnsignedCommitPayload("Signer One", "one@example.com"))
	_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kFile, "-U", dFile}, SignHelperOptions{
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

	// Grant sign:commit for remaining cases.
	gw.mu.Lock()
	gw.liveGrants = []RequestPairResult{{Permission: sshpolicy.PermSignCommit}}
	gw.mu.Unlock()

	// 2. Explicit alternate signing key -> ErrSigningKeyMismatch (not stale cache),
	//    explaining that user.signingKey overrides the gateway key and how to remove it
	//    (never telling a gw git user to "retry under gw git").
	kFile, dFile = writePair("alt-key", altKey, testUnsignedCommitPayload("Signer One", "one@example.com"))
	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kFile, "-U", dFile}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	if !errors.Is(err, ErrSigningKeyMismatch) || errors.Is(err, ErrSigningCacheStale) {
		t.Fatalf("alt key err = %v, want ErrSigningKeyMismatch (not ErrSigningCacheStale)", err)
	}
	if strings.Contains(err.Error(), "retry under gw git") {
		t.Fatalf("SigningKeyMismatchError must not say 'retry under gw git': %q", err.Error())
	}
	for _, want := range []string{"user.signingKey", "overrides the gateway key", "-c user.signingKey"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("SigningKeyMismatchError %q missing %q", err.Error(), want)
		}
	}

	// 3. Identity mismatches (author, committer, or both) -> typed
	// CommitIdentityMismatchError naming the exact gateway identity and git config / -c commands.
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
			kf, df := writePair("bad-ident-"+tc.name, key1, tc.payload)
			_, err := RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kf, "-U", df}, SignHelperOptions{
				Cwd:     workDir,
				Getenv:  getenv,
				Environ: env,
				Now:     gw.Now,
			})
			var identErr *CommitIdentityMismatchError
			if !errors.As(err, &identErr) || !errors.Is(err, sshpolicy.ErrCommitIdentityMismatch) || errors.Is(err, ErrSigningCacheStale) {
				t.Fatalf("bad identity err = %v, want *CommitIdentityMismatchError (not ErrSigningCacheStale)", err)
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

	// 4. Stale cached signing key (gateway rotated key1 -> key2):
	//    refuses with the single typed SigningCacheStaleError AND refreshes cache to key2.
	gw.mu.Lock()
	gw.signingPublicKey = key2
	gw.mu.Unlock()

	kFile, dFile = writePair("stale-key", key1, testUnsignedCommitPayload("Signer One", "one@example.com"))
	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kFile, "-U", dFile}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	var staleErr *SigningCacheStaleError
	if !errors.As(err, &staleErr) || !errors.Is(err, ErrSigningCacheStale) {
		t.Fatalf("stale key err = %v, want *SigningCacheStaleError", err)
	}
	if !strings.Contains(err.Error(), "gateway signing settings changed") || !strings.Contains(err.Error(), "retry") {
		t.Fatalf("stale key message = %q, want changed + retry guidance", err.Error())
	}

	// Next PrepareGitExec immediately sees refreshed key2 without contacting the gateway.
	gw.capsHits.Store(0)
	entries, _, err := resolveTransientSigningConfig(context.Background(), GitExecOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	if err != nil {
		t.Fatalf("resolveTransientSigningConfig after key refresh: %v", err)
	}
	if gw.capsHits.Load() != 0 {
		t.Fatalf("resolveTransientSigningConfig contacted gateway: %d", gw.capsHits.Load())
	}
	foundKey2 := false
	for _, e := range entries {
		if e.Key == "user.signingKey" && e.Value == "key::"+key2 {
			foundKey2 = true
		}
	}
	if !foundKey2 {
		t.Fatalf("refreshed entries missing key2: %+v", entries)
	}

	// 5. Gateway disables commit signing (no signing_public_key and no sign:commit grant):
	//    RunSignHelper refreshes capabilities.json to empty public_key and
	//    returns SigningNotConfiguredError suggesting --no-gpg-sign (never
	//    SigningCacheStaleError, and gw git continues routing signing to gw).
	gw.mu.Lock()
	gw.signingPublicKey = ""
	gw.liveGrants = []RequestPairResult{}
	gw.mu.Unlock()

	kFile, dFile = writePair("disabled-signing", key2, testUnsignedCommitPayload("Signer One", "one@example.com"))
	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kFile, "-U", dFile}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	var notCfgErr *SigningNotConfiguredError
	if !errors.As(err, &notCfgErr) || !errors.Is(err, sshpolicy.ErrSigningNotConfigured) || errors.Is(err, ErrSigningCacheStale) {
		t.Fatalf("disabled signing err = %v, want *SigningNotConfiguredError (not ErrSigningCacheStale)", err)
	}
	for _, want := range []string{"no signing key", "signing.key", "--no-gpg-sign"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("disabled signing message %q missing %q", err.Error(), want)
		}
	}

	// Next resolveTransientSigningConfig makes ZERO network calls and STILL
	// routes signing to gw using the unconfigured placeholder public key.
	gw.capsHits.Store(0)
	entries, _, err = resolveTransientSigningConfig(context.Background(), GitExecOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	if err != nil {
		t.Fatalf("resolveTransientSigningConfig after signing disabled: %v", err)
	}
	if gw.capsHits.Load() != 0 {
		t.Fatalf("resolveTransientSigningConfig contacted gateway: %d", gw.capsHits.Load())
	}
	gotDisabled := map[string]string{}
	for _, e := range entries {
		gotDisabled[e.Key] = e.Value
	}
	if gotDisabled["gpg.format"] != "ssh" || gotDisabled["gpg.ssh.program"] == "" ||
		gotDisabled["user.signingKey"] != "key::"+unconfiguredSigningPublicKey {
		t.Fatalf("entries when signing unconfigured = %+v, want gw routing with placeholder key", gotDisabled)
	}

	// 6. Operator re-enables signing on the gateway while cache still records
	//    no signing key: RunSignHelper recognizes the unconfigured placeholder,
	//    refreshes the cache to key2, and proceeds past key/grant/identity checks
	//    (never returning ErrSigningCacheStale or ErrSigningKeyMismatch).
	gw.mu.Lock()
	gw.signingPublicKey = key2
	gw.commitIdentity = &CommitIdentityCapability{Name: "Signer Two", Email: "two@example.com"}
	gw.liveGrants = []RequestPairResult{{Permission: sshpolicy.PermSignCommit}}
	gw.mu.Unlock()

	kFile, dFile = writePair("reenabled", unconfiguredSigningPublicKey, testUnsignedCommitPayload("Signer Two", "two@example.com"))
	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kFile, "-U", dFile}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	// Test gateway has no SSH listener configured, so reaching ResolveSSHEndpoint
	// proves grant, live key, and identity all passed without a stale-cache failure.
	if errors.Is(err, ErrSigningCacheStale) || errors.Is(err, ErrSigningKeyMismatch) || errors.Is(err, sshpolicy.ErrSigningNotConfigured) {
		t.Fatalf("reenabled signing unexpectedly refused before SSH dial: %v", err)
	}
	// Cache must now hold key2 so subsequent resolveTransientSigningConfig is offline.
	gw.capsHits.Store(0)
	entries, _, err = resolveTransientSigningConfig(context.Background(), GitExecOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	if err != nil {
		t.Fatalf("resolveTransientSigningConfig after re-enable: %v", err)
	}
	if gw.capsHits.Load() != 0 {
		t.Fatalf("resolveTransientSigningConfig contacted gateway after re-enable: %d", gw.capsHits.Load())
	}
	foundKey2 = false
	for _, e := range entries {
		if e.Key == "user.signingKey" && e.Value == "key::"+key2 {
			foundKey2 = true
		}
	}
	if !foundKey2 {
		t.Fatalf("cache was not updated to key2 after operator enabled signing: %+v", entries)
	}

	// 7. Missing / v1 / v2 / corrupt capabilities cache:
	//    resolveTransientSigningConfig makes ZERO network calls and routes
	//    signing with the placeholder public key. The first signing attempt
	//    via RunSignHelper fetches capabilities live, writes the v3 cache,
	//    and proceeds without a stale-cache retry error.
	ws, err := DiscoverExisting(context.Background(), workDir, getenv)
	if err != nil {
		t.Fatal(err)
	}
	genID, err := ws.CurrentGenerationID()
	_ = ws.Close()
	if err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(gwDir, "gens", genID, capabilitiesCacheFilename)

	for _, tc := range []struct {
		name  string
		setup func()
	}{
		{
			name: "missing-cache",
			setup: func() {
				if err := os.Remove(cachePath); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "v1-cache",
			setup: func() {
				v1 := `{"version":1,"services":{"aws":false,"ssh":true,"hcloud":false,"git":true,"gh":true}}`
				if err := os.WriteFile(cachePath, []byte(v1), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "v2-configured-false-cache",
			setup: func() {
				v2 := `{"version":2,"services":{"aws":false,"ssh":true,"hcloud":false,"git":true,"gh":true},"signing":{"configured":false}}`
				if err := os.WriteFile(cachePath, []byte(v2), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "corrupt-cache",
			setup: func() {
				if err := os.WriteFile(cachePath, []byte(`{not-json`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run("offline-no-valid-cache/"+tc.name, func(t *testing.T) {
			tc.setup()
			gw.capsHits.Store(0)
			entries, _, err := resolveTransientSigningConfig(context.Background(), GitExecOptions{
				Cwd:     workDir,
				Getenv:  getenv,
				Environ: env,
				Now:     gw.Now,
			})
			if err != nil {
				t.Fatalf("resolveTransientSigningConfig(%s): %v", tc.name, err)
			}
			if gw.capsHits.Load() != 0 {
				t.Fatalf("resolveTransientSigningConfig(%s) capsHits = %d, want 0", tc.name, gw.capsHits.Load())
			}
			got := map[string]string{}
			for _, e := range entries {
				got[e.Key] = e.Value
			}
			if got["gpg.format"] != "ssh" || got["gpg.ssh.program"] == "" ||
				got["user.signingKey"] != "key::"+unconfiguredSigningPublicKey {
				t.Fatalf("%s entries = %+v, want placeholder signing routing", tc.name, got)
			}

			// First signing attempt with placeholder key fetches capabilities
			// live, populates the v3 cache, and proceeds without stale retry.
			kFile, dFile := writePair("first-sign-"+tc.name, unconfiguredSigningPublicKey, testUnsignedCommitPayload("Signer Two", "two@example.com"))
			_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kFile, "-U", dFile}, SignHelperOptions{
				Cwd:     workDir,
				Getenv:  getenv,
				Environ: env,
				Now:     gw.Now,
			})
			if errors.Is(err, ErrSigningCacheStale) || errors.Is(err, ErrSigningKeyMismatch) || errors.Is(err, sshpolicy.ErrSigningNotConfigured) {
				t.Fatalf("first sign (%s) unexpectedly refused before SSH dial: %v", tc.name, err)
			}
			if gw.capsHits.Load() != 1 {
				t.Fatalf("first sign (%s) capsHits = %d, want 1", tc.name, gw.capsHits.Load())
			}

			// Subsequent resolveTransientSigningConfig uses the newly written v3
			// cache with zero gateway calls.
			gw.capsHits.Store(0)
			entries, _, err = resolveTransientSigningConfig(context.Background(), GitExecOptions{
				Cwd:     workDir,
				Getenv:  getenv,
				Environ: env,
				Now:     gw.Now,
			})
			if err != nil {
				t.Fatalf("post-sign resolveTransientSigningConfig(%s): %v", tc.name, err)
			}
			if gw.capsHits.Load() != 0 {
				t.Fatalf("post-sign %s contacted gateway: %d", tc.name, gw.capsHits.Load())
			}
			got = map[string]string{}
			for _, e := range entries {
				got[e.Key] = e.Value
			}
			if got["user.signingKey"] != "key::"+key2 {
				t.Fatalf("post-sign %s signingKey = %q, want key::%s", tc.name, got["user.signingKey"], key2)
			}
		})
	}

	// 8. Missing cache while gateway is locked or unreachable:
	//    resolveTransientSigningConfig still succeeds with ZERO network calls
	//    and routes signing with the placeholder key.
	if err := os.Remove(cachePath); err != nil {
		t.Fatal(err)
	}
	gw.capsHits.Store(0)
	gw.svc.Lock()
	entries, _, err = resolveTransientSigningConfig(context.Background(), GitExecOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	if uErr := gw.svc.Unlock(gw.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)); uErr != nil {
		t.Fatalf("gw.svc.Unlock: %v", uErr)
	}
	if err != nil {
		t.Fatalf("resolveTransientSigningConfig with missing cache while locked: %v", err)
	}
	if gw.capsHits.Load() != 0 {
		t.Fatalf("missing cache while locked contacted gateway: %d", gw.capsHits.Load())
	}
	gotLocked := map[string]string{}
	for _, e := range entries {
		gotLocked[e.Key] = e.Value
	}
	if gotLocked["user.signingKey"] != "key::"+unconfiguredSigningPublicKey {
		t.Fatalf("missing cache while locked signingKey = %q, want placeholder", gotLocked["user.signingKey"])
	}

	unreachableEnv := []string{
		EnvDir + "=" + gwDir,
		EnvOrigin + "=https://127.0.0.1:1",
		EnvServerCert + "=" + gw.pinFile,
	}
	unreachableGetenv := func(k string) string {
		v, _ := lookupEnvSlice(unreachableEnv, k)
		return v
	}
	entries, _, err = resolveTransientSigningConfig(context.Background(), GitExecOptions{
		Cwd:     workDir,
		Getenv:  unreachableGetenv,
		Environ: unreachableEnv,
		Now:     gw.Now,
	})
	if err != nil {
		t.Fatalf("resolveTransientSigningConfig with missing cache and unreachable gateway: %v", err)
	}
	gotUnreachable := map[string]string{}
	for _, e := range entries {
		gotUnreachable[e.Key] = e.Value
	}
	if gotUnreachable["user.signingKey"] != "key::"+unconfiguredSigningPublicKey {
		t.Fatalf("missing cache unreachable signingKey = %q, want placeholder", gotUnreachable["user.signingKey"])
	}

	// 9. Unparseable gateway signing key: resolveTransientSigningConfig still
	//    succeeds offline without contacting the gateway or writing a cache,
	//    while SigningConfigFromCapabilities and RunSignHelper return typed
	//    InvalidGatewaySigningKeyError and NEVER write an empty/unconfigured cache.
	gw.mu.Lock()
	gw.signingPublicKey = "not-a-valid-ssh-key"
	gw.mu.Unlock()
	if _, err := SigningConfigFromCapabilities(CapabilitiesResponse{SigningPublicKey: "not-a-valid-ssh-key"}); !errors.Is(err, ErrInvalidGatewaySigningKey) {
		t.Fatalf("SigningConfigFromCapabilities(bad key) err = %v, want ErrInvalidGatewaySigningKey", err)
	}
	gw.capsHits.Store(0)
	if _, _, err := resolveTransientSigningConfig(context.Background(), GitExecOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	}); err != nil {
		t.Fatalf("resolveTransientSigningConfig with bad gateway key unexpectedly failed: %v", err)
	}
	if gw.capsHits.Load() != 0 {
		t.Fatalf("resolveTransientSigningConfig with bad gateway key contacted gateway: %d", gw.capsHits.Load())
	}
	if _, statErr := os.Stat(cachePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("bad gateway key unexpectedly wrote capabilities cache (statErr=%v)", statErr)
	}
	kFile, dFile = writePair("bad-gw-key", key2, testUnsignedCommitPayload("Signer Two", "two@example.com"))
	_, err = RunSignHelper(context.Background(), []string{"-Y", "sign", "-n", "git", "-f", kFile, "-U", dFile}, SignHelperOptions{
		Cwd:     workDir,
		Getenv:  getenv,
		Environ: env,
		Now:     gw.Now,
	})
	var badKeyErr *InvalidGatewaySigningKeyError
	if !errors.As(err, &badKeyErr) || !errors.Is(err, ErrInvalidGatewaySigningKey) {
		t.Fatalf("bad gateway key RunSignHelper err = %v, want *InvalidGatewaySigningKeyError", err)
	}
	if _, statErr := os.Stat(cachePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("bad gateway key RunSignHelper unexpectedly wrote capabilities cache (statErr=%v)", statErr)
	}
}

func TestDecodeCapabilitiesCacheSigningValidation(t *testing.T) {
	pub := testSigningPublicKey(t)

	// Valid v3 signing block with public key.
	raw, err := marshalCapabilitiesCache(EnabledServices{Git: true, SSH: true}, CachedSigningConfig{
		PublicKey: pub,
	})
	if err != nil {
		t.Fatalf("marshalCapabilitiesCache: %v", err)
	}
	dec, ok := decodeCapabilitiesCache(raw)
	if !ok || dec.signing.PublicKey != pub {
		t.Fatalf("decodeCapabilitiesCache valid key = (%+v, %v)", dec, ok)
	}

	// Valid v3 signing block with no signing key configured.
	raw, err = marshalCapabilitiesCache(EnabledServices{}, CachedSigningConfig{})
	if err != nil {
		t.Fatalf("marshalCapabilitiesCache unconfigured: %v", err)
	}
	dec, ok = decodeCapabilitiesCache(raw)
	if !ok || dec.signing.PublicKey != "" {
		t.Fatalf("decodeCapabilitiesCache unconfigured = (%+v, %v)", dec, ok)
	}

	// Old v1 and v2 cache records must be ignored cleanly.
	for _, legacy := range []string{
		`{"version":1,"services":{"aws":true,"ssh":false,"hcloud":false,"git":false,"gh":false}}`,
		`{"version":1,"services":{"aws":true,"ssh":true,"hcloud":false,"git":true,"gh":false},"signing":{"configured":false}}`,
		`{"version":1,"services":{"aws":true,"ssh":true,"hcloud":false,"git":true,"gh":false},"signing":{"configured":true,"public_key":"` + pub + `","commit_identity":{"name":"A","email":"a@b.com"}}}`,
		`{"version":2,"services":{"aws":true,"ssh":true,"hcloud":false,"git":true,"gh":false},"signing":{"configured":false}}`,
		`{"version":2,"services":{"aws":true,"ssh":true,"hcloud":false,"git":true,"gh":false},"signing":{"configured":true,"public_key":"` + pub + `"}}`,
	} {
		if got, ok := decodeCapabilitiesCache([]byte(legacy)); ok {
			t.Fatalf("decodeCapabilitiesCache(legacy %s) unexpectedly succeeded: %+v", legacy, got)
		}
	}

	// Malformed v3 signing blocks must be rejected.
	for _, bad := range []string{
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false}}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":null}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"configured":false}}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"configured":true,"public_key":"` + pub + `"}}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"public_key":""}}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"public_key":"not-a-key"}}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"public_key":"` + unconfiguredSigningPublicKey + `"}}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"public_key":"` + pub + `","commit_identity":{"name":"A","email":"a@b.com"}}}`,
		`{"version":3,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{"extra":1}}`,
		`{"version":4,"services":{"aws":false,"ssh":false,"hcloud":false,"git":false,"gh":false},"signing":{}}`,
	} {
		if got, ok := decodeCapabilitiesCache([]byte(bad)); ok {
			t.Fatalf("decodeCapabilitiesCache(%s) unexpectedly succeeded: %+v", bad, got)
		}
	}
}

func TestUnconfiguredSigningPlaceholderKey(t *testing.T) {
	const label = "agent-oidc-gateway gw unconfigured signing placeholder v1"
	id := edwards25519.NewIdentityPoint()

	var derivedPub ssh.PublicKey
	var derivedCounter uint32
	for i := uint32(0); ; i++ {
		var msg []byte
		msg = append(msg, label...)
		msg = binary.BigEndian.AppendUint32(msg, i)
		sum := sha256.Sum256(msg)
		pt, err := new(edwards25519.Point).SetBytes(sum[:])
		if err != nil {
			continue
		}
		var cof edwards25519.Point
		cof.MultByCofactor(pt)
		if cof.Equal(id) == 1 {
			continue
		}
		pub, err := ssh.NewPublicKey(ed25519.PublicKey(sum[:]))
		if err != nil {
			t.Fatalf("ssh.NewPublicKey: %v", err)
		}
		derivedPub = pub
		derivedCounter = i
		break
	}

	if derivedCounter != 0 {
		t.Fatalf("derived counter = %d, want 0", derivedCounter)
	}
	wantConst := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(derivedPub))) + " gw-signing-placeholder"
	if unconfiguredSigningPublicKey != wantConst {
		t.Fatalf("unconfiguredSigningPublicKey = %q, want %q", unconfiguredSigningPublicKey, wantConst)
	}
	if err := sshpolicy.ValidateSigningPublicKey(derivedPub); err != nil {
		t.Fatalf("derived placeholder should be a valid non-small-order Ed25519 key: %v", err)
	}

	// parseValidatedSigningPublicKey must reject the reserved placeholder key
	// (with or without its comment) and all-zero small-order keys.
	if _, err := parseValidatedSigningPublicKey([]byte(unconfiguredSigningPublicKey)); !errors.Is(err, errReservedSigningPlaceholderKey) {
		t.Fatalf("parseValidatedSigningPublicKey(placeholder) = %v, want %v", err, errReservedSigningPlaceholderKey)
	}
	if _, err := parseValidatedSigningPublicKey(ssh.MarshalAuthorizedKey(derivedPub)); !errors.Is(err, errReservedSigningPlaceholderKey) {
		t.Fatalf("parseValidatedSigningPublicKey(placeholder without comment) = %v, want %v", err, errReservedSigningPlaceholderKey)
	}
	if _, err := SigningConfigFromCapabilities(CapabilitiesResponse{SigningPublicKey: unconfiguredSigningPublicKey}); !errors.Is(err, ErrInvalidGatewaySigningKey) || !errors.Is(err, errReservedSigningPlaceholderKey) {
		t.Fatalf("SigningConfigFromCapabilities(placeholder) = %v, want ErrInvalidGatewaySigningKey wrapping errReservedSigningPlaceholderKey", err)
	}
	const allZeroEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := parseValidatedSigningPublicKey([]byte(allZeroEd25519)); !errors.Is(err, sshpolicy.ErrSmallOrderEd25519Key) {
		t.Fatalf("parseValidatedSigningPublicKey(all-zero) = %v, want %v", err, sshpolicy.ErrSmallOrderEd25519Key)
	}

	t.Run("ssh-keygen-lf", func(t *testing.T) {
		sshKeygen, err := exec.LookPath("ssh-keygen")
		if err != nil {
			t.Skipf("ssh-keygen unavailable: %v", err)
		}
		cmd := exec.CommandContext(t.Context(), sshKeygen, "-lf", "-")
		cmd.Stdin = bytes.NewBufferString(unconfiguredSigningPublicKey + "\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen -lf - failed for placeholder key: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "ED25519") {
			t.Fatalf("unexpected ssh-keygen -lf output: %q", out)
		}
	})
}
