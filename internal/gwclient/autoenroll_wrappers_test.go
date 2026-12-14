package gwclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
)

// wrapperEnv is the test gateway environment plus extra variables, for a
// working directory without GW_DIR.
func (g *testGateway) wrapperEnv(tokenOK bool, extra map[string]string) GetenvFunc {
	env := map[string]string{EnvOrigin: g.origin, EnvServerCert: g.pinFile}
	if tokenOK {
		env[EnvClientToken] = g.token
	}
	for k, v := range extra {
		env[k] = v
	}
	return makeMapGetenv(env)
}

func currentGen(t *testing.T, cwd string, g *testGateway) string {
	t.Helper()
	id, err := currentGenerationID(t, cwd, g.wrapperEnv(false, nil))
	if err != nil {
		t.Fatalf("current generation in %s: %v", cwd, err)
	}
	return id
}

func TestInitWithoutTokenWritesNothing(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	work := t.TempDir()
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now}); !errors.Is(err, ErrNoBootstrapToken) {
		t.Fatalf("Init without a token = %v, want ErrNoBootstrapToken", err)
	}
	if _, err := os.Lstat(filepath.Join(work, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Init without a token created .gw: %v", err)
	}
	gwDir := filepath.Join(t.TempDir(), "state")
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.envNoToken(gwDir), Now: gw.Now}); !errors.Is(err, ErrNoBootstrapToken) {
		t.Fatalf("Init without a token (GW_DIR) = %v, want ErrNoBootstrapToken", err)
	}
	if _, err := os.Lstat(gwDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Init without a token created GW_DIR: %v", err)
	}

	// An accepted identity is still reported without a token.
	first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	if kept, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now}); err != nil || kept.Outcome != InitKept || kept.Name != first.Name {
		t.Fatalf("Init without a token over an accepted identity = %+v, %v", kept, err)
	}
}

func TestPrepareGitExecEnrollsBeforeGit(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	git := func(tokenOK bool) (GitExecPlan, string) {
		t.Helper()
		var notices bytes.Buffer
		environ := []string{"PATH=/usr/bin:/bin"}
		if tokenOK {
			environ = append(environ, EnvClientToken+"="+gw.token)
		}
		plan, err := PrepareGitExec(t.Context(), []string{"fetch"}, GitExecOptions{
			Cwd: work, Getenv: gw.wrapperEnv(tokenOK, nil), Environ: environ, Now: gw.Now, GitBin: "/usr/bin/git", Notices: &notices,
		})
		if err != nil {
			t.Fatalf("PrepareGitExec: %v", err)
		}
		return plan, notices.String()
	}

	// No token: nothing happens, and no state appears.
	if _, notices := git(false); notices != "" {
		t.Fatalf("PrepareGitExec without a token printed %q", notices)
	}
	if _, err := os.Lstat(filepath.Join(work, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PrepareGitExec without a token created .gw: %v", err)
	}

	// Token, no enrollment: gw enrolls before git runs, and git never sees the token.
	plan, notices := git(true)
	if !strings.HasPrefix(notices, "gw: enrolled with the gateway as ") {
		t.Fatalf("PrepareGitExec notices = %q, want the enrollment notice", notices)
	}
	for _, kv := range plan.Env {
		if strings.HasPrefix(kv, EnvClientToken+"=") || strings.HasPrefix(kv, EnvClientTokenFile+"=") {
			t.Fatalf("git environment carries the bootstrap token: %q", kv)
		}
	}
	first := currentGen(t, work, gw)

	// A usable identity costs no gateway request.
	hits := gw.requestHits.Load()
	if _, notices := git(true); notices != "" || gw.requestHits.Load() != hits || currentGen(t, work, gw) != first {
		t.Fatalf("PrepareGitExec over a usable identity: notices %q, %d requests", notices, gw.requestHits.Load()-hits)
	}

	// An expired certificate is replaced before git runs.
	gw.Advance(8 * 24 * time.Hour)
	if _, notices := git(true); !strings.HasPrefix(notices, "gw: the gateway no longer accepts ") || currentGen(t, work, gw) == first {
		t.Fatalf("PrepareGitExec over an expired identity: notices %q", notices)
	}

	// An expired identity in a parent directory warns and continues with 0 gateway requests.
	child := filepath.Join(work, "sub")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)
	hits = gw.requestHits.Load()
	var childNotices bytes.Buffer
	plan, err := PrepareGitExec(t.Context(), []string{"status"}, GitExecOptions{
		Cwd: child, Getenv: gw.wrapperEnv(true, nil), Environ: []string{"PATH=/usr/bin:/bin", EnvClientToken + "=" + gw.token},
		Now: gw.Now, GitBin: "/usr/bin/git", Notices: &childNotices,
	})
	if err != nil {
		t.Fatalf("PrepareGitExec over expired parent .gw: %v", err)
	}
	if !strings.HasPrefix(childNotices.String(), "gw: warning: could not enroll with the gateway (") || !strings.Contains(childNotices.String(), "gw init --replace") {
		t.Fatalf("PrepareGitExec over expired parent .gw notices = %q, want --replace warning", childNotices.String())
	}
	if gw.requestHits.Load() != hits {
		t.Fatalf("PrepareGitExec over expired parent .gw made %d requests", gw.requestHits.Load()-hits)
	}
	for _, kv := range plan.Env {
		if strings.HasPrefix(kv, EnvClientToken+"=") || strings.HasPrefix(kv, EnvClientTokenFile+"=") {
			t.Fatalf("git environment after warning carries bootstrap token: %q", kv)
		}
	}

	// Unreachable gateway: warns, still returns a usable plan with tokens
	// stripped, and leaves no empty .gw behind.
	gw.server.Close()
	fresh := t.TempDir()
	var failNotices bytes.Buffer
	plan, err = PrepareGitExec(t.Context(), []string{"status"}, GitExecOptions{
		Cwd: fresh, Getenv: gw.wrapperEnv(true, nil), Environ: []string{"PATH=/usr/bin:/bin", EnvClientToken + "=" + gw.token},
		Now: gw.Now, GitBin: "/usr/bin/git", Notices: &failNotices,
	})
	if err != nil {
		t.Fatalf("PrepareGitExec with unreachable gateway: %v", err)
	}
	if !strings.HasPrefix(failNotices.String(), "gw: warning: could not enroll with the gateway (") {
		t.Fatalf("PrepareGitExec unreachable notices = %q, want warning", failNotices.String())
	}
	if len(plan.Args) != 1 || plan.Args[0] != "status" {
		t.Fatalf("PrepareGitExec unreachable plan.Args = %q, want [status]", plan.Args)
	}
	for _, kv := range plan.Env {
		if strings.HasPrefix(kv, EnvClientToken+"=") || strings.HasPrefix(kv, EnvClientTokenFile+"=") {
			t.Fatalf("git environment after unreachable warning carries bootstrap token: %q", kv)
		}
	}
	if _, err := os.Lstat(filepath.Join(fresh, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed PrepareGitExec left .gw behind: %v", err)
	}
}

func TestFailedInitLeavesNoEmptyStateDir(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	gw.server.Close()

	work := t.TempDir()
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err == nil {
		t.Fatal("Init with closed gateway succeeded")
	}
	if _, err := os.Lstat(filepath.Join(work, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed Init left .gw behind: %v", err)
	}

	gwDir := filepath.Join(t.TempDir(), "state")
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.env(gwDir), Now: gw.Now}); err == nil {
		t.Fatal("Init with closed gateway (GW_DIR) succeeded")
	}
	if _, err := os.Lstat(gwDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed Init left newly created GW_DIR behind: %v", err)
	}

	// A pre-existing empty 0700 GW_DIR was created by the caller, not gw, so
	// a failed Init must not delete it.
	preCreated := filepath.Join(t.TempDir(), "precreated")
	if err := os.Mkdir(preCreated, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.env(preCreated), Now: gw.Now}); err == nil {
		t.Fatal("Init with closed gateway (pre-created GW_DIR) succeeded")
	}
	if _, err := os.Lstat(preCreated); err != nil {
		t.Fatalf("failed Init removed pre-created GW_DIR: %v", err)
	}
}

func TestInitBelowBareEmptyParentDotGWLeavesParentUntouched(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	// Bare empty 0700 parent/.gw (no format marker).
	parent := t.TempDir()
	parentGW := filepath.Join(parent, ".gw")
	if err := os.Mkdir(parentGW, 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(parent, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := Init(t.Context(), InitOptions{Cwd: sub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatalf("Init below bare empty parent .gw: %v", err)
	}
	if res.Outcome != InitEnrolled || res.WorkspacePath != filepath.Join(sub, ".gw") {
		t.Fatalf("Init result = %+v, want enrollment in %s", res, filepath.Join(sub, ".gw"))
	}
	entries, err := os.ReadDir(parentGW)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", parentGW, err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("Init modified bare empty parent .gw; entries = %v, want empty", names)
	}

	// Interrupted partial layout in parent/.gw (lock only, no format marker).
	partialParent := t.TempDir()
	partialGW := filepath.Join(partialParent, ".gw")
	if err := os.Mkdir(partialGW, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partialGW, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	partialSub := filepath.Join(partialParent, "sub")
	if err := os.Mkdir(partialSub, 0o700); err != nil {
		t.Fatal(err)
	}

	gw.Advance(time.Second)
	res, err = Init(t.Context(), InitOptions{Cwd: partialSub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatalf("Init below interrupted parent .gw: %v", err)
	}
	if res.Outcome != InitEnrolled || res.WorkspacePath != filepath.Join(partialSub, ".gw") {
		t.Fatalf("Init result = %+v, want enrollment in %s", res, filepath.Join(partialSub, ".gw"))
	}
	entries, err = os.ReadDir(partialGW)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", partialGW, err)
	}
	if len(entries) != 1 || entries[0].Name() != lockFilename {
		t.Fatalf("Init modified interrupted parent .gw; got %d entries, want only %q", len(entries), lockFilename)
	}

	// Unrecognized parent/.gw is refused untouched and creates nothing in sub.
	unrecParent := t.TempDir()
	unrecGW := filepath.Join(unrecParent, ".gw")
	if err := os.Mkdir(unrecGW, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unrecGW, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	unrecSub := filepath.Join(unrecParent, "sub")
	if err := os.Mkdir(unrecSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(t.Context(), InitOptions{Cwd: unrecSub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("Init below unrecognized parent .gw = %v, want ErrPathRejected", err)
	}
	if _, err := os.Lstat(filepath.Join(unrecSub, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Init created sub/.gw after refusing parent .gw: %v", err)
	}
}

func TestPrepareAWSExecWithoutTargetEnrollsAndReplaces(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	standing := &standingAWSGateway{bind: false}
	gw.mu.Lock()
	gw.awsHandler = standing.serve(baseNow)
	gw.mu.Unlock()

	work := t.TempDir()
	var notices bytes.Buffer
	wiring, err := PrepareAWSExec(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	})
	if err != nil {
		t.Fatalf("PrepareAWSExec (unenrolled, no target): %v", err)
	}
	if !strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
		t.Fatalf("notices = %q, want enrollment notice", notices.String())
	}
	firstGen := currentGen(t, work, gw)
	if wiring.configPath == "/dev/null" || !strings.Contains(wiring.configPath, firstGen) {
		t.Fatalf("wiring.configPath = %q, want config for generation %s", wiring.configPath, firstGen)
	}
	if _, err := os.Stat(wiring.configPath); err != nil {
		t.Fatalf("AWS config %s: %v", wiring.configPath, err)
	}

	// Usable identity costs no gateway request.
	hits := gw.requestHits.Load()
	notices.Reset()
	wiring, err = PrepareAWSExec(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	})
	if err != nil || notices.Len() != 0 || gw.requestHits.Load() != hits || !strings.Contains(wiring.configPath, firstGen) {
		t.Fatalf("PrepareAWSExec over usable identity: err=%v notices=%q hits=%d cfg=%q", err, notices.String(), gw.requestHits.Load()-hits, wiring.configPath)
	}

	// Expired identity with GW_AWS_TARGET unset is replaced, and the
	// credential_process helper then succeeds without a bootstrap token.
	gw.Advance(8 * 24 * time.Hour)
	now := gw.Now()
	gw.mu.Lock()
	gw.awsHandler = standing.serve(now)
	gw.mu.Unlock()
	notices.Reset()
	wiring, err = PrepareAWSExec(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	})
	if err != nil {
		t.Fatalf("PrepareAWSExec (expired, no target): %v", err)
	}
	if !strings.HasPrefix(notices.String(), "gw: the gateway no longer accepts ") {
		t.Fatalf("expired notices = %q, want replacement notice", notices.String())
	}
	secondGen := currentGen(t, work, gw)
	if secondGen == firstGen || !strings.Contains(wiring.configPath, secondGen) {
		t.Fatalf("wiring.configPath = %q, firstGen=%s secondGen=%s", wiring.configPath, firstGen, secondGen)
	}
	if _, err := ReadAWSCredentialProcess(t.Context(), filepath.Join(work, ".gw"), secondGen, SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now,
	}); err != nil {
		t.Fatalf("ReadAWSCredentialProcess with replaced generation: %v", err)
	}

	// Unreachable gateway: without GW_AWS_TARGET, warns and returns offline
	// wiring (keeping aws --version working) and leaves no .gw behind.
	gw.server.Close()
	fresh := t.TempDir()
	notices.Reset()
	wiring, err = PrepareAWSExec(t.Context(), SessionOptions{
		Cwd: fresh, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	})
	if err != nil {
		t.Fatalf("PrepareAWSExec unreachable without target: %v", err)
	}
	if !strings.HasPrefix(notices.String(), "gw: warning: could not enroll with the gateway (") {
		t.Fatalf("unreachable notices = %q, want warning", notices.String())
	}
	if wiring.configPath != "/dev/null" {
		t.Fatalf("unreachable wiring.configPath = %q, want /dev/null", wiring.configPath)
	}
	if _, err := os.Lstat(filepath.Join(fresh, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed PrepareAWSExec left .gw behind: %v", err)
	}

	// With GW_AWS_TARGET set, unreachable gateway fails instead of warning.
	notices.Reset()
	if _, err := PrepareAWSExec(t.Context(), SessionOptions{
		Cwd: fresh, Getenv: gw.wrapperEnv(true, map[string]string{EnvAWSTarget: "qa"}), Now: gw.Now, Notices: &notices,
	}); err == nil {
		t.Fatal("PrepareAWSExec unreachable with GW_AWS_TARGET succeeded")
	}
	if _, err := os.Lstat(filepath.Join(fresh, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed PrepareAWSExec (with target) left .gw behind: %v", err)
	}
}

func TestPrepareRunWithoutAWSTargetEnrollsAndReplaces(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	_, awsConfig, _ := prepareRunHelpers(t, gw)

	// gw run aws in an unenrolled workspace enrolls and wires the new generation.
	work := t.TempDir()
	var notices bytes.Buffer
	env, err := PrepareRun(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/aws", []string{"aws", "sts", "get-caller-identity"}, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatalf("PrepareRun aws (unenrolled): %v", err)
	}
	if !strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
		t.Fatalf("PrepareRun aws notices = %q, want enrollment notice", notices.String())
	}
	firstGen := currentGen(t, work, gw)
	if cfg := awsConfig(env); cfg == "/dev/null" || !strings.Contains(cfg, firstGen) {
		t.Fatalf("PrepareRun aws AWS_CONFIG_FILE = %q, want generation %s", cfg, firstGen)
	}

	// Usable identity costs 0 gateway requests for both aws and generic programs.
	hits := gw.requestHits.Load()
	notices.Reset()
	if _, err := PrepareRun(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/terraform", []string{"terraform", "plan"}, []string{"PATH=/usr/bin:/bin"}); err != nil {
		t.Fatalf("PrepareRun terraform (usable): %v", err)
	}
	if notices.Len() != 0 || gw.requestHits.Load() != hits {
		t.Fatalf("PrepareRun terraform over usable identity: notices=%q hits=%d", notices.String(), gw.requestHits.Load()-hits)
	}

	// Expired identity with GW_AWS_TARGET unset: generic gw run replaces it
	// and wires the new generation.
	gw.Advance(8 * 24 * time.Hour)
	notices.Reset()
	env, err = PrepareRun(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/terraform", []string{"terraform", "plan"}, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatalf("PrepareRun terraform (expired): %v", err)
	}
	if !strings.HasPrefix(notices.String(), "gw: the gateway no longer accepts ") {
		t.Fatalf("PrepareRun terraform expired notices = %q, want replacement notice", notices.String())
	}
	secondGen := currentGen(t, work, gw)
	if secondGen == firstGen {
		t.Fatalf("PrepareRun terraform did not replace expired generation %s", firstGen)
	}
	if cfg := awsConfig(env); !strings.Contains(cfg, secondGen) {
		t.Fatalf("PrepareRun terraform AWS_CONFIG_FILE = %q, want generation %s", cfg, secondGen)
	}

	// Expired identity with GW_AWS_TARGET unset: gw run aws also replaces it.
	gw.Advance(8 * 24 * time.Hour)
	notices.Reset()
	env, err = PrepareRun(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/aws", []string{"aws", "sts", "get-caller-identity"}, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatalf("PrepareRun aws (expired): %v", err)
	}
	if !strings.HasPrefix(notices.String(), "gw: the gateway no longer accepts ") {
		t.Fatalf("PrepareRun aws expired notices = %q, want replacement notice", notices.String())
	}
	thirdGen := currentGen(t, work, gw)
	if thirdGen == secondGen {
		t.Fatalf("PrepareRun aws did not replace expired generation %s", secondGen)
	}
	if cfg := awsConfig(env); !strings.Contains(cfg, thirdGen) {
		t.Fatalf("PrepareRun aws AWS_CONFIG_FILE = %q, want generation %s", cfg, thirdGen)
	}

	// Generic gw run in an unenrolled workspace does not enroll.
	bare := t.TempDir()
	notices.Reset()
	env, err = PrepareRun(t.Context(), SessionOptions{
		Cwd: bare, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/terraform", []string{"terraform", "plan"}, []string{"PATH=/usr/bin:/bin"})
	if err != nil || notices.Len() != 0 || awsConfig(env) != "/dev/null" {
		t.Fatalf("PrepareRun terraform in bare dir: err=%v notices=%q cfg=%q", err, notices.String(), awsConfig(env))
	}
	if _, err := os.Lstat(filepath.Join(bare, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PrepareRun terraform in bare dir created .gw: %v", err)
	}

	// gw run hcloud without GW_HCLOUD_PROJECT on an empty .gw stays native.
	emptyHCloud := t.TempDir()
	ws := createValidTestWorkspace(t, filepath.Join(emptyHCloud, ".gw"))
	_ = ws.Close()
	notices.Reset()
	if _, err := PrepareRun(t.Context(), SessionOptions{
		Cwd: emptyHCloud, Getenv: gw.wrapperEnv(true, map[string]string{EnvServiceCAFile: "system"}), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/hcloud", []string{"hcloud", "server", "list"}, []string{"PATH=/usr/bin:/bin"}); err != nil || notices.Len() != 0 {
		t.Fatalf("PrepareRun hcloud in empty .gw: err=%v notices=%q", err, notices.String())
	}

	// Unreachable gateway: gw run aws --version warns and continues cleanly,
	// leaving no .gw behind; gw run terraform over expired identity warns and
	// continues; gw run hcloud server list over expired identity fails cleanly
	// without printing a stray warning.
	gw.server.Close()
	notices.Reset()
	env, err = PrepareRun(t.Context(), SessionOptions{
		Cwd: bare, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
	if err != nil || !strings.HasPrefix(notices.String(), "gw: warning: could not enroll with the gateway (") || awsConfig(env) != "/dev/null" {
		t.Fatalf("PrepareRun aws --version unreachable: err=%v notices=%q cfg=%q", err, notices.String(), awsConfig(env))
	}
	if _, err := os.Lstat(filepath.Join(bare, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed PrepareRun aws left .gw behind: %v", err)
	}

	gw.Advance(8 * 24 * time.Hour)
	notices.Reset()
	if _, err := PrepareRun(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/terraform", []string{"terraform", "plan"}, []string{"PATH=/usr/bin:/bin"}); err != nil ||
		!strings.HasPrefix(notices.String(), "gw: warning: could not enroll with the gateway (") {
		t.Fatalf("PrepareRun terraform expired unreachable: err=%v notices=%q", err, notices.String())
	}

	notices.Reset()
	if _, err := PrepareRun(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, map[string]string{EnvServiceCAFile: "system"}), Now: gw.Now, Notices: &notices,
	}, "/usr/bin/hcloud", []string{"hcloud", "server", "list"}, []string{"PATH=/usr/bin:/bin"}); err == nil || notices.Len() != 0 {
		t.Fatalf("PrepareRun hcloud expired unreachable: err=%v notices=%q, want error without warning", err, notices.String())
	}
}

func TestPrepareAWSExecWithTargetEnrolls(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	var notices bytes.Buffer
	wiring, err := PrepareAWSExec(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, map[string]string{EnvAWSTarget: "qa"}), Now: gw.Now, Notices: &notices,
	})
	if err != nil {
		t.Fatalf("PrepareAWSExec: %v", err)
	}
	if !strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
		t.Fatalf("notices = %q, want the enrollment notice", notices.String())
	}
	if wiring.configPath == "/dev/null" {
		t.Fatal("PrepareAWSExec with GW_AWS_TARGET wired the offline configuration")
	}
	if _, err := os.Stat(wiring.configPath); err != nil {
		t.Fatalf("AWS config %s: %v", wiring.configPath, err)
	}
}

func prepareRunHelpers(t *testing.T, gw *testGateway) (run func(string) []string, awsConfig func([]string) string, setQA func()) {
	setQA = func() {
		exp := gw.Now().Add(time.Hour)
		gw.mu.Lock()
		gw.liveGrants = []RequestPairResult{{Permission: aws.Permission, Target: "qa", SourceIP: "8.8.8.8", ExpiresAt: &exp}}
		gw.mu.Unlock()
	}
	extra := map[string]string{EnvAWSTarget: "qa", EnvAWSSourceIP: "8.8.8.8"}
	run = func(work string) []string {
		t.Helper()
		var notices bytes.Buffer
		env, err := PrepareRun(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now, Notices: &notices},
			"/usr/bin/env", []string{"env"}, []string{"PATH=/usr/bin:/bin"})
		if err != nil {
			t.Fatalf("PrepareRun: %v", err)
		}
		if notices.Len() == 0 {
			t.Fatal("PrepareRun did not enroll")
		}
		return env
	}
	awsConfig = func(env []string) string {
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "AWS_CONFIG_FILE="); ok {
				return v
			}
		}
		return ""
	}
	return run, awsConfig, setQA
}

func TestPrepareRunWiresAWSForAnEmptyWorkspace(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	run, awsConfig, setQA := prepareRunHelpers(t, gw)
	setQA()

	// An empty .gw: the session enrolls, and the wiring uses that identity.
	empty := t.TempDir()
	ws := createValidTestWorkspace(t, filepath.Join(empty, ".gw"))
	_ = ws.Close()
	if cfg := awsConfig(run(empty)); cfg == "/dev/null" || !strings.Contains(cfg, currentGen(t, empty, gw)) {
		t.Fatalf("AWS_CONFIG_FILE after enrolling an empty .gw = %q", cfg)
	}

}

func TestPrepareRunRewiresAWSAfterReplacingAnExpiredIdentity(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	run, awsConfig, setQA := prepareRunHelpers(t, gw)

	// An expired identity: the session replaces it, and the wiring follows
	// the new generation instead of the deleted one.
	work := t.TempDir()
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)
	setQA()
	cfg := awsConfig(run(work))
	if !strings.Contains(cfg, currentGen(t, work, gw)) {
		t.Fatalf("AWS_CONFIG_FILE %q does not belong to the current generation", cfg)
	}
	if _, err := os.Stat(cfg); err != nil {
		t.Fatalf("AWS_CONFIG_FILE %s: %v", cfg, err)
	}
}

func TestHCloudEnrollsWhenItNeedsTheGateway(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	ca := map[string]string{EnvServiceCAFile: "system"}

	// hcloud without a project: an enrolled, expired identity is replaced.
	work := t.TempDir()
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)
	var notices bytes.Buffer
	_, err := PrepareHCloud(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(true, ca), Now: gw.Now, Notices: &notices})
	if errors.Is(err, ErrCertificateExpired) || !strings.HasPrefix(notices.String(), "gw: the gateway no longer accepts ") {
		t.Fatalf("PrepareHCloud over an expired identity = %v, notices %q", err, notices.String())
	}

	// hcloud without a project and nothing enrolled stays native.
	bare := t.TempDir()
	if _, err := PrepareHCloud(t.Context(), SessionOptions{Cwd: bare, Getenv: gw.wrapperEnv(true, ca), Now: gw.Now}); !errors.Is(err, ErrHCloudOffline) {
		t.Fatalf("PrepareHCloud with nothing enrolled = %v, want ErrHCloudOffline", err)
	}

}

func TestCloudflareEnrollsWhenItNeedsTheGateway(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	ca := map[string]string{EnvServiceCAFile: "system"}
	var notices bytes.Buffer

	// cf with GW_CLOUDFLARE_GRANT targets the gateway: it enrolls.
	cfWork := t.TempDir()
	_, err := PrepareCloudflare(t.Context(), SessionOptions{
		Cwd: cfWork, Getenv: gw.wrapperEnv(true, map[string]string{EnvServiceCAFile: "system", EnvCloudflareGrant: "dns@example.com"}), Now: gw.Now, Notices: &notices,
	})
	if errors.Is(err, ErrCloudflareOffline) || !strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
		t.Fatalf("PrepareCloudflare with GW_CLOUDFLARE_GRANT = %v, notices %q", err, notices.String())
	}

	// cf without a grant: an enrolled, expired identity is replaced.
	gw.Advance(8 * 24 * time.Hour)
	notices.Reset()
	_, err = PrepareCloudflare(t.Context(), SessionOptions{Cwd: cfWork, Getenv: gw.wrapperEnv(true, ca), Now: gw.Now, Notices: &notices})
	if errors.Is(err, ErrCertificateExpired) || errors.Is(err, ErrCloudflareOffline) || !strings.HasPrefix(notices.String(), "gw: the gateway no longer accepts ") {
		t.Fatalf("PrepareCloudflare over an expired identity = %v, notices %q", err, notices.String())
	}
}

// countOpenFDsForPath counts open file descriptors in this process pointing at
// targetPath (used to deterministically verify a waiter opened .gw/lock).
func countOpenFDsForPath(targetPath string) int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		link, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && link == targetPath {
			count++
		}
	}
	return count
}

func waitForOpenFDCount(t *testing.T, targetPath string, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if countOpenFDsForPath(targetPath) >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d open fds on %s (got %d)", want, targetPath, countOpenFDsForPath(targetPath))
}

func assertNoStageDirs(t *testing.T, parentDir string) {
	t.Helper()
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", parentDir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".gw.init.") {
			t.Fatalf("leftover staging directory %q in %s", e.Name(), parentDir)
		}
	}
}

func TestFailedInitCleanupPreservesSwappedDirAndCallerFiles(t *testing.T) {
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	waitEntered := func(t *testing.T, entered <-chan struct{}, errCh <-chan error) {
		t.Helper()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("Init returned before reaching /gw/v1/enroll: %v", err)
		}
	}

	t.Run("new_dir_caller_creates_dir_during_failed_init", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{
				Cwd:    root,
				Getenv: gw.wrapperEnv(false, map[string]string{EnvDir: gwDir, EnvClientToken: badToken}),
				Now:    gw.Now,
			})
			errCh <- err
		}()
		waitEntered(t, entered, errCh)
		if _, err := os.Lstat(gwDir); !errors.Is(err, os.ErrNotExist) {
			close(release)
			t.Fatalf("brand-new stateDir %s existed before enrollment succeeded: %v", gwDir, err)
		}
		if err := os.Mkdir(gwDir, 0o700); err != nil {
			close(release)
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gwDir, "keep"), []byte("mine"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		if err := <-errCh; err == nil {
			t.Fatal("Init with bad token succeeded")
		}
		data, err := os.ReadFile(filepath.Join(gwDir, "keep"))
		if err != nil || string(data) != "mine" {
			t.Fatalf("caller file in %s was modified or deleted: %q, %v", gwDir, data, err)
		}
		assertNoStageDirs(t, root)
	})

	t.Run("new_dir_caller_creates_dir_during_successful_init", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{
				Cwd:    root,
				Getenv: gw.wrapperEnv(true, map[string]string{EnvDir: gwDir}),
				Now:    gw.Now,
			})
			errCh <- err
		}()
		waitEntered(t, entered, errCh)
		if err := os.Mkdir(gwDir, 0o700); err != nil {
			close(release)
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gwDir, "keep"), []byte("mine"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		if err := <-errCh; err == nil {
			t.Fatal("Init overwrote caller-created directory")
		}
		data, err := os.ReadFile(filepath.Join(gwDir, "keep"))
		if err != nil || string(data) != "mine" {
			t.Fatalf("caller file in %s was modified or deleted: %q, %v", gwDir, data, err)
		}
		assertNoStageDirs(t, root)
	})

	t.Run("precreated_dir_format_renamed_and_replaced", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		if err := os.Mkdir(gwDir, 0o700); err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{
				Cwd:    root,
				Getenv: gw.wrapperEnv(false, map[string]string{EnvDir: gwDir, EnvClientToken: badToken}),
				Now:    gw.Now,
			})
			errCh <- err
		}()
		waitEntered(t, entered, errCh)
		if err := os.Rename(filepath.Join(gwDir, formatFilename), filepath.Join(gwDir, "old-format")); err != nil {
			close(release)
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gwDir, formatFilename), []byte("mine"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		if err := <-errCh; err == nil {
			t.Fatal("Init with bad token succeeded")
		}
		data, err := os.ReadFile(filepath.Join(gwDir, formatFilename))
		if err != nil || string(data) != "mine" {
			t.Fatalf("caller format file was deleted or changed: %q, %v", data, err)
		}
		if _, err := os.Stat(filepath.Join(gwDir, "old-format")); err != nil {
			t.Fatalf("old-format missing: %v", err)
		}
	})

	t.Run("precreated_dir_format_overwritten_in_place", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		if err := os.Mkdir(gwDir, 0o700); err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{
				Cwd:    root,
				Getenv: gw.wrapperEnv(false, map[string]string{EnvDir: gwDir, EnvClientToken: badToken}),
				Now:    gw.Now,
			})
			errCh <- err
		}()
		waitEntered(t, entered, errCh)
		if err := os.WriteFile(filepath.Join(gwDir, formatFilename), []byte("mine"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		if err := <-errCh; err == nil {
			t.Fatal("Init with bad token succeeded")
		}
		data, err := os.ReadFile(filepath.Join(gwDir, formatFilename))
		if err != nil || string(data) != "mine" {
			t.Fatalf("caller in-place format file was deleted or changed: %q, %v", data, err)
		}
	})

	t.Run("precreated_dir_extra_caller_file_added", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		if err := os.Mkdir(gwDir, 0o700); err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{
				Cwd:    root,
				Getenv: gw.wrapperEnv(false, map[string]string{EnvDir: gwDir, EnvClientToken: badToken}),
				Now:    gw.Now,
			})
			errCh <- err
		}()
		waitEntered(t, entered, errCh)
		if err := os.WriteFile(filepath.Join(gwDir, "keep"), []byte("keep"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		if err := <-errCh; err == nil {
			t.Fatal("Init with bad token succeeded")
		}
		entries, err := os.ReadDir(gwDir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", gwDir, err)
		}
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{formatFilename, gensDirName, "keep", lockFilename}) {
			t.Fatalf("pre-created directory lost entries on failed init: got %v", names)
		}
	})
}

func TestConcurrentInitRecoversWhenCreatorFailsAndRemovesStateDir(t *testing.T) {
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	entered := make(chan struct{})
	release := make(chan struct{})
	gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
		if hit == 1 {
			close(entered)
			<-release
		}
	})

	work := t.TempDir()

	errA := make(chan error, 1)
	go func() {
		_, err := Init(t.Context(), InitOptions{
			Cwd:    work,
			Getenv: gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken}),
			Now:    gw.Now,
		})
		errA <- err
	}()
	select {
	case <-entered:
	case err := <-errA:
		t.Fatalf("creator A returned before reaching /gw/v1/enroll: %v", err)
	}

	// Process B waits on the parent directory lock with a valid bootstrap token.
	// Each caller holds 2 fds on work (parentFD + dupFD for flock).
	type initOut struct {
		res InitResult
		err error
	}
	resB := make(chan initOut, 1)
	go func() {
		res, err := Init(t.Context(), InitOptions{
			Cwd:    work,
			Getenv: gw.wrapperEnv(true, nil),
			Now:    gw.Now,
		})
		resB <- initOut{res, err}
	}()
	waitForOpenFDCount(t, work, 4)

	// Process C also waits on the parent directory lock, then cancels its context.
	ctxC, cancelC := context.WithCancel(t.Context())
	errC := make(chan error, 1)
	go func() {
		_, err := Init(ctxC, InitOptions{
			Cwd:    work,
			Getenv: gw.wrapperEnv(true, nil),
			Now:    gw.Now,
		})
		errC <- err
	}()
	waitForOpenFDCount(t, work, 6)
	cancelC()
	if err := <-errC; !errors.Is(err, context.Canceled) {
		close(release)
		t.Fatalf("canceled waiter = %v, want context.Canceled", err)
	}

	// Release A to receive 401 and clean up its private stage dir; B must enroll and publish .gw.
	close(release)
	if err := <-errA; err == nil {
		t.Fatal("creator A with bad token succeeded")
	}
	gotB := <-resB
	if gotB.err != nil || gotB.res.Outcome != InitEnrolled || gotB.res.Name == "" {
		t.Fatalf("valid waiter B failed after creator A failed: res=%+v err=%v", gotB.res, gotB.err)
	}
	if gw.enrollHits.Load() != 2 {
		t.Fatalf("enroll POSTs = %d, want 2 (one rejected from A, one accepted from B)", gw.enrollHits.Load())
	}
	// Immediate discovery must find and load the exact generation returned by B.
	ws, err := DiscoverExisting(t.Context(), work, gw.wrapperEnv(false, nil))
	if err != nil {
		t.Fatalf("DiscoverExisting after concurrent Init: %v", err)
	}
	defer ws.Close()
	loaded, err := ws.LoadCurrentGenerationContext(t.Context())
	if err != nil {
		t.Fatalf("LoadCurrentGenerationContext after concurrent Init: %v", err)
	}
	if loaded.ID != gotB.res.Generation {
		t.Fatalf("discovered generation = %q, want %q", loaded.ID, gotB.res.Generation)
	}
	assertNoStageDirs(t, work)
}

func TestConcurrentFailedEnrollmentStillRunsOfflineRunCommands(t *testing.T) {
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("aws_version", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		_, awsConfig, _ := prepareRunHelpers(t, gw)
		work := t.TempDir()
		badEnv := gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken})

		errA := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: badEnv, Now: gw.Now})
			errA <- err
		}()
		select {
		case <-entered:
		case err := <-errA:
			t.Fatalf("creator A returned before reaching /gw/v1/enroll: %v", err)
		}

		type runOut struct {
			env     []string
			notices string
			err     error
		}
		resB := make(chan runOut, 1)
		go func() {
			var notices bytes.Buffer
			env, err := PrepareRun(t.Context(), SessionOptions{
				Cwd: work, Getenv: badEnv, Now: gw.Now, Notices: &notices,
			}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
			resB <- runOut{env, notices.String(), err}
		}()
		waitForOpenFDCount(t, work, 4)
		close(release)

		if err := <-errA; err == nil {
			t.Fatal("creator A with bad token succeeded")
		}
		gotB := <-resB
		if gotB.err != nil {
			t.Fatalf("PrepareRun aws --version failed under concurrent enrollment failure: %v (notices=%q)", gotB.err, gotB.notices)
		}
		if !strings.HasPrefix(gotB.notices, "gw: warning: could not enroll with the gateway (") {
			t.Fatalf("PrepareRun aws --version notices = %q, want warning", gotB.notices)
		}
		if cfg := awsConfig(gotB.env); cfg != "/dev/null" {
			t.Fatalf("PrepareRun aws --version AWS_CONFIG_FILE = %q, want /dev/null", cfg)
		}
		if gw.enrollHits.Load() != 2 {
			t.Fatalf("enroll POSTs = %d, want 2", gw.enrollHits.Load())
		}
		if _, err := os.Lstat(filepath.Join(work, ".gw")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed concurrent enrollment left .gw behind: %v", err)
		}
		assertNoStageDirs(t, work)
	})

	for _, tc := range []struct {
		name   string
		path   string
		argv   []string
		getenv func(*testGateway) GetenvFunc
	}{
		{
			name:   "aws_version_no_token",
			path:   "/usr/bin/aws",
			argv:   []string{"aws", "--version"},
			getenv: func(g *testGateway) GetenvFunc { return g.wrapperEnv(false, nil) },
		},
		{
			name: "terraform_plan_unenrolled",
			path: "/usr/bin/terraform",
			argv: []string{"terraform", "plan"},
			getenv: func(g *testGateway) GetenvFunc {
				return g.wrapperEnv(false, map[string]string{EnvClientToken: badToken})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
				if hit == 1 {
					close(entered)
					<-release
				}
			})
			_, awsConfig, _ := prepareRunHelpers(t, gw)
			work := t.TempDir()
			badEnv := gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken})

			errA := make(chan error, 1)
			go func() {
				_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: badEnv, Now: gw.Now})
				errA <- err
			}()
			select {
			case <-entered:
			case err := <-errA:
				t.Fatalf("creator A returned before reaching /gw/v1/enroll: %v", err)
			}

			// Because A stages into a private sibling dir, B sees no .gw and
			// proceeds offline immediately without waiting on or failing over A's lock.
			var notices bytes.Buffer
			env, err := PrepareRun(t.Context(), SessionOptions{
				Cwd: work, Getenv: tc.getenv(gw), Now: gw.Now, Notices: &notices,
			}, tc.path, tc.argv, []string{"PATH=/usr/bin:/bin"})
			close(release)
			if errAVal := <-errA; errAVal == nil {
				t.Fatal("creator A with bad token succeeded")
			}
			if err != nil {
				t.Fatalf("PrepareRun %s failed during concurrent init: %v", tc.name, err)
			}
			if notices.Len() != 0 {
				t.Fatalf("PrepareRun %s notices = %q, want empty", tc.name, notices.String())
			}
			if cfg := awsConfig(env); cfg != "/dev/null" {
				t.Fatalf("PrepareRun %s AWS_CONFIG_FILE = %q, want /dev/null", tc.name, cfg)
			}
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("enroll POSTs = %d, want 1 (only creator A)", gw.enrollHits.Load())
			}
			if _, err := os.Lstat(filepath.Join(work, ".gw")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed concurrent enrollment left .gw behind: %v", err)
			}
			assertNoStageDirs(t, work)
		})
	}

	t.Run("terraform_plan_precreated_dir", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		_, awsConfig, _ := prepareRunHelpers(t, gw)
		work := t.TempDir()
		dotGW := filepath.Join(work, DefaultStateDirName)
		if err := os.Mkdir(dotGW, 0o700); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(dotGW, lockFilename)
		badEnv := gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken})

		errA := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: badEnv, Now: gw.Now})
			errA <- err
		}()
		select {
		case <-entered:
		case err := <-errA:
			t.Fatalf("creator A returned before reaching /gw/v1/enroll: %v", err)
		}

		type runOut struct {
			env     []string
			notices string
			err     error
		}
		resB := make(chan runOut, 1)
		go func() {
			var notices bytes.Buffer
			env, err := PrepareRun(t.Context(), SessionOptions{
				Cwd: work, Getenv: badEnv, Now: gw.Now, Notices: &notices,
			}, "/usr/bin/terraform", []string{"terraform", "plan"}, []string{"PATH=/usr/bin:/bin"})
			resB <- runOut{env, notices.String(), err}
		}()
		waitForOpenFDCount(t, lockPath, 2)
		close(release)

		if err := <-errA; err == nil {
			t.Fatal("creator A with bad token succeeded")
		}
		gotB := <-resB
		if gotB.err != nil {
			t.Fatalf("PrepareRun terraform plan failed under concurrent enrollment failure: %v (notices=%q)", gotB.err, gotB.notices)
		}
		if strings.Count(gotB.notices, "gw: warning: could not enroll with the gateway (") != 1 {
			t.Fatalf("PrepareRun terraform plan notices = %q, want exactly one warning", gotB.notices)
		}
		if cfg := awsConfig(gotB.env); cfg != "/dev/null" {
			t.Fatalf("PrepareRun terraform plan AWS_CONFIG_FILE = %q, want /dev/null", cfg)
		}
		if gw.enrollHits.Load() != 2 {
			t.Fatalf("enroll POSTs = %d, want 2 (one from A, one from B)", gw.enrollHits.Load())
		}
	})
}

func TestAutoEnrollAcceptsPreCreatedAndRecoverablePartialDirs(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	makePartial := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, gensDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".tmp.format.0123456789abcdef"), []byte(formatMarker), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Pre-created empty 0700 GW_DIR and recoverable partial GW_DIR enroll on first use.
	for _, kind := range []string{"empty_gw_dir", "partial_gw_dir"} {
		for _, caller := range []string{"aws", "run_aws", "git", "session"} {
			t.Run(kind+"_"+caller, func(t *testing.T) {
				gw := startTestGateway(t, baseNow)
				_, awsConfig, _ := prepareRunHelpers(t, gw)
				root := t.TempDir()
				gwDir := filepath.Join(root, "state")
				if kind == "empty_gw_dir" {
					if err := os.Mkdir(gwDir, 0o700); err != nil {
						t.Fatal(err)
					}
				} else {
					makePartial(t, gwDir)
				}
				env := gw.env(gwDir)
				var notices bytes.Buffer
				switch caller {
				case "aws":
					w, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now, Notices: &notices})
					if err != nil || w.configPath == "/dev/null" {
						t.Fatalf("PrepareAWSExec: err=%v cfg=%q notices=%q", err, w.configPath, notices.String())
					}
				case "run_aws":
					outEnv, err := PrepareRun(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now, Notices: &notices},
						"/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
					if err != nil || awsConfig(outEnv) == "/dev/null" {
						t.Fatalf("PrepareRun aws: err=%v cfg=%q notices=%q", err, awsConfig(outEnv), notices.String())
					}
				case "git":
					if _, err := PrepareGitExec(t.Context(), []string{"status"}, GitExecOptions{
						Cwd: root, Getenv: env, Environ: []string{"PATH=/usr/bin:/bin"}, Now: gw.Now, GitBin: "/usr/bin/git", Notices: &notices,
					}); err != nil {
						t.Fatalf("PrepareGitExec: %v", err)
					}
				case "session":
					s, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now, Notices: &notices})
					if err != nil {
						t.Fatalf("OpenGatewaySession: %v", err)
					}
					_ = s.Close()
				}
				if !strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
					t.Fatalf("%s/%s notices = %q, want enrollment notice", kind, caller, notices.String())
				}
				if gw.enrollHits.Load() != 1 {
					t.Fatalf("%s/%s enrollHits = %d, want 1", kind, caller, gw.enrollHits.Load())
				}
			})
		}
	}

	// 2. GW_DIR unset: own empty/partial .gw and inherited empty/lock-only parent .gw
	// (with an enrolled grandparent that must NOT be adopted).
	for _, kind := range []string{"own_empty", "own_partial", "parent_empty", "parent_lock_only"} {
		t.Run(kind, func(t *testing.T) {
			gw := startTestGateway(t, baseNow)
			gp := t.TempDir()
			gpRes, err := Init(t.Context(), InitOptions{Cwd: gp, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			if err != nil {
				t.Fatal(err)
			}
			gw.Advance(time.Second)

			parent := filepath.Join(gp, "parent")
			sub := filepath.Join(parent, "sub")
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			var targetDir string
			switch kind {
			case "own_empty":
				targetDir = filepath.Join(sub, ".gw")
				if err := os.Mkdir(targetDir, 0o700); err != nil {
					t.Fatal(err)
				}
			case "own_partial":
				targetDir = filepath.Join(sub, ".gw")
				makePartial(t, targetDir)
			case "parent_empty":
				targetDir = filepath.Join(parent, ".gw")
				if err := os.Mkdir(targetDir, 0o700); err != nil {
					t.Fatal(err)
				}
			case "parent_lock_only":
				targetDir = filepath.Join(parent, ".gw")
				if err := os.Mkdir(targetDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(targetDir, lockFilename), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var notices bytes.Buffer
			w, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: sub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices})
			if err != nil || w.configPath == "/dev/null" {
				t.Fatalf("PrepareAWSExec (%s): err=%v cfg=%q notices=%q", kind, err, w.configPath, notices.String())
			}
			if !strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
				t.Fatalf("PrepareAWSExec (%s) notices = %q, want enrollment notice", kind, notices.String())
			}
			if gen := currentGen(t, sub, gw); gen == gpRes.Generation {
				t.Fatalf("%s unexpectedly adopted grandparent generation %s", kind, gpRes.Generation)
			}
			if strings.HasPrefix(kind, "parent_") {
				entries, err := os.ReadDir(targetDir)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "parent_empty" && len(entries) != 0 {
					t.Fatalf("parent_empty mutated parent .gw: %d entries", len(entries))
				}
				if kind == "parent_lock_only" && (len(entries) != 1 || entries[0].Name() != lockFilename) {
					t.Fatalf("parent_lock_only mutated parent .gw: %d entries", len(entries))
				}
			}
		})
	}

	// 3. Control: an unrelated file in GW_DIR or parent .gw must still fail closed.
	t.Run("unrelated_file_fails_closed", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		root := t.TempDir()
		badDir := filepath.Join(root, "bad-state")
		if err := os.Mkdir(badDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(badDir, "keep.txt"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := gw.env(badDir)
		if _, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now}); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("PrepareAWSExec on unrecognized GW_DIR = %v, want ErrPathRejected", err)
		}
		if _, err := PrepareRun(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now},
			"/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"}); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("PrepareRun aws on unrecognized GW_DIR = %v, want ErrPathRejected", err)
		}
		if _, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now}); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("OpenGatewaySession on unrecognized GW_DIR = %v, want ErrPathRejected", err)
		}
		if gw.requestHits.Load() != 0 {
			t.Fatalf("unrecognized GW_DIR made %d gateway requests", gw.requestHits.Load())
		}
		if data, err := os.ReadFile(filepath.Join(badDir, "keep.txt")); err != nil || string(data) != "keep" {
			t.Fatalf("keep.txt altered: %q %v", data, err)
		}
	})
}

func TestCeilingAtWorkingDirDoesNotEnrollOrLoseIdentity(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	_, awsConfig, _ := prepareRunHelpers(t, gw)
	work := t.TempDir()
	env := gw.wrapperEnv(true, map[string]string{EnvCeilingDirs: work})

	// Explicit Init refuses locally without allocating a name or creating .gw.
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: env, Now: gw.Now}); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("Init at ceiling dir = %v, want ErrPathRejected", err)
	}
	if gw.requestHits.Load() != 0 || gw.enrollHits.Load() != 0 {
		t.Fatalf("Init at ceiling made %d requests (%d enrolls)", gw.requestHits.Load(), gw.enrollHits.Load())
	}
	if _, err := os.Lstat(filepath.Join(work, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Init at ceiling created .gw: %v", err)
	}

	// Targetless aws --version and gw run aws --version warn and stay offline
	// with zero gateway requests and never announce an enrollment.
	var notices bytes.Buffer
	w, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: env, Now: gw.Now, Notices: &notices})
	if err != nil || w.configPath != "/dev/null" {
		t.Fatalf("PrepareAWSExec at ceiling: err=%v cfg=%q", err, w.configPath)
	}
	if strings.Contains(notices.String(), "gw: enrolled") || !strings.HasPrefix(notices.String(), "gw: warning: could not enroll with the gateway (") {
		t.Fatalf("PrepareAWSExec at ceiling notices = %q, want warning without enrollment", notices.String())
	}

	notices.Reset()
	outEnv, err := PrepareRun(t.Context(), SessionOptions{Cwd: work, Getenv: env, Now: gw.Now, Notices: &notices},
		"/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
	if err != nil || awsConfig(outEnv) != "/dev/null" {
		t.Fatalf("PrepareRun aws at ceiling: err=%v cfg=%q", err, awsConfig(outEnv))
	}
	if strings.Contains(notices.String(), "gw: enrolled") || !strings.HasPrefix(notices.String(), "gw: warning: could not enroll with the gateway (") {
		t.Fatalf("PrepareRun aws at ceiling notices = %q, want warning without enrollment", notices.String())
	}

	// Targeted AWS fails closed with zero gateway requests.
	targetEnv := gw.wrapperEnv(true, map[string]string{EnvCeilingDirs: work, EnvAWSTarget: "qa"})
	if _, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: targetEnv, Now: gw.Now}); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("PrepareAWSExec with target at ceiling = %v, want ErrPathRejected", err)
	}
	if gw.requestHits.Load() != 0 || gw.enrollHits.Load() != 0 {
		t.Fatalf("ceiling runs made %d requests (%d enrolls), want 0", gw.requestHits.Load(), gw.enrollHits.Load())
	}
	if _, err := os.Lstat(filepath.Join(work, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ceiling runs created .gw: %v", err)
	}
}

func TestInitBelowFormatOnlyParentDotGWPassesOverReadOnly(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	// A 0700 parent/.gw with only a valid format marker (no lock, no current,
	// no gens) is provably empty: pass over it read-only and enroll in sub/.gw.
	parent := t.TempDir()
	parentGW := filepath.Join(parent, ".gw")
	if err := os.Mkdir(parentGW, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parentGW, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(parent, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := Init(t.Context(), InitOptions{Cwd: sub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil || res.Outcome != InitEnrolled || res.WorkspacePath != filepath.Join(sub, ".gw") {
		t.Fatalf("Init below format-only parent .gw = %+v, %v", res, err)
	}
	entries, err := os.ReadDir(parentGW)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != formatFilename {
		t.Fatalf("Init modified format-only parent .gw: %d entries", len(entries))
	}

	// First-use PrepareAWSExec below the same format-only parent also enrolls in a sibling sub2/.gw.
	sub2 := filepath.Join(parent, "sub2")
	if err := os.Mkdir(sub2, 0o700); err != nil {
		t.Fatal(err)
	}
	gw.Advance(time.Second)
	var notices bytes.Buffer
	w, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: sub2, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices})
	if err != nil || w.configPath == "/dev/null" || !strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
		t.Fatalf("PrepareAWSExec below format-only parent: err=%v cfg=%q notices=%q", err, w.configPath, notices.String())
	}

	// Damaged parent/.gw with format + current (no lock) may hold an identity:
	// must refuse without contacting the gateway or creating sub/.gw.
	damagedParent := t.TempDir()
	damagedGW := filepath.Join(damagedParent, ".gw")
	if err := os.Mkdir(damagedGW, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(damagedGW, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(damagedGW, currentFilename), []byte("gen1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	damagedSub := filepath.Join(damagedParent, "sub")
	if err := os.Mkdir(damagedSub, 0o700); err != nil {
		t.Fatal(err)
	}
	hits := gw.requestHits.Load()
	if _, err := Init(t.Context(), InitOptions{Cwd: damagedSub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err == nil {
		t.Fatal("Init below damaged parent .gw (format + current, no lock) unexpectedly succeeded")
	}
	if gw.requestHits.Load() != hits {
		t.Fatalf("Init below damaged parent .gw made %d requests", gw.requestHits.Load()-hits)
	}
	if _, err := os.Lstat(filepath.Join(damagedSub, ".gw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Init below damaged parent .gw created sub/.gw: %v", err)
	}
}

func TestConcurrentFirstUsePreExecMakesOnlyOneGatewayRequest(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	for _, withGWDir := range []bool{false, true} {
		name := "dot_gw"
		if withGWDir {
			name = "gw_dir"
		}
		t.Run(name, func(t *testing.T) {
			gw := startTestGateway(t, baseNow)
			_, awsConfig, _ := prepareRunHelpers(t, gw)
			work := t.TempDir()
			env := gw.wrapperEnv(true, nil)
			if withGWDir {
				env = gw.env(filepath.Join(t.TempDir(), "state"))
			}

			const n = 10
			start := make(chan struct{})
			var wg sync.WaitGroup
			var noticeCount atomic.Int32
			cfgs := make([]string, n)
			errs := make([]error, n)

			for i := range n {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					<-start
					var notices bytes.Buffer
					if idx%2 == 0 {
						w, err := PrepareAWSExec(t.Context(), SessionOptions{
							Cwd: work, Getenv: env, Now: gw.Now, Notices: &notices,
						})
						cfgs[idx] = w.configPath
						errs[idx] = err
					} else {
						outEnv, err := PrepareRun(t.Context(), SessionOptions{
							Cwd: work, Getenv: env, Now: gw.Now, Notices: &notices,
						}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
						cfgs[idx] = awsConfig(outEnv)
						errs[idx] = err
					}
					if strings.HasPrefix(notices.String(), "gw: enrolled with the gateway as ") {
						noticeCount.Add(1)
					} else if notices.Len() != 0 {
						t.Errorf("caller %d unexpected notice: %q", idx, notices.String())
					}
				}(i)
			}
			close(start)
			wg.Wait()

			for i, err := range errs {
				if err != nil {
					t.Fatalf("caller %d failed: %v", i, err)
				}
				if cfgs[i] == "" || cfgs[i] == "/dev/null" || cfgs[i] != cfgs[0] {
					t.Fatalf("caller %d config = %q, want shared %q", i, cfgs[i], cfgs[0])
				}
			}
			if noticeCount.Load() != 1 {
				t.Fatalf("enrollment notices = %d, want 1", noticeCount.Load())
			}
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("enroll POSTs = %d, want 1", gw.enrollHits.Load())
			}
			if gw.capsHits.Load() != 0 {
				t.Fatalf("capabilities probes = %d, want 0", gw.capsHits.Load())
			}
			if gw.requestHits.Load() != 1 {
				t.Fatalf("total gateway requests = %d, want 1", gw.requestHits.Load())
			}

			// Explicit Init still runs the authoritative gateway capabilities check.
			if res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: env, Now: gw.Now}); err != nil || res.Outcome != InitKept {
				t.Fatalf("explicit Init after concurrent first use: res=%+v err=%v", res, err)
			}
			if gw.capsHits.Load() != 1 {
				t.Fatalf("explicit Init capsHits = %d, want 1", gw.capsHits.Load())
			}
		})
	}
}

func TestPrepareRunRewiresAWSWhenGenerationChangesAfterInitialWiring(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	_, awsConfig, setQA := prepareRunHelpers(t, gw)
	work := t.TempDir()
	first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	setQA()

	var secondGen string
	afterPrepareRunWireAWSHook = func() {
		afterPrepareRunWireAWSHook = nil
		gw.Advance(8 * 24 * time.Hour)
		setQA()
		replaced, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Errorf("interleaved Init: %v", err)
			return
		}
		secondGen = replaced.Generation
	}
	t.Cleanup(func() { afterPrepareRunWireAWSHook = nil })

	extra := map[string]string{EnvAWSTarget: "qa", EnvAWSSourceIP: "8.8.8.8"}
	env, err := PrepareRun(t.Context(), SessionOptions{
		Cwd: work, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now,
	}, "/usr/bin/env", []string{"env"}, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatalf("PrepareRun: %v", err)
	}
	if secondGen == "" || secondGen == first.Generation {
		t.Fatalf("interleaved replacement did not produce a new generation: first=%q second=%q", first.Generation, secondGen)
	}
	cfg := awsConfig(env)
	if !strings.Contains(cfg, secondGen) {
		t.Fatalf("AWS_CONFIG_FILE = %q, want rewired generation %s (first was %s)", cfg, secondGen, first.Generation)
	}
	if _, err := os.Stat(cfg); err != nil {
		t.Fatalf("rewired AWS_CONFIG_FILE %s does not exist: %v", cfg, err)
	}
}

func TestEnsureLayoutRevalidatesFormatUnderLock(t *testing.T) {
	t.Run("recovers_partial_missing_format", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, gensDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		fd, _, err := openDirNoFollow(dir, true)
		if err != nil {
			t.Fatal(err)
		}
		ws := &Workspace{Path: dir, dirFD: fd}
		defer ws.Close()
		if err := ws.ensureLayoutLockedOrExisting(t.Context()); err != nil {
			t.Fatalf("ensureLayoutLockedOrExisting on recoverable partial dir: %v", err)
		}
		if err := ws.verifyFormatMarker(); err != nil {
			t.Fatalf("format marker missing after ensureLayoutLockedOrExisting: %v", err)
		}
	})

	t.Run("refuses_damaged_dir_missing_format_with_current", func(t *testing.T) {
		gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
		work := t.TempDir()
		if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err != nil {
			t.Fatal(err)
		}
		dotGW := filepath.Join(work, DefaultStateDirName)
		if err := os.Remove(filepath.Join(dotGW, formatFilename)); err != nil {
			t.Fatal(err)
		}
		fd, _, err := openDirNoFollow(dotGW, true)
		if err != nil {
			t.Fatal(err)
		}
		ws := &Workspace{Path: dotGW, dirFD: fd}
		defer ws.Close()
		if err := ws.ensureLayoutLockedOrExisting(t.Context()); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("ensureLayoutLockedOrExisting on damaged dir without format = %v, want ErrPathRejected", err)
		}
		if _, err := os.Lstat(filepath.Join(dotGW, formatFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("damaged dir should not have format rewritten: %v", err)
		}
	})
}

func TestConcurrentPreCreatedDirCompletionNotRejected(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	setupInterleaving := func(t *testing.T) (*testGateway, string, string, *string) {
		t.Helper()
		gw := startTestGateway(t, baseNow)
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		if err := os.Mkdir(gwDir, 0o700); err != nil {
			t.Fatal(err)
		}
		var winnerGen string
		var fired atomic.Bool
		afterVerifyMissingFormatHook = func(path string) {
			if path != gwDir || !fired.CompareAndSwap(false, true) {
				return
			}
			res, err := Init(t.Context(), InitOptions{
				Cwd:    root,
				Getenv: gw.wrapperEnv(true, map[string]string{EnvDir: gwDir}),
				Now:    gw.Now,
			})
			if err != nil {
				t.Errorf("concurrent winner Init failed: %v", err)
				return
			}
			winnerGen = res.Generation
		}
		t.Cleanup(func() { afterVerifyMissingFormatHook = nil })
		return gw, root, gwDir, &winnerGen
	}

	t.Run("discover_existing", func(t *testing.T) {
		gw, root, gwDir, winnerGen := setupInterleaving(t)
		ws, err := DiscoverExisting(t.Context(), root, gw.wrapperEnv(false, map[string]string{EnvDir: gwDir}))
		if err != nil {
			t.Fatalf("DiscoverExisting rejected concurrently completed dir: %v", err)
		}
		defer ws.Close()
		got, err := ws.CurrentGenerationID()
		if err != nil || got != *winnerGen || *winnerGen == "" {
			t.Fatalf("CurrentGenerationID = (%q, %v), want %q", got, err, *winnerGen)
		}
		if gw.enrollHits.Load() != 1 {
			t.Fatalf("enroll POSTs = %d, want 1", gw.enrollHits.Load())
		}
	})

	t.Run("prepare_run_aws", func(t *testing.T) {
		gw, root, gwDir, winnerGen := setupInterleaving(t)
		_, awsConfig, _ := prepareRunHelpers(t, gw)
		var notices bytes.Buffer
		env, err := PrepareRun(t.Context(), SessionOptions{
			Cwd: root, Getenv: gw.wrapperEnv(true, map[string]string{EnvDir: gwDir}), Now: gw.Now, Notices: &notices,
		}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
		if err != nil {
			t.Fatalf("PrepareRun aws rejected concurrently completed dir: %v", err)
		}
		if *winnerGen == "" || !strings.Contains(awsConfig(env), *winnerGen) {
			t.Fatalf("AWS_CONFIG_FILE = %q, want generation %q", awsConfig(env), *winnerGen)
		}
		if gw.enrollHits.Load() != 1 {
			t.Fatalf("enroll POSTs = %d, want 1", gw.enrollHits.Load())
		}
	})

	t.Run("explicit_init", func(t *testing.T) {
		gw, root, gwDir, winnerGen := setupInterleaving(t)
		res, err := Init(t.Context(), InitOptions{
			Cwd:    root,
			Getenv: gw.wrapperEnv(true, map[string]string{EnvDir: gwDir}),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("Init rejected concurrently completed dir: %v", err)
		}
		if res.Outcome != InitKept || res.Generation != *winnerGen || *winnerGen == "" {
			t.Fatalf("Init = %+v, want InitKept with generation %q", res, *winnerGen)
		}
		if gw.enrollHits.Load() != 1 {
			t.Fatalf("enroll POSTs = %d, want 1", gw.enrollHits.Load())
		}
	})

	t.Run("unrecognized_dir_still_rejected", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		if err := os.Mkdir(gwDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gwDir, "unrelated"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Init(t.Context(), InitOptions{
			Cwd:    root,
			Getenv: gw.wrapperEnv(true, map[string]string{EnvDir: gwDir}),
			Now:    gw.Now,
		}); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("Init on unrecognized dir = %v, want ErrPathRejected", err)
		}
	})
}

func TestPrepareRunPreCreatedDirFailedEnrollMakesOnePost(t *testing.T) {
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	layouts := []struct {
		name  string
		setup func(t *testing.T, work string) map[string]string
	}{
		{
			name: "empty_gw_dir",
			setup: func(t *testing.T, work string) map[string]string {
				d := filepath.Join(work, "state")
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
				return map[string]string{EnvDir: d, EnvClientToken: badToken}
			},
		},
		{
			name: "lock_only_gw_dir",
			setup: func(t *testing.T, work string) map[string]string {
				d := filepath.Join(work, "state")
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(d, lockFilename), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				return map[string]string{EnvDir: d, EnvClientToken: badToken}
			},
		},
		{
			name: "format_only_gw_dir",
			setup: func(t *testing.T, work string) map[string]string {
				d := filepath.Join(work, "state")
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(d, formatFilename), []byte(formatMarker), 0o600); err != nil {
					t.Fatal(err)
				}
				return map[string]string{EnvDir: d, EnvClientToken: badToken}
			},
		},
		{
			name: "empty_local_dot_gw",
			setup: func(t *testing.T, work string) map[string]string {
				if err := os.Mkdir(filepath.Join(work, DefaultStateDirName), 0o700); err != nil {
					t.Fatal(err)
				}
				return map[string]string{EnvClientToken: badToken}
			},
		},
	}

	cmds := []struct {
		name string
		path string
		argv []string
	}{
		{"aws_version", "/usr/bin/aws", []string{"aws", "--version"}},
		{"terraform_plan", "/usr/bin/terraform", []string{"terraform", "plan"}},
	}

	for _, layout := range layouts {
		for _, cmd := range cmds {
			t.Run(layout.name+"_"+cmd.name, func(t *testing.T) {
				gw := startTestGateway(t, baseNow)
				_, awsConfig, _ := prepareRunHelpers(t, gw)
				work := t.TempDir()
				extra := layout.setup(t, work)
				var notices bytes.Buffer
				env, err := PrepareRun(t.Context(), SessionOptions{
					Cwd: work, Getenv: gw.wrapperEnv(false, extra), Now: gw.Now, Notices: &notices,
				}, cmd.path, cmd.argv, []string{"PATH=/usr/bin:/bin"})
				if err != nil {
					t.Fatalf("PrepareRun: %v", err)
				}
				if cfg := awsConfig(env); cfg != "/dev/null" {
					t.Fatalf("AWS_CONFIG_FILE = %q, want /dev/null", cfg)
				}
				if got := gw.enrollHits.Load(); got != 1 {
					t.Fatalf("enroll POSTs = %d, want 1", got)
				}
				if count := strings.Count(notices.String(), "gw: warning: could not enroll with the gateway ("); count != 1 {
					t.Fatalf("warnings = %d (%q), want 1", count, notices.String())
				}
			})
		}
	}
}

func TestFailedNewInitStageCleanupErrorWarns(t *testing.T) {
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()

	origRemove := removeStageDirFunc
	var leftoverStage string
	removeStageDirFunc = func(parentFD int, stageName string, stageFD int, stageSt syscall.Stat_t) error {
		leftoverStage = filepath.Join(work, stageName)
		return syscall.EIO
	}
	t.Cleanup(func() {
		removeStageDirFunc = origRemove
		if leftoverStage != "" {
			_ = os.RemoveAll(leftoverStage)
		}
	})

	var warnings bytes.Buffer
	_, err := Init(t.Context(), InitOptions{
		Cwd:      work,
		Getenv:   gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken}),
		Now:      gw.Now,
		Warnings: &warnings,
	})
	if err == nil {
		t.Fatal("Init with bad token succeeded")
	}
	var apiErr *RemoteAPIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("primary error = %v, want 401 RemoteAPIError", err)
	}
	if !strings.Contains(warnings.String(), "gw: warning: could not remove temporary enrollment directory (") {
		t.Fatalf("warnings = %q, want stage cleanup warning", warnings.String())
	}
	if _, statErr := os.Lstat(filepath.Join(work, DefaultStateDirName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed init created %s: %v", DefaultStateDirName, statErr)
	}
}

func TestParentDirLockSerializesConcurrentCallersAndRefusesLockFailure(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("explicit_init", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		type out struct {
			res InitResult
			err error
		}
		chA := make(chan out, 1)
		go func() {
			res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			chA <- out{res, err}
		}()
		select {
		case <-entered:
		case got := <-chA:
			t.Fatalf("caller A returned before /gw/v1/enroll: %+v", got)
		}

		chB := make(chan out, 1)
		go func() {
			res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			chB <- out{res, err}
		}()
		waitForOpenFDCount(t, work, 4)
		close(release)

		gotA, gotB := <-chA, <-chB
		if gotA.err != nil || gotA.res.Outcome != InitEnrolled {
			t.Fatalf("caller A = %+v, want InitEnrolled", gotA)
		}
		if gotB.err != nil || gotB.res.Outcome != InitKept || gotB.res.Generation != gotA.res.Generation {
			t.Fatalf("caller B = %+v, want InitKept with generation %q", gotB, gotA.res.Generation)
		}
		if gw.enrollHits.Load() != 1 {
			t.Fatalf("enroll POSTs = %d, want 1", gw.enrollHits.Load())
		}
	})

	t.Run("aws_pre_exec", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		type out struct {
			wiring AWSWiring
			err    error
		}
		chA := make(chan out, 1)
		go func() {
			var notices bytes.Buffer
			w, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices})
			chA <- out{w, err}
		}()
		select {
		case <-entered:
		case got := <-chA:
			t.Fatalf("caller A returned before /gw/v1/enroll: %+v", got)
		}

		chB := make(chan out, 1)
		go func() {
			var notices bytes.Buffer
			w, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices})
			chB <- out{w, err}
		}()
		waitForOpenFDCount(t, work, 4)
		close(release)

		gotA, gotB := <-chA, <-chB
		if gotA.err != nil || gotB.err != nil {
			t.Fatalf("PrepareAWSExec errors: A=%v B=%v", gotA.err, gotB.err)
		}
		if gotA.wiring.generation == "" || gotB.wiring.generation != gotA.wiring.generation {
			t.Fatalf("generations: A=%q B=%q, want same non-empty generation", gotA.wiring.generation, gotB.wiring.generation)
		}
		if gw.enrollHits.Load() != 1 || gw.requestHits.Load() != 1 {
			t.Fatalf("gateway hits: enroll=%d total=%d, want 1 and 1 (zero probes)", gw.enrollHits.Load(), gw.requestHits.Load())
		}
	})

	t.Run("gateway_session", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		type out struct {
			gen string
			err error
		}
		chA := make(chan out, 1)
		go func() {
			var notices bytes.Buffer
			sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices})
			if err != nil {
				chA <- out{"", err}
				return
			}
			gen := sess.Generation.ID
			_ = sess.Close()
			chA <- out{gen, nil}
		}()
		select {
		case <-entered:
		case got := <-chA:
			t.Fatalf("caller A returned before /gw/v1/enroll: %+v", got)
		}

		chB := make(chan out, 1)
		go func() {
			var notices bytes.Buffer
			sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices})
			if err != nil {
				chB <- out{"", err}
				return
			}
			gen := sess.Generation.ID
			_ = sess.Close()
			chB <- out{gen, nil}
		}()
		waitForOpenFDCount(t, work, 4)
		close(release)

		gotA, gotB := <-chA, <-chB
		if gotA.err != nil || gotB.err != nil {
			t.Fatalf("OpenGatewaySession errors: A=%v B=%v", gotA.err, gotB.err)
		}
		if gotA.gen == "" || gotB.gen != gotA.gen {
			t.Fatalf("generations: A=%q B=%q, want same non-empty generation", gotA.gen, gotB.gen)
		}
		if gw.enrollHits.Load() != 1 {
			t.Fatalf("enroll POSTs = %d, want 1", gw.enrollHits.Load())
		}
	})

	t.Run("parent_lock_failure_refuses_before_enroll", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		origFlock := parentDirFlockFunc
		parentDirFlockFunc = func(ctx context.Context, fd int, how int) (*WorkspaceLock, error) {
			_ = syscall.Close(fd)
			return nil, syscall.ENOLCK
		}
		t.Cleanup(func() { parentDirFlockFunc = origFlock })

		_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err == nil {
			t.Fatal("Init succeeded when parent directory could not be locked")
		}
		msg := FormatClientError(err)
		if !strings.Contains(msg, "lock workspace parent directory") || !strings.Contains(msg, "flock") {
			t.Fatalf("FormatClientError = %q, want actionable parent lock error", msg)
		}
		if gw.enrollHits.Load() != 0 {
			t.Fatalf("enroll POSTs = %d, want 0 when parent lock fails", gw.enrollHits.Load())
		}
		if _, statErr := os.Lstat(filepath.Join(work, DefaultStateDirName)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("state dir created despite lock failure: %v", statErr)
		}
		assertNoStageDirs(t, work)
	})
}

func TestProjectMovedDuringEnrollmentReturnsRelocationError(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("new_dir_moved_during_post", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		parent := t.TempDir()
		proj := filepath.Join(parent, "proj")
		moved := filepath.Join(parent, "proj-moved")
		if err := os.Mkdir(proj, 0o700); err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			errCh <- err
		}()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("Init returned before /gw/v1/enroll: %v", err)
		}
		if err := os.Rename(proj, moved); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)

		err := <-errCh
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("Init after project move = %v, want ErrWorkspaceRelocated", err)
		}
		if _, statErr := os.Lstat(filepath.Join(moved, DefaultStateDirName)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("moved project should not receive published .gw before commit: %v", statErr)
		}
		assertNoStageDirs(t, moved)
	})

	t.Run("precreated_dir_moved_during_post", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		parent := t.TempDir()
		proj := filepath.Join(parent, "proj")
		moved := filepath.Join(parent, "proj-moved")
		if err := os.MkdirAll(filepath.Join(proj, DefaultStateDirName), 0o700); err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			errCh <- err
		}()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("Init returned before /gw/v1/enroll: %v", err)
		}
		if err := os.Rename(proj, moved); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)

		err := <-errCh
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("Init on pre-created dir after project move = %v, want ErrWorkspaceRelocated", err)
		}
		if _, statErr := os.Lstat(filepath.Join(moved, DefaultStateDirName, currentFilename)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("moved pre-created .gw should not have current published: %v", statErr)
		}
	})

	t.Run("new_dir_moved_after_publish_keeps_state", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		parent := t.TempDir()
		proj := filepath.Join(parent, "proj")
		moved := filepath.Join(parent, "proj-moved")
		if err := os.Mkdir(proj, 0o700); err != nil {
			t.Fatal(err)
		}

		origHook := afterEnrollPublishHook
		afterEnrollPublishHook = func() {
			afterEnrollPublishHook = nil
			if err := os.Rename(proj, moved); err != nil {
				t.Errorf("post-publish rename: %v", err)
			}
		}
		t.Cleanup(func() { afterEnrollPublishHook = origHook })

		res, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("Init after post-publish move = %v, want ErrWorkspaceRelocated", err)
		}
		if res.Generation == "" {
			t.Fatalf("expected published generation metadata alongside post-publish move error: %+v", res)
		}
		msg := FormatClientError(err)
		if !strings.Contains(msg, "restore the original location") || !strings.Contains(msg, "fresh empty directory") {
			t.Fatalf("FormatClientError = %q, want restore-or-fresh-dir advice", msg)
		}
		if strings.Contains(msg, "re-run gw init at the new path") {
			t.Fatalf("FormatClientError = %q, must not advise re-running init at moved path", msg)
		}
		// Published state at the moved path must be preserved (never deleted).
		for _, entry := range []string{formatFilename, lockFilename, gensDirName, currentFilename} {
			if _, statErr := os.Lstat(filepath.Join(moved, DefaultStateDirName, entry)); statErr != nil {
				t.Fatalf("published entry %s missing at moved path: %v", entry, statErr)
			}
		}
	})
}

func TestStageDirNameCollisionRetriesWithoutTouchingExisting(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	t.Run("retries_on_collision_and_preserves_existing", func(t *testing.T) {
		work := t.TempDir()
		colliding := stageNamePrefix + "0000000000000000"
		collidingDir := filepath.Join(work, colliding)
		if err := os.Mkdir(collidingDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(collidingDir, "keep"), []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}

		origGen := stageNameGen
		stageNameGen = func(attempt int) (string, error) {
			if attempt == 0 {
				return colliding, nil
			}
			return defaultStageName(attempt)
		}
		t.Cleanup(func() { stageNameGen = origGen })

		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil || res.Outcome != InitEnrolled {
			t.Fatalf("Init after stage name collision = (%+v, %v), want InitEnrolled", res, err)
		}
		data, err := os.ReadFile(filepath.Join(collidingDir, "keep"))
		if err != nil || string(data) != "mine" {
			t.Fatalf("colliding directory was modified or deleted: %q, %v", data, err)
		}
	})

	t.Run("exhausted_collisions_never_clean_existing", func(t *testing.T) {
		work := t.TempDir()
		colliding := stageNamePrefix + "1111111111111111"
		collidingDir := filepath.Join(work, colliding)
		if err := os.Mkdir(collidingDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(collidingDir, "keep"), []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}

		origGen := stageNameGen
		stageNameGen = func(int) (string, error) { return colliding, nil }
		t.Cleanup(func() { stageNameGen = origGen })

		if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err == nil {
			t.Fatal("Init succeeded despite all stage names colliding")
		}
		data, err := os.ReadFile(filepath.Join(collidingDir, "keep"))
		if err != nil || string(data) != "mine" {
			t.Fatalf("existing colliding directory was deleted or modified: %q, %v", data, err)
		}
	})
}

func TestSetgidParentDirectoryEnrollsAndNormalizesMode(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	proj := filepath.Join(t.TempDir(), "setgid-proj")
	if err := os.Mkdir(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(proj, 0o700|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(proj)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSetgid == 0 {
		t.Skip("filesystem did not retain setgid bit on directory")
	}

	res, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil || res.Outcome != InitEnrolled {
		t.Fatalf("Init under setgid parent = (%+v, %v), want InitEnrolled", res, err)
	}
	assertNoStageDirs(t, proj)
	for _, dir := range []string{
		filepath.Join(proj, DefaultStateDirName),
		filepath.Join(proj, DefaultStateDirName, gensDirName),
		filepath.Join(proj, DefaultStateDirName, gensDirName, res.Generation),
	} {
		var st syscall.Stat_t
		if err := syscall.Lstat(dir, &st); err != nil {
			t.Fatalf("lstat %s: %v", dir, err)
		}
		if perm := uint32(st.Mode) & modePermMask; perm != dirModePrivate {
			t.Fatalf("%s mode = %04o, want 0700 (setgid must be cleared)", dir, perm)
		}
	}
	if gen := currentGen(t, proj, gw); gen != res.Generation {
		t.Fatalf("currentGen = %q, want %q", gen, res.Generation)
	}

	// Pre-existing caller-owned directory with setgid (02700) must still be
	// rejected strictly without modifying its mode.
	existingSetgid := filepath.Join(proj, "preexisting-setgid")
	if err := os.Mkdir(existingSetgid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existingSetgid, 0o700|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	_, err = Init(t.Context(), InitOptions{
		Cwd:    proj,
		Getenv: gw.wrapperEnv(true, map[string]string{EnvDir: existingSetgid}),
		Now:    gw.Now,
	})
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("Init on pre-existing 02700 dir = %v, want ErrPathRejected", err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(existingSetgid, &st); err != nil {
		t.Fatal(err)
	}
	if uint32(st.Mode)&syscall.S_ISGID == 0 {
		t.Fatalf("strict check modified caller-owned pre-existing dir mode to %04o", uint32(st.Mode)&modePermMask)
	}
}

func TestWrapperCleanupWarningsAndLeftoverStageDiagnostics(t *testing.T) {
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("aws_run_git_cleanup_warnings_and_quiet_mode", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		_, _, _ = prepareRunHelpers(t, gw)

		injectCleanupErr := func(t *testing.T, work string) {
			t.Helper()
			origRemove := removeStageDirFunc
			var leftovers []string
			removeStageDirFunc = func(parentFD int, stageName string, stageFD int, stageSt syscall.Stat_t) error {
				leftovers = append(leftovers, filepath.Join(work, stageName))
				return syscall.EIO
			}
			t.Cleanup(func() {
				removeStageDirFunc = origRemove
				for _, p := range leftovers {
					_ = os.RemoveAll(p)
				}
			})
		}

		// PrepareAWSExec with only Notices set (matching cmd/gw/aws.go).
		workAWS := t.TempDir()
		injectCleanupErr(t, workAWS)
		var awsNotices bytes.Buffer
		if _, err := PrepareAWSExec(t.Context(), SessionOptions{
			Cwd:     workAWS,
			Getenv:  gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken}),
			Now:     gw.Now,
			Notices: &awsNotices,
		}); err != nil {
			t.Fatalf("PrepareAWSExec: %v", err)
		}
		if !strings.Contains(awsNotices.String(), "gw: warning: could not remove temporary enrollment directory (") {
			t.Fatalf("PrepareAWSExec notices = %q, want cleanup warning", awsNotices.String())
		}

		// PrepareRun aws --version with only Notices set.
		workRun := t.TempDir()
		injectCleanupErr(t, workRun)
		var runNotices bytes.Buffer
		if _, err := PrepareRun(t.Context(), SessionOptions{
			Cwd:     workRun,
			Getenv:  gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken}),
			Now:     gw.Now,
			Notices: &runNotices,
		}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"}); err != nil {
			t.Fatalf("PrepareRun: %v", err)
		}
		if !strings.Contains(runNotices.String(), "gw: warning: could not remove temporary enrollment directory (") {
			t.Fatalf("PrepareRun notices = %q, want cleanup warning", runNotices.String())
		}

		// PrepareGitExec with only Notices set.
		workGit := t.TempDir()
		injectCleanupErr(t, workGit)
		var gitNotices bytes.Buffer
		if _, err := PrepareGitExec(t.Context(), []string{"status"}, GitExecOptions{
			Cwd:     workGit,
			Getenv:  gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken}),
			Environ: []string{"PATH=/usr/bin:/bin"},
			Now:     gw.Now,
			GitBin:  "/usr/bin/git",
			Notices: &gitNotices,
		}); err != nil {
			t.Fatalf("PrepareGitExec: %v", err)
		}
		if !strings.Contains(gitNotices.String(), "gw: warning: could not remove temporary enrollment directory (") {
			t.Fatalf("PrepareGitExec notices = %q, want cleanup warning", gitNotices.String())
		}

		// Explicit quiet mode (Warnings: io.Discard) suppresses cleanup warning
		// while still delivering the enrollment failure notice to Notices.
		workQuiet := t.TempDir()
		injectCleanupErr(t, workQuiet)
		var quietNotices bytes.Buffer
		if _, err := PrepareAWSExec(t.Context(), SessionOptions{
			Cwd:      workQuiet,
			Getenv:   gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken}),
			Now:      gw.Now,
			Warnings: io.Discard,
			Notices:  &quietNotices,
		}); err != nil {
			t.Fatalf("PrepareAWSExec quiet: %v", err)
		}
		if strings.Contains(quietNotices.String(), "could not remove temporary enrollment directory") {
			t.Fatalf("explicit Warnings=io.Discard leaked cleanup warning into notices: %q", quietNotices.String())
		}
	})

	t.Run("leftover_stage_reported_not_deleted", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		abandoned := filepath.Join(work, stageNamePrefix+"deadbeef01234567")
		if err := os.Mkdir(abandoned, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(abandoned, formatFilename), []byte(formatMarker), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(abandoned, lockFilename), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(abandoned, gensDirName), 0o700); err != nil {
			t.Fatal(err)
		}

		var initWarn bytes.Buffer
		res, err := Init(t.Context(), InitOptions{
			Cwd:      work,
			Getenv:   gw.wrapperEnv(true, nil),
			Now:      gw.Now,
			Warnings: &initWarn,
		})
		if err != nil || res.Outcome != InitEnrolled {
			t.Fatalf("Init with leftover stage = (%+v, %v), want InitEnrolled", res, err)
		}
		if !strings.Contains(initWarn.String(), abandoned) {
			t.Fatalf("Init warnings = %q, want leftover stage path %q", initWarn.String(), abandoned)
		}
		if _, err := os.Stat(abandoned); err != nil {
			t.Fatalf("abandoned stage directory was unexpectedly auto-deleted: %v", err)
		}

		// Diagnostics helper (used by gw status) also reports it without deleting.
		var diagWarn bytes.Buffer
		WarnLeftoverStageDirs(&diagWarn, res.WorkspacePath)
		if !strings.Contains(diagWarn.String(), abandoned) {
			t.Fatalf("WarnLeftoverStageDirs = %q, want %q", diagWarn.String(), abandoned)
		}
		if _, err := os.Stat(abandoned); err != nil {
			t.Fatalf("WarnLeftoverStageDirs auto-deleted %s: %v", abandoned, err)
		}

		// While an active creator holds the parent directory lock, diagnostics
		// stay silent to avoid false warnings on a live staging dir.
		pfd, _, err := openDirNoFollow(work, false)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(pfd)
		lock, err := acquireParentDirLock(t.Context(), pfd, work)
		if err != nil {
			t.Fatal(err)
		}
		var busyWarn bytes.Buffer
		WarnLeftoverStageDirs(&busyWarn, res.WorkspacePath)
		_ = lock.Unlock()
		if busyWarn.Len() != 0 {
			t.Fatalf("WarnLeftoverStageDirs warned while parent lock was held: %q", busyWarn.String())
		}
	})
}

func TestPostPublishParentSyncFailureKeepsWorkspaceAndReportsDurabilityUncertain(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()

	origFsync := fsyncParentDirFunc
	fsyncParentDirFunc = func(int) error { return syscall.EIO }
	t.Cleanup(func() { fsyncParentDirFunc = origFsync })

	res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if !errors.Is(err, ErrDurabilityUncertain) {
		t.Fatalf("Init on post-publish fsync failure = %v, want ErrDurabilityUncertain", err)
	}
	msg := FormatClientError(err)
	if !strings.Contains(msg, "published") || !strings.Contains(msg, "durability uncertain") {
		t.Fatalf("FormatClientError = %q, want published + durability uncertain message", msg)
	}
	if res.Generation == "" || res.Name == "" || res.WorkspacePath == "" {
		t.Fatalf("InitResult on post-publish sync error missing published metadata: %+v", res)
	}
	// Published workspace must remain intact and loadable.
	if gen := currentGen(t, work, gw); gen != res.Generation {
		t.Fatalf("published generation = %q, want %q", gen, res.Generation)
	}
}

func TestPublishRefusesReplacedStageAndPreservesBoth(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	entered := make(chan struct{})
	release := make(chan struct{})
	gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
		if hit == 1 {
			close(entered)
			<-release
		}
	})

	work := t.TempDir()
	movedStage := filepath.Join(work, "moved-stage")

	errCh := make(chan error, 1)
	go func() {
		_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		errCh <- err
	}()
	select {
	case <-entered:
	case err := <-errCh:
		t.Fatalf("Init returned before /gw/v1/enroll: %v", err)
	}

	// Find the private staging directory, move it aside, and put an unrelated
	// directory with a marker file at the old staging name.
	entries, err := os.ReadDir(work)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	var stageName string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stageNamePrefix) {
			stageName = e.Name()
			break
		}
	}
	if stageName == "" {
		close(release)
		t.Fatalf("no staging directory found in %s", work)
	}
	stagePath := filepath.Join(work, stageName)
	if err := os.Rename(stagePath, movedStage); err != nil {
		close(release)
		t.Fatal(err)
	}
	if err := os.Mkdir(stagePath, 0o700); err != nil {
		close(release)
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagePath, "marker"), []byte("foreign"), 0o600); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)

	err = <-errCh
	if !errors.Is(err, ErrWorkspaceRelocated) {
		t.Fatalf("Init after stage replacement = %v, want ErrWorkspaceRelocated", err)
	}
	msg := FormatClientError(err)
	if !strings.Contains(msg, stageName) || !strings.Contains(msg, "leaving both untouched") {
		t.Fatalf("FormatClientError = %q, want stage path and untouched notice", msg)
	}
	if _, statErr := os.Lstat(filepath.Join(work, DefaultStateDirName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("foreign directory was erroneously published into .gw: %v", statErr)
	}
	data, err := os.ReadFile(filepath.Join(stagePath, "marker"))
	if err != nil || string(data) != "foreign" {
		t.Fatalf("foreign marker directory was modified or deleted: %q, %v", data, err)
	}
	for _, entry := range []string{formatFilename, lockFilename, gensDirName, currentFilename} {
		if _, statErr := os.Lstat(filepath.Join(movedStage, entry)); statErr != nil {
			t.Fatalf("staged entry %s missing in moved stage %s: %v", entry, movedStage, statErr)
		}
	}
}

func TestKeptIdentityDetectsMovedProject(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("accepted_probe_moved_during_capabilities", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		parent := t.TempDir()
		proj := filepath.Join(parent, "proj")
		moved := filepath.Join(parent, "proj-moved")
		if err := os.Mkdir(proj, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err != nil {
			t.Fatal(err)
		}

		// Rename the project in the gateway's TLS callback during the next
		// init's capabilities probe (same scenario as Astra's review).
		var renamed atomic.Bool
		gw.mu.Lock()
		gw.onVerifyConn = func(tls.ConnectionState) error {
			if renamed.CompareAndSwap(false, true) {
				if err := os.Rename(proj, moved); err != nil {
					t.Errorf("rename during capabilities TLS callback: %v", err)
				}
			}
			return nil
		}
		gw.mu.Unlock()
		t.Cleanup(func() {
			gw.mu.Lock()
			gw.onVerifyConn = nil
			gw.mu.Unlock()
		})

		_, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("Init after project move during capabilities probe = %v, want ErrWorkspaceRelocated", err)
		}
		msg := FormatClientError(err)
		if !strings.Contains(msg, "restore the original location") || !strings.Contains(msg, "fresh empty directory") {
			t.Fatalf("FormatClientError = %q, want restore-or-fresh-dir advice", msg)
		}
	})

	t.Run("keep_local_usable_stays_probe_free_and_validates_path", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		proj := filepath.Join(t.TempDir(), "proj")
		if err := os.Mkdir(proj, 0o700); err != nil {
			t.Fatal(err)
		}
		first, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		hitsBefore := gw.requestHits.Load()

		kept, err := Init(t.Context(), InitOptions{
			Cwd:             proj,
			Getenv:          gw.wrapperEnv(true, nil),
			Now:             gw.Now,
			keepLocalUsable: true,
		})
		if err != nil || kept.Outcome != InitKept || kept.Generation != first.Generation {
			t.Fatalf("keepLocalUsable Init = (%+v, %v), want InitKept %q", kept, err, first.Generation)
		}
		if gw.requestHits.Load() != hitsBefore {
			t.Fatalf("keepLocalUsable made %d gateway requests, want 0", gw.requestHits.Load()-hitsBefore)
		}
	})
}

func TestLeftoverStageDiagnosticsExcludesSelectedAndBoundWorkspaces(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("gw_dir_matching_stage_name_and_bound_sibling_not_warned", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		root := t.TempDir()
		stageNamedGWDir := filepath.Join(root, stageNamePrefix+"0123456789abcdef")

		var w1 bytes.Buffer
		res, err := Init(t.Context(), InitOptions{
			Cwd:      root,
			Getenv:   gw.wrapperEnv(true, map[string]string{EnvDir: stageNamedGWDir}),
			Now:      gw.Now,
			Warnings: &w1,
		})
		if err != nil || res.Outcome != InitEnrolled {
			t.Fatalf("Init into stage-named GW_DIR = (%+v, %v)", res, err)
		}
		if w1.Len() != 0 {
			t.Fatalf("first Init warned unexpectedly: %q", w1.String())
		}

		// Subsequent Init and WarnLeftoverStageDirs on the same workspace must not warn.
		var w2 bytes.Buffer
		if _, err := Init(t.Context(), InitOptions{
			Cwd:      root,
			Getenv:   gw.wrapperEnv(true, map[string]string{EnvDir: stageNamedGWDir}),
			Now:      gw.Now,
			Warnings: &w2,
		}); err != nil {
			t.Fatalf("second Init: %v", err)
		}
		WarnLeftoverStageDirs(&w2, stageNamedGWDir)
		if w2.Len() != 0 {
			t.Fatalf("selected workspace was misclassified as disposable: %q", w2.String())
		}

		// Enrolling a second workspace in the same parent must NOT classify the
		// bound stage-named sibling as disposable either.
		gw.Advance(time.Second)
		var w3 bytes.Buffer
		res2, err := Init(t.Context(), InitOptions{
			Cwd:      root,
			Getenv:   gw.wrapperEnv(true, nil),
			Now:      gw.Now,
			Warnings: &w3,
		})
		if err != nil || res2.Outcome != InitEnrolled {
			t.Fatalf("Init into .gw alongside bound stage-named sibling = (%+v, %v)", res2, err)
		}
		WarnLeftoverStageDirs(&w3, res2.WorkspacePath)
		if w3.Len() != 0 {
			t.Fatalf("bound sibling workspace was misclassified as disposable: %q", w3.String())
		}
	})

	t.Run("reported_once_per_session_and_when_workspace_missing", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		abandoned := filepath.Join(work, stageNamePrefix+"deadbeef01234567")
		if err := os.Mkdir(abandoned, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(abandoned, formatFilename), []byte(formatMarker), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(abandoned, lockFilename), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(abandoned, gensDirName), 0o700); err != nil {
			t.Fatal(err)
		}

		// Missing workspace (no token): WarnLeftoverStageDirsForCwd reports it once.
		var missingWarn bytes.Buffer
		WarnLeftoverStageDirsForCwd(&missingWarn, work, gw.wrapperEnv(false, nil))
		if count := strings.Count(missingWarn.String(), abandoned); count != 1 {
			t.Fatalf("missing-workspace leftover warnings = %d (%q), want 1", count, missingWarn.String())
		}

		// First session that auto-enrolls + sess.WarnLeftoverStageDirs reports ONCE total.
		var firstWarn bytes.Buffer
		sess, err := OpenGatewaySession(t.Context(), SessionOptions{
			Cwd:      work,
			Mode:     CallModeControl,
			Getenv:   gw.wrapperEnv(true, nil),
			Now:      gw.Now,
			Warnings: &firstWarn,
			Notices:  &firstWarn,
		})
		if err != nil {
			t.Fatalf("OpenGatewaySession enroll: %v", err)
		}
		sess.WarnLeftoverStageDirs(&firstWarn)
		_ = sess.Close()
		if count := strings.Count(firstWarn.String(), abandoned); count != 1 {
			t.Fatalf("enrolling session leftover warnings = %d (%q), want 1", count, firstWarn.String())
		}

		// Subsequent session on existing workspace + sess.WarnLeftoverStageDirs reports ONCE.
		var secondWarn bytes.Buffer
		sess2, err := OpenGatewaySession(t.Context(), SessionOptions{
			Cwd:      work,
			Mode:     CallModeControl,
			Getenv:   gw.wrapperEnv(false, nil),
			Now:      gw.Now,
			Warnings: &secondWarn,
			Notices:  &secondWarn,
		})
		if err != nil {
			t.Fatalf("OpenGatewaySession existing: %v", err)
		}
		sess2.WarnLeftoverStageDirs(&secondWarn)
		sess2.WarnLeftoverStageDirs(&secondWarn)
		_ = sess2.Close()
		if count := strings.Count(secondWarn.String(), abandoned); count != 1 {
			t.Fatalf("existing session leftover warnings = %d (%q), want 1", count, secondWarn.String())
		}
	})
}

func TestParentLockBusyTimesOutWithClearError(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()

	origTimeout := parentLockTimeout
	parentLockTimeout = 100 * time.Millisecond
	t.Cleanup(func() { parentLockTimeout = origTimeout })

	// Hold an external flock on work (simulating `flock -F . gw init`).
	fd, err := syscall.Open(work, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)

	start := time.Now()
	_, err = Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	elapsed := time.Since(start)
	if !errors.Is(err, ErrParentLockBusy) {
		t.Fatalf("Init while parent locked externally = %v, want ErrParentLockBusy", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Init waited too long (%v) on busy parent lock", elapsed)
	}
	msg := FormatClientError(err)
	if !strings.Contains(msg, "another gw init is creating a workspace here") {
		t.Fatalf("FormatClientError = %q, want busy message", msg)
	}
	if gw.enrollHits.Load() != 0 {
		t.Fatalf("enroll POSTs = %d, want 0", gw.enrollHits.Load())
	}
	assertNoStageDirs(t, work)
}

func TestRestrictiveUmask0400CleansEmptyStageAndReportsActionableError(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	t.Run("three_attempts_leave_zero_stages", func(t *testing.T) {
		work := t.TempDir()
		oldMask := syscall.Umask(0o400)
		t.Cleanup(func() { syscall.Umask(oldMask) })

		for i := range 3 {
			_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			if err == nil {
				t.Fatalf("attempt %d: Init succeeded under umask 0400", i+1)
			}
			msg := FormatClientError(err)
			if !strings.Contains(msg, "umask") || strings.Contains(msg, "local system operation failed") {
				t.Fatalf("attempt %d: FormatClientError = %q, want actionable umask error", i+1, msg)
			}
			assertNoStageDirs(t, work)
		}
		if gw.enrollHits.Load() != 0 {
			t.Fatalf("enroll POSTs = %d, want 0", gw.enrollHits.Load())
		}
	})

	t.Run("cleanup_failure_after_mkdir_names_leftover", func(t *testing.T) {
		work := t.TempDir()
		oldMask := syscall.Umask(0o400)
		origHook := removeEmptyCreatedDirHook
		var leftover string
		removeEmptyCreatedDirHook = func(parentFD int, name string) error {
			leftover = filepath.Join(work, name)
			return syscall.EIO
		}
		t.Cleanup(func() {
			removeEmptyCreatedDirHook = origHook
			syscall.Umask(oldMask)
			if leftover != "" {
				_ = os.Chmod(leftover, 0o700)
				_ = os.RemoveAll(leftover)
			}
		})

		_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err == nil {
			t.Fatal("Init succeeded under umask 0400")
		}
		msg := FormatClientError(err)
		if leftover == "" || !strings.Contains(msg, leftover) {
			t.Fatalf("FormatClientError = %q, want leftover path %q", msg, leftover)
		}
	})
}

type triggerDeadlineCtx struct {
	context.Context
	done    chan struct{}
	expired atomic.Bool
}

func (c *triggerDeadlineCtx) Done() <-chan struct{} { return c.done }
func (c *triggerDeadlineCtx) Err() error {
	if c.expired.Load() {
		return context.DeadlineExceeded
	}
	return c.Context.Err()
}
func (c *triggerDeadlineCtx) expire() {
	if c.expired.CompareAndSwap(false, true) {
		close(c.done)
	}
}

func TestPostPublishVerificationTimeoutNotMisclassifiedAsRelocation(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		wantErr error
	}{
		{name: "deadline_exceeded", wantErr: context.DeadlineExceeded},
		{name: "canceled", wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := startTestGateway(t, baseNow)
			work := t.TempDir()

			var ctx context.Context
			origHook := afterEnrollPublishHook
			if tc.wantErr == context.DeadlineExceeded {
				dctx := &triggerDeadlineCtx{Context: t.Context(), done: make(chan struct{})}
				ctx = dctx
				afterEnrollPublishHook = func() {
					afterEnrollPublishHook = nil
					dctx.expire()
				}
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(t.Context())
				t.Cleanup(cancel)
				afterEnrollPublishHook = func() {
					afterEnrollPublishHook = nil
					cancel()
				}
			}
			t.Cleanup(func() { afterEnrollPublishHook = origHook })

			res, err := Init(ctx, InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Init error = %v, want %v", err, tc.wantErr)
			}
			if errors.Is(err, ErrWorkspaceRelocated) {
				t.Fatalf("post-publish %s was misclassified as ErrWorkspaceRelocated: %v", tc.name, err)
			}
			if res.Generation == "" {
				t.Fatalf("expected published generation metadata alongside %s: %+v", tc.name, res)
			}
			if tc.wantErr == context.DeadlineExceeded {
				msg := FormatClientError(err)
				if !strings.Contains(msg, "published") || !strings.Contains(msg, "verification failed") {
					t.Fatalf("FormatClientError = %q, want published + verification failed", msg)
				}
			}
			// Published workspace must load cleanly on a fresh context.
			if gen := currentGen(t, work, gw); gen != res.Generation {
				t.Fatalf("fresh load generation = %q, want %q", gen, res.Generation)
			}
		})
	}
}

func TestResolveForInitSerializesWithConcurrentInit(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	entered := make(chan struct{})
	release := make(chan struct{})
	gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
		if hit == 1 {
			close(entered)
			<-release
		}
	})
	work := t.TempDir()

	type initOut struct {
		res InitResult
		err error
	}
	chInit := make(chan initOut, 1)
	go func() {
		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		chInit <- initOut{res, err}
	}()
	select {
	case <-entered:
	case got := <-chInit:
		t.Fatalf("Init returned before /gw/v1/enroll: %+v", got)
	}

	type resOut struct {
		ws  *Workspace
		err error
	}
	chResolve := make(chan resOut, 1)
	go func() {
		ws, err := ResolveForInit(t.Context(), work, gw.wrapperEnv(false, nil))
		chResolve <- resOut{ws, err}
	}()
	waitForOpenFDCount(t, work, 4)
	close(release)

	gotInit := <-chInit
	gotRes := <-chResolve
	if gotRes.ws != nil {
		defer gotRes.ws.Close()
	}
	if gotInit.err != nil || gotInit.res.Outcome != InitEnrolled {
		t.Fatalf("Init = %+v, want InitEnrolled", gotInit)
	}
	if gotRes.err != nil || gotRes.ws == nil {
		t.Fatalf("ResolveForInit = (%v, %v), want open workspace", gotRes.ws, gotRes.err)
	}
	gen, err := gotRes.ws.CurrentGenerationID()
	if err != nil || gen != gotInit.res.Generation {
		t.Fatalf("ResolveForInit generation = (%q, %v), want %q", gen, err, gotInit.res.Generation)
	}
	if gw.enrollHits.Load() != 1 {
		t.Fatalf("enroll POSTs = %d, want 1", gw.enrollHits.Load())
	}
}

func TestAWSPostPublishSyncWarningOmitsEnrollmentFailedPrefix(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()

	origFsync := fsyncParentDirFunc
	fsyncParentDirFunc = func(int) error { return syscall.EIO }
	t.Cleanup(func() { fsyncParentDirFunc = origFsync })

	var notices bytes.Buffer
	wiring, err := PrepareAWSExec(t.Context(), SessionOptions{
		Cwd:     work,
		Getenv:  gw.wrapperEnv(true, nil),
		Now:     gw.Now,
		Notices: &notices,
	})
	if err != nil {
		t.Fatalf("PrepareAWSExec: %v", err)
	}
	if wiring.generation == "" {
		t.Fatalf("PrepareAWSExec did not wire published generation: %+v", wiring)
	}
	got := notices.String()
	if !strings.Contains(got, "durability uncertain") || !strings.Contains(got, "published") {
		t.Fatalf("notices = %q, want durability uncertain warning", got)
	}
	if strings.Contains(got, "could not enroll with the gateway") {
		t.Fatalf("notices = %q, must not include generic 'could not enroll' prefix", got)
	}
}
