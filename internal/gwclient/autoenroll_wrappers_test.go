package gwclient

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
