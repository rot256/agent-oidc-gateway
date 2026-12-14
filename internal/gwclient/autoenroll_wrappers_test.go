package gwclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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
	"golang.org/x/sys/unix"
)

// wrapperEnv is the test gateway environment plus extra variables, for a
// working directory without GW_DIR. Searches stay below the test guard's
// empty sentinel workspace so it does not count as a workspace in a fixture.
func (g *testGateway) wrapperEnv(tokenOK bool, extra map[string]string) GetenvFunc {
	env := map[string]string{
		EnvOrigin:      g.origin,
		EnvServerCert:  g.pinFile,
		EnvCeilingDirs: os.TempDir(),
	}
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

	// Interrupted partial layout in parent/.gw (lock only, no format/current):
	// refused read-only with clear recovery guidance; creates nothing in sub.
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
	_, err = Init(t.Context(), InitOptions{Cwd: partialSub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("Init below partial parent .gw = %v, want ErrPathRejected", err)
	}
	if msg := FormatClientError(err); !strings.Contains(msg, "remove the incomplete workspace") || !strings.Contains(msg, "empty directory") {
		t.Fatalf("FormatClientError = %q, want incomplete-workspace recovery advice", msg)
	}
	entries, err = os.ReadDir(partialGW)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", partialGW, err)
	}
	if len(entries) != 1 || entries[0].Name() != lockFilename {
		t.Fatalf("Init modified partial parent .gw; got %d entries, want only %q", len(entries), lockFilename)
	}
	if _, statErr := os.Lstat(filepath.Join(partialSub, ".gw")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("refusal created state in sub: %v", statErr)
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

	// An empty 0700 .gw: the session enrolls via stage+rename, and the wiring uses that identity.
	empty := t.TempDir()
	if err := os.Mkdir(filepath.Join(empty, ".gw"), 0o700); err != nil {
		t.Fatal(err)
	}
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

	t.Run("precreated_empty_dir_file_added_during_post_preserves_caller_file", func(t *testing.T) {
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
				Getenv: gw.wrapperEnv(true, map[string]string{EnvDir: gwDir}),
				Now:    gw.Now,
			})
			errCh <- err
		}()
		waitEntered(t, entered, errCh)
		if err := os.WriteFile(filepath.Join(gwDir, "caller-file"), []byte("mine"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		err := <-errCh
		if !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("Init replacing non-empty dir = %v, want ErrLocalCommit", err)
		}
		data, rerr := os.ReadFile(filepath.Join(gwDir, "caller-file"))
		if rerr != nil || string(data) != "mine" {
			t.Fatalf("caller file in pre-created dir was lost or modified: %q, %v", data, rerr)
		}
		assertNoStageDirs(t, root)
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
		if !slices.Equal(names, []string{"keep"}) {
			t.Fatalf("pre-created directory entries on failed init: got %v, want only [keep]", names)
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
		// Creator A holds parentFD + dupFD on work (2 fds); PrepareRun's Init
		// opens parentFD + dupFD on work (4 total) while waiting on parentLock.
		waitForOpenFDCount(t, work, 4)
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

func TestAutoEnrollAcceptsPreCreatedEmptyAndRefusesPartialDirs(t *testing.T) {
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
	}

	// 1. Pre-created empty 0700 GW_DIR enrolls on first use via stage+rename.
	for _, caller := range []string{"aws", "run_aws", "git", "session"} {
		t.Run("empty_gw_dir_"+caller, func(t *testing.T) {
			gw := startTestGateway(t, baseNow)
			_, awsConfig, _ := prepareRunHelpers(t, gw)
			root := t.TempDir()
			gwDir := filepath.Join(root, "state")
			if err := os.Mkdir(gwDir, 0o700); err != nil {
				t.Fatal(err)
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
				t.Fatalf("empty_gw_dir/%s notices = %q, want enrollment notice", caller, notices.String())
			}
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("empty_gw_dir/%s enrollHits = %d, want 1", caller, gw.enrollHits.Load())
			}
		})
	}

	// 2. Partial GW_DIR without `current` is refused untouched with recovery advice.
	t.Run("partial_gw_dir_refused", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		root := t.TempDir()
		gwDir := filepath.Join(root, "state")
		makePartial(t, gwDir)
		env := gw.env(gwDir)
		for _, fn := range []struct {
			name string
			call func() error
		}{
			{"init", func() error {
				_, err := Init(t.Context(), InitOptions{Cwd: root, Getenv: env, Now: gw.Now})
				return err
			}},
			{"aws", func() error {
				_, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now})
				return err
			}},
			{"run_aws", func() error {
				_, err := PrepareRun(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
				return err
			}},
			{"session", func() error {
				_, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: root, Getenv: env, Now: gw.Now})
				return err
			}},
		} {
			err := fn.call()
			if !errors.Is(err, ErrPathRejected) {
				t.Fatalf("%s on partial GW_DIR = %v, want ErrPathRejected", fn.name, err)
			}
			if msg := FormatClientError(err); !strings.Contains(msg, "remove the incomplete workspace") || !strings.Contains(msg, "empty directory") {
				t.Fatalf("%s FormatClientError = %q, want recovery advice", fn.name, msg)
			}
		}
		if gw.requestHits.Load() != 0 {
			t.Fatalf("partial GW_DIR made %d gateway requests, want 0", gw.requestHits.Load())
		}
	})

	// 3. GW_DIR unset: own empty .gw and inherited empty parent .gw enroll cleanly
	// without adopting an enrolled grandparent; partial own/parent dirs refuse cleanly.
	for _, kind := range []string{"own_empty", "parent_empty"} {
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
			if kind == "own_empty" {
				targetDir = filepath.Join(sub, ".gw")
			} else {
				targetDir = filepath.Join(parent, ".gw")
			}
			if err := os.Mkdir(targetDir, 0o700); err != nil {
				t.Fatal(err)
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
			if kind == "parent_empty" {
				entries, err := os.ReadDir(targetDir)
				if err != nil || len(entries) != 0 {
					t.Fatalf("parent_empty mutated parent .gw: entries=%v err=%v", entries, err)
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

func TestInitBelowFormatOnlyParentDotGWRefusesReadOnly(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	// A 0700 parent/.gw with only a format marker (no current) is an incomplete
	// workspace: refuse read-only with recovery advice without contacting the
	// gateway or modifying parent/.gw.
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

	_, err := Init(t.Context(), InitOptions{Cwd: sub, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("Init below format-only parent .gw = %v, want ErrPathRejected", err)
	}
	if msg := FormatClientError(err); !strings.Contains(msg, "remove the incomplete workspace") || !strings.Contains(msg, "empty directory") {
		t.Fatalf("FormatClientError = %q, want incomplete-workspace recovery advice", msg)
	}
	entries, err := os.ReadDir(parentGW)
	if err != nil || len(entries) != 1 || entries[0].Name() != formatFilename {
		t.Fatalf("Init modified format-only parent .gw: entries=%v err=%v", entries, err)
	}
	if gw.requestHits.Load() != 0 {
		t.Fatalf("format-only parent made %d gateway requests, want 0", gw.requestHits.Load())
	}
	if _, statErr := os.Lstat(filepath.Join(sub, ".gw")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("format-only parent created sub/.gw: %v", statErr)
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

func TestUnrecognizedNonEmptyDirRefused(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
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

	// Verify 401 rejection creates no stage directory at all.
	if _, err := Init(t.Context(), InitOptions{
		Cwd:    work,
		Getenv: gw.wrapperEnv(false, map[string]string{EnvClientToken: badToken}),
		Now:    gw.Now,
	}); err == nil {
		t.Fatal("Init with bad token succeeded")
	}
	assertNoStageDirs(t, work)

	// Trigger stage cleanup during a failed local commit (destination created
	// during POST so renameNoReplaceAt fails with EEXIST) and inject cleanup EIO.
	entered := make(chan struct{})
	release := make(chan struct{})
	gw2 := startTestGatewayWithEnrollHook(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), func(hit int64) {
		if hit == 1 {
			close(entered)
			<-release
		}
	})
	work2 := t.TempDir()
	origRemove := removeStageDirFunc
	var leftoverStage string
	removeStageDirFunc = func(parentFD int, st *stagedTree) error {
		leftoverStage = filepath.Join(work2, st.stageName)
		return syscall.EIO
	}
	t.Cleanup(func() {
		removeStageDirFunc = origRemove
		if leftoverStage != "" {
			_ = os.RemoveAll(leftoverStage)
		}
	})

	var warnings bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		_, err := Init(t.Context(), InitOptions{
			Cwd:      work2,
			Getenv:   gw2.wrapperEnv(true, nil),
			Now:      gw2.Now,
			Warnings: &warnings,
		})
		errCh <- err
	}()
	select {
	case <-entered:
	case err := <-errCh:
		t.Fatalf("Init returned before /gw/v1/enroll: %v", err)
	}
	if err := os.Mkdir(filepath.Join(work2, DefaultStateDirName), 0o700); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)

	err := <-errCh
	if !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("primary error = %v, want EEXIST", err)
	}
	if !strings.Contains(warnings.String(), "gw: warning: could not remove temporary enrollment directory ") || !strings.Contains(warnings.String(), stageNamePrefix) {
		t.Fatalf("warnings = %q, want stage cleanup warning naming retained path", warnings.String())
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
		gw.Advance(time.Second)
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
		_ = badToken
		runWithCleanupFault := func(t *testing.T, fn func(gw *testGateway, work string)) {
			t.Helper()
			work := t.TempDir()
			gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
				if hit == 1 {
					// Create destination during POST so publish fails with
					// EEXIST and invokes cleanupStage after gateway accepts.
					_ = os.Mkdir(filepath.Join(work, DefaultStateDirName), 0o700)
				}
			})
			_, _, _ = prepareRunHelpers(t, gw)
			origRemove := removeStageDirFunc
			var leftovers []string
			removeStageDirFunc = func(parentFD int, st *stagedTree) error {
				leftovers = append(leftovers, filepath.Join(work, st.stageName))
				return syscall.EIO
			}
			t.Cleanup(func() {
				removeStageDirFunc = origRemove
				for _, p := range leftovers {
					_ = os.RemoveAll(p)
				}
			})
			fn(gw, work)
		}

		// PrepareAWSExec with only Notices set (matching cmd/gw/aws.go).
		runWithCleanupFault(t, func(gw *testGateway, workAWS string) {
			var awsNotices bytes.Buffer
			if _, err := PrepareAWSExec(t.Context(), SessionOptions{
				Cwd:     workAWS,
				Getenv:  gw.wrapperEnv(true, nil),
				Now:     gw.Now,
				Notices: &awsNotices,
			}); err != nil {
				t.Fatalf("PrepareAWSExec: %v", err)
			}
			if !strings.Contains(awsNotices.String(), "gw: warning: could not remove temporary enrollment directory ") || !strings.Contains(awsNotices.String(), stageNamePrefix) {
				t.Fatalf("PrepareAWSExec notices = %q, want cleanup warning naming retained path", awsNotices.String())
			}
		})

		// PrepareRun aws --version with only Notices set.
		runWithCleanupFault(t, func(gw *testGateway, workRun string) {
			var runNotices bytes.Buffer
			if _, err := PrepareRun(t.Context(), SessionOptions{
				Cwd:     workRun,
				Getenv:  gw.wrapperEnv(true, nil),
				Now:     gw.Now,
				Notices: &runNotices,
			}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"}); err != nil {
				t.Fatalf("PrepareRun: %v", err)
			}
			if !strings.Contains(runNotices.String(), "gw: warning: could not remove temporary enrollment directory ") || !strings.Contains(runNotices.String(), stageNamePrefix) {
				t.Fatalf("PrepareRun notices = %q, want cleanup warning naming retained path", runNotices.String())
			}
		})

		// PrepareGitExec with only Notices set.
		runWithCleanupFault(t, func(gw *testGateway, workGit string) {
			var gitNotices bytes.Buffer
			if _, err := PrepareGitExec(t.Context(), []string{"status"}, GitExecOptions{
				Cwd:     workGit,
				Getenv:  gw.wrapperEnv(true, nil),
				Environ: []string{"PATH=/usr/bin:/bin"},
				Now:     gw.Now,
				GitBin:  "/usr/bin/git",
				Notices: &gitNotices,
			}); err != nil {
				t.Fatalf("PrepareGitExec: %v", err)
			}
			if !strings.Contains(gitNotices.String(), "gw: warning: could not remove temporary enrollment directory ") || !strings.Contains(gitNotices.String(), stageNamePrefix) {
				t.Fatalf("PrepareGitExec notices = %q, want cleanup warning naming retained path", gitNotices.String())
			}
		})

		// Explicit quiet mode (Warnings: io.Discard) suppresses cleanup warning
		// while still delivering the enrollment failure notice to Notices.
		runWithCleanupFault(t, func(gw *testGateway, workQuiet string) {
			var quietNotices bytes.Buffer
			if _, err := PrepareAWSExec(t.Context(), SessionOptions{
				Cwd:      workQuiet,
				Getenv:   gw.wrapperEnv(true, nil),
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

	t.Run("no_stage_exists_during_network_post", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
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
		// No stage directory (nor .gw) may exist on disk while POST is in flight.
		entries, err := os.ReadDir(work)
		if err != nil {
			close(release)
			t.Fatal(err)
		}
		if len(entries) != 0 {
			close(release)
			t.Fatalf("filesystem touched before enrollment POST completed: %v", entries)
		}
		close(release)
		if err := <-errCh; err != nil {
			t.Fatalf("Init: %v", err)
		}
	})

	t.Run("publishStageDirAt_refuses_replaced_stage_and_preserves_both", func(t *testing.T) {
		work := t.TempDir()
		stateDir := filepath.Join(work, DefaultStateDirName)
		movedStage := filepath.Join(work, "moved-stage")

		parentFD, _, err := openDirNoFollow(work, false)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(parentFD)

		stageName, stageFD, stageSt, err := createPrivateStageDir(parentFD, work)
		if err != nil {
			t.Fatal(err)
		}
		staged := newStagedTree(stageName, stageFD, stageSt)
		defer staged.Close()
		if err := initStageLayoutTracked(staged, filepath.Join(work, stageName)); err != nil {
			t.Fatal(err)
		}

		stagePath := filepath.Join(work, stageName)
		if err := os.Rename(stagePath, movedStage); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(stagePath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stagePath, "marker"), []byte("foreign"), 0o600); err != nil {
			t.Fatal(err)
		}

		renamed, mismatch, err := publishStageDirAt(parentFD, work, stateDir, stageName, stageSt, false)
		if renamed || !mismatch || !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("publishStageDirAt = (renamed=%v, mismatch=%v, err=%v), want (false, true, ErrWorkspaceRelocated)", renamed, mismatch, err)
		}
		msg := FormatClientError(err)
		if !strings.Contains(msg, stageName) || !strings.Contains(msg, "leaving both untouched") {
			t.Fatalf("FormatClientError = %q, want stage path and untouched notice", msg)
		}
		if _, statErr := os.Lstat(stateDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("foreign directory was erroneously published into .gw: %v", statErr)
		}
		data, err := os.ReadFile(filepath.Join(stagePath, "marker"))
		if err != nil || string(data) != "foreign" {
			t.Fatalf("foreign marker directory was modified or deleted: %q, %v", data, err)
		}
		for _, entry := range []string{formatFilename, lockFilename, gensDirName} {
			if _, statErr := os.Lstat(filepath.Join(movedStage, entry)); statErr != nil {
				t.Fatalf("staged entry %s missing in moved stage: %v", entry, statErr)
			}
		}
	})

	t.Run("removeTrackedStageTree_preserves_unexpected_or_replaced_entries", func(t *testing.T) {
		newStage := func(t *testing.T) (string, int, *stagedTree) {
			t.Helper()
			work := t.TempDir()
			parentFD, _, err := openDirNoFollow(work, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Close(parentFD) })
			stageName, stageFD, stageSt, err := createPrivateStageDir(parentFD, work)
			if err != nil {
				t.Fatal(err)
			}
			staged := newStagedTree(stageName, stageFD, stageSt)
			t.Cleanup(staged.Close)
			if err := initStageLayoutTracked(staged, filepath.Join(work, stageName)); err != nil {
				t.Fatal(err)
			}
			return work, parentFD, staged
		}

		t.Run("added_file", func(t *testing.T) {
			work, parentFD, staged := newStage(t)
			callerFile := filepath.Join(work, staged.stageName, "caller-doc")
			if err := os.WriteFile(callerFile, []byte("precious"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := removeTrackedStageTree(parentFD, staged); err == nil {
				t.Fatal("removeTrackedStageTree succeeded despite unexpected caller entry")
			}
			data, err := os.ReadFile(callerFile)
			if err != nil || string(data) != "precious" {
				t.Fatalf("caller file inside stage was deleted or modified: %q, %v", data, err)
			}
		})

		t.Run("replaced_format_marker", func(t *testing.T) {
			work, parentFD, staged := newStage(t)
			fmtPath := filepath.Join(work, staged.stageName, formatFilename)
			if err := os.Rename(fmtPath, filepath.Join(work, "orig-format")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fmtPath, []byte("caller-format"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := removeTrackedStageTree(parentFD, staged); err == nil {
				t.Fatal("removeTrackedStageTree succeeded despite replaced format file")
			}
			data, err := os.ReadFile(fmtPath)
			if err != nil || string(data) != "caller-format" {
				t.Fatalf("replaced format file was deleted or modified: %q, %v", data, err)
			}
		})

		t.Run("replaced_gens_dir", func(t *testing.T) {
			work, parentFD, staged := newStage(t)
			gensPath := filepath.Join(work, staged.stageName, gensDirName)
			if err := os.Rename(gensPath, filepath.Join(work, "orig-gens")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(gensPath, 0o700); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(gensPath, "caller-marker")
			if err := os.WriteFile(marker, []byte("keep-me"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := removeTrackedStageTree(parentFD, staged); err == nil {
				t.Fatal("removeTrackedStageTree succeeded despite replaced gens directory")
			}
			data, err := os.ReadFile(marker)
			if err != nil || string(data) != "keep-me" {
				t.Fatalf("caller marker in replaced gens was deleted or modified: %q, %v", data, err)
			}
		})

		t.Run("moved_stage_with_added_file", func(t *testing.T) {
			work, parentFD, staged := newStage(t)
			moved := filepath.Join(work, "moved-stage")
			if err := os.Rename(filepath.Join(work, staged.stageName), moved); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(moved, "caller-moved-doc")
			if err := os.WriteFile(marker, []byte("keep-moved"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := removeTrackedStageTree(parentFD, staged); err == nil {
				t.Fatal("removeTrackedStageTree succeeded despite moved stage directory")
			}
			data, err := os.ReadFile(marker)
			if err != nil || string(data) != "keep-moved" {
				t.Fatalf("caller file in moved stage was deleted or modified: %q, %v", data, err)
			}
			if _, err := os.Lstat(filepath.Join(moved, formatFilename)); err != nil {
				t.Fatalf("original format file inside moved stage was deleted: %v", err)
			}
		})
	})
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
			gw.Advance(time.Second)
			hitsBefore := gw.enrollHits.Load()
			_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			if err == nil {
				t.Fatalf("attempt %d: Init succeeded under umask 0400", i+1)
			}
			msg := FormatClientError(err)
			if !strings.Contains(msg, "umask") || strings.Contains(msg, "local system operation failed") {
				t.Fatalf("attempt %d: FormatClientError = %q, want actionable umask error", i+1, msg)
			}
			if gw.enrollHits.Load()-hitsBefore > 1 {
				t.Fatalf("attempt %d: retried enroll POST (%d hits)", i+1, gw.enrollHits.Load()-hitsBefore)
			}
			assertNoStageDirs(t, work)
		}
	})

	t.Run("cleanup_failure_after_mkdir_names_leftover", func(t *testing.T) {
		gw.Advance(time.Second)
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

func TestCurrentPointerNoReplaceAndCompareThenSwap(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("precreated_workspace_current_no_replace", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		dotGW := filepath.Join(work, DefaultStateDirName)
		if err := os.Mkdir(dotGW, 0o700); err != nil {
			t.Fatal(err)
		}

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
		// Place a caller file into the `current` slot while POST is in flight.
		curPath := filepath.Join(dotGW, currentFilename)
		if err := os.WriteFile(curPath, []byte("caller-current"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		var wantSt syscall.Stat_t
		if err := syscall.Lstat(curPath, &wantSt); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)

		if err := <-errCh; err == nil {
			t.Fatal("Init overwrote caller file at current in pre-created workspace")
		}
		var gotSt syscall.Stat_t
		if err := syscall.Lstat(curPath, &gotSt); err != nil || !sameFileIdentity(gotSt, wantSt) {
			t.Fatalf("caller current inode changed or vanished: err=%v", err)
		}
		data, err := os.ReadFile(curPath)
		if err != nil || string(data) != "caller-current" {
			t.Fatalf("caller current contents = %q, %v", data, err)
		}
	})

	t.Run("replacement_current_moved_and_replaced_refuses_swap", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 2 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err != nil {
			t.Fatal(err)
		}
		gw.Advance(8 * 24 * time.Hour)

		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			errCh <- err
		}()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("replacement Init returned before /gw/v1/enroll: %v", err)
		}
		dotGW := filepath.Join(work, DefaultStateDirName)
		curPath := filepath.Join(dotGW, currentFilename)
		if err := os.Rename(curPath, filepath.Join(dotGW, "old-current")); err != nil {
			close(release)
			t.Fatal(err)
		}
		if err := os.WriteFile(curPath, []byte("caller-replacement"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		var wantSt syscall.Stat_t
		if err := syscall.Lstat(curPath, &wantSt); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)

		if err := <-errCh; err == nil {
			t.Fatal("replacement Init overwrote replaced current pointer")
		}
		var gotSt syscall.Stat_t
		if err := syscall.Lstat(curPath, &gotSt); err != nil || !sameFileIdentity(gotSt, wantSt) {
			t.Fatalf("caller replacement current inode changed or vanished: err=%v", err)
		}
		data, err := os.ReadFile(curPath)
		if err != nil || string(data) != "caller-replacement" {
			t.Fatalf("caller replacement current contents = %q, %v", data, err)
		}
	})
}

func TestProjectMovedDuringFinalSharedLockWaitReturnsRelocation(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("new_enrollment_moved_while_waiting_on_shared_lock", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		parent := t.TempDir()
		proj := filepath.Join(parent, "proj")
		moved := filepath.Join(parent, "proj-moved")
		if err := os.Mkdir(proj, 0o700); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(proj, DefaultStateDirName, lockFilename)

		lockHeld := make(chan struct{})
		releaseDone := make(chan struct{})
		origHook := beforeVerifySharedLockHook
		beforeVerifySharedLockHook = func() {
			beforeVerifySharedLockHook = nil
			fd, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
			if err != nil {
				t.Errorf("open published lock: %v", err)
				close(lockHeld)
				close(releaseDone)
				return
			}
			if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
				_ = syscall.Close(fd)
				t.Errorf("flock published lock: %v", err)
				close(lockHeld)
				close(releaseDone)
				return
			}
			close(lockHeld)
			go func() {
				defer close(releaseDone)
				defer syscall.Close(fd)
				defer syscall.Flock(fd, syscall.LOCK_UN)
				waitForOpenFDCount(t, lockPath, 2)
				if err := os.Rename(proj, moved); err != nil {
					t.Errorf("rename proj during shared-lock wait: %v", err)
				}
				time.Sleep(40 * time.Millisecond)
			}()
		}
		t.Cleanup(func() { beforeVerifySharedLockHook = origHook })

		_, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		<-lockHeld
		<-releaseDone
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("Init moved during final shared-lock wait = %v, want ErrWorkspaceRelocated", err)
		}
	})

	t.Run("kept_identity_moved_while_waiting_on_shared_lock", func(t *testing.T) {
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
		lockPath := filepath.Join(proj, DefaultStateDirName, lockFilename)

		// Synchronously acquire LOCK_EX right before verifyWorkspaceAfterInit
		// takes LOCK_SH, then move proj while verification blocks on LOCK_SH.
		lockHeld := make(chan struct{})
		releaseDone := make(chan struct{})
		origHook := beforeVerifySharedLockHook
		beforeVerifySharedLockHook = func() {
			beforeVerifySharedLockHook = nil
			fd, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
			if err != nil {
				t.Errorf("open lock: %v", err)
				close(lockHeld)
				close(releaseDone)
				return
			}
			if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
				_ = syscall.Close(fd)
				t.Errorf("flock: %v", err)
				close(lockHeld)
				close(releaseDone)
				return
			}
			close(lockHeld)
			go func() {
				defer close(releaseDone)
				defer syscall.Close(fd)
				defer syscall.Flock(fd, syscall.LOCK_UN)
				waitForOpenFDCount(t, lockPath, 2)
				if err := os.Rename(proj, moved); err != nil {
					t.Errorf("rename proj: %v", err)
				}
				time.Sleep(40 * time.Millisecond)
			}()
		}
		t.Cleanup(func() { beforeVerifySharedLockHook = origHook })

		_, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		<-lockHeld
		<-releaseDone
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("InitKept moved during final shared-lock wait = %v, want ErrWorkspaceRelocated", err)
		}
	})
}

func TestParentMovedDuringParentLockWaitRefusesRedirect(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("init_refuses_replacement_project", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		root := t.TempDir()
		projA := filepath.Join(root, "proj")
		projAMoved := filepath.Join(root, "proj-moved")
		projB := filepath.Join(root, "proj-replacement")
		if err := os.Mkdir(projA, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(projB, DefaultStateDirName), 0o700); err != nil {
			t.Fatal(err)
		}

		fd, err := syscall.Open(projA, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
			_ = syscall.Close(fd)
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{Cwd: projA, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			errCh <- err
		}()
		// Wait for Init to open projA and its dupFD for flock (1 test fd + 2 Init fds = 3).
		waitForOpenFDCount(t, projA, 3)

		if err := os.Rename(projA, projAMoved); err != nil {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = syscall.Close(fd)
			t.Fatal(err)
		}
		if err := os.Rename(projB, projA); err != nil {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = syscall.Close(fd)
			t.Fatal(err)
		}
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = syscall.Close(fd)

		err = <-errCh
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("Init after parent swap during parent-lock wait = %v, want ErrWorkspaceRelocated", err)
		}
		if gw.enrollHits.Load() != 0 {
			t.Fatalf("enroll POSTs = %d, want 0", gw.enrollHits.Load())
		}
		if _, statErr := os.Lstat(filepath.Join(projA, DefaultStateDirName, currentFilename)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("replacement project was erroneously enrolled: %v", statErr)
		}
	})

	t.Run("resolve_for_init_refuses_replacement_project", func(t *testing.T) {
		root := t.TempDir()
		projA := filepath.Join(root, "proj")
		projAMoved := filepath.Join(root, "proj-moved")
		projB := filepath.Join(root, "proj-replacement")
		if err := os.Mkdir(projA, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(projB, DefaultStateDirName), 0o700); err != nil {
			t.Fatal(err)
		}

		fd, err := syscall.Open(projA, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
			_ = syscall.Close(fd)
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		go func() {
			ws, err := ResolveForInit(t.Context(), projA, makeMapGetenv(nil))
			if ws != nil {
				_ = ws.Close()
			}
			errCh <- err
		}()
		waitForOpenFDCount(t, projA, 3)

		if err := os.Rename(projA, projAMoved); err != nil {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = syscall.Close(fd)
			t.Fatal(err)
		}
		if err := os.Rename(projB, projA); err != nil {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = syscall.Close(fd)
			t.Fatal(err)
		}
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = syscall.Close(fd)

		err = <-errCh
		if !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("ResolveForInit after parent swap = %v, want ErrWorkspaceRelocated", err)
		}
		// Replacement project's empty .gw must not have been formatted.
		if _, statErr := os.Lstat(filepath.Join(projA, DefaultStateDirName, formatFilename)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("replacement project .gw was formatted: %v", statErr)
		}
	})
}

func TestLeftoverStageClassificationConservativeForAmbiguousState(t *testing.T) {
	root := t.TempDir()
	wsPath := filepath.Join(root, DefaultStateDirName)

	// 1. Format marker + unrelated user document: inspect only, NEVER "remove it manually".
	withDoc := filepath.Join(root, stageNamePrefix+"aaaaaaaaaaaaaaaa")
	if err := os.MkdirAll(filepath.Join(withDoc, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withDoc, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withDoc, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withDoc, "notes.txt"), []byte("user doc"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Non-empty gens tree without current: inspect only, NEVER "remove it manually".
	withGens := filepath.Join(root, stageNamePrefix+"bbbbbbbbbbbbbbbb")
	if err := os.MkdirAll(filepath.Join(withGens, gensDirName, "somegen"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withGens, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withGens, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Busy pre-created target holding its own workspace lock: silent.
	busy := filepath.Join(root, stageNamePrefix+"cccccccccccccccc")
	if err := os.MkdirAll(filepath.Join(busy, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(busy, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	busyLockPath := filepath.Join(busy, lockFilename)
	if err := os.WriteFile(busyLockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	busyFD, err := syscall.Open(busyLockPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(busyFD)
	if err := syscall.Flock(busyFD, syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(busyFD, syscall.LOCK_UN)

	// 4. Clearly abandoned exact layout (format + unlocked lock + empty gens): removal advice.
	abandoned := filepath.Join(root, stageNamePrefix+"dddddddddddddddd")
	if err := os.MkdirAll(filepath.Join(abandoned, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	WarnLeftoverStageDirs(&out, wsPath)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 diagnostic lines (withDoc, withGens, abandoned; busy skipped), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], withDoc) || !strings.Contains(lines[0], "inspect before removing") || strings.Contains(lines[0], "remove it manually") {
		t.Fatalf("line 0 (with user doc) = %q, want inspection advice only", lines[0])
	}
	if !strings.Contains(lines[1], withGens) || !strings.Contains(lines[1], "inspect before removing") || strings.Contains(lines[1], "remove it manually") {
		t.Fatalf("line 1 (nonempty gens) = %q, want inspection advice only", lines[1])
	}
	if strings.Contains(out.String(), busy) {
		t.Fatalf("busy workspace %s should have been skipped: %q", busy, out.String())
	}
	if !strings.Contains(lines[2], abandoned) || !strings.Contains(lines[2], "remove it manually") {
		t.Fatalf("line 2 (clearly abandoned) = %q, want removal advice", lines[2])
	}
}

func TestMoveDuringReplacementAndRetryRecordErrorGiveRestoreAdvice(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw1 := startTestGateway(t, baseNow)
	entered := make(chan struct{})
	release := make(chan struct{})
	gw2 := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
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
	if _, err := Init(t.Context(), InitOptions{Cwd: proj, Getenv: gw1.wrapperEnv(true, nil), Now: gw1.Now}); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := Init(t.Context(), InitOptions{
			Cwd:     proj,
			Replace: true,
			Getenv:  gw2.wrapperEnv(true, nil),
			Now:     gw2.Now,
		})
		errCh <- err
	}()
	select {
	case <-entered:
	case err := <-errCh:
		t.Fatalf("replacement Init returned before /gw/v1/enroll: %v", err)
	}
	if err := os.Rename(proj, moved); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)

	err := <-errCh
	if !errors.Is(err, ErrWorkspaceRelocated) {
		t.Fatalf("replacement Init after move = %v, want ErrWorkspaceRelocated", err)
	}
	msg := FormatClientError(err)
	if !strings.Contains(msg, "restore the original location") || !strings.Contains(msg, "fresh empty directory") {
		t.Fatalf("replacement move FormatClientError = %q, want restore-or-fresh-dir advice", msg)
	}
	if strings.Contains(msg, "re-run gw init at the new path") {
		t.Fatalf("replacement move FormatClientError = %q, must not advise re-running at new path", msg)
	}

	// Retrying Init at the moved path (with or without --replace) hits
	// workspaceRelocatedError, which must also advise restore-or-fresh-dir.
	_, retryErr := Init(t.Context(), InitOptions{
		Cwd:     moved,
		Replace: true,
		Getenv:  gw2.wrapperEnv(true, nil),
		Now:     gw2.Now,
	})
	if !errors.Is(retryErr, ErrWorkspaceRelocated) {
		t.Fatalf("retry Init at moved path = %v, want ErrWorkspaceRelocated", retryErr)
	}
	retryMsg := FormatClientError(retryErr)
	if !strings.Contains(retryMsg, "restore the original location") || !strings.Contains(retryMsg, "fresh empty directory") {
		t.Fatalf("retry FormatClientError = %q, want restore-or-fresh-dir advice", retryMsg)
	}
}

func TestAWSPostPublishMoveWarningOmitsEnrollmentFailedPrefix(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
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

	var notices bytes.Buffer
	if _, err := PrepareAWSExec(t.Context(), SessionOptions{
		Cwd:     proj,
		Getenv:  gw.wrapperEnv(true, nil),
		Now:     gw.Now,
		Notices: &notices,
	}); err != nil {
		t.Fatalf("PrepareAWSExec: %v", err)
	}
	got := notices.String()
	if !strings.Contains(got, "workspace was published") {
		t.Fatalf("notices = %q, want specific post-publish warning", got)
	}
	if strings.Contains(got, "could not enroll with the gateway") {
		t.Fatalf("notices = %q, must not include generic 'could not enroll' prefix", got)
	}
}

func TestSessionWarnLeftoverStageDirsConcurrentNoRace(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err != nil {
		t.Fatal(err)
	}
	abandoned := filepath.Join(work, stageNamePrefix+"eeeeeeeeeeeeeeee")
	if err := os.MkdirAll(filepath.Join(abandoned, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	sess, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:    work,
		Mode:   CallModeControl,
		Getenv: gw.wrapperEnv(false, nil),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	var bufs [4]bytes.Buffer
	var wg sync.WaitGroup
	for i := range bufs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sess.WarnLeftoverStageDirs(&bufs[idx])
		}(i)
	}
	wg.Wait()

	total := 0
	for i := range bufs {
		total += strings.Count(bufs[i].String(), abandoned)
	}
	if total != 1 {
		t.Fatalf("concurrent WarnLeftoverStageDirs emitted %d warnings across 4 callers, want 1", total)
	}
}

func TestLeftoverStageReportedOnceAcrossFailedSessionSetup(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	parent := t.TempDir()
	proj := filepath.Join(parent, "proj")
	moved := filepath.Join(parent, "proj-moved")
	if err := os.Mkdir(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	abandoned := filepath.Join(proj, stageNamePrefix+"ffffffffffffffff")
	if err := os.MkdirAll(filepath.Join(abandoned, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, lockFilename), nil, 0o600); err != nil {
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

	var stderr bytes.Buffer
	var leftoverReported atomic.Bool
	_, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:              proj,
		Mode:             CallModeControl,
		Getenv:           gw.wrapperEnv(true, nil),
		Now:              gw.Now,
		Warnings:         &stderr,
		Notices:          &stderr,
		LeftoverReported: &leftoverReported,
	})
	if !errors.Is(err, ErrWorkspaceRelocated) {
		t.Fatalf("OpenGatewaySession after post-publish move = %v, want ErrWorkspaceRelocated", err)
	}
	// Mirror cmd/gw/control.go's missing-workspace fallback: the shared atomic
	// flag must prevent a second leftover scan even though err wraps ErrWorkspaceNotFound.
	if (errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled)) &&
		leftoverReported.CompareAndSwap(false, true) {
		WarnLeftoverStageDirsForCwd(&stderr, proj, gw.wrapperEnv(true, nil))
	}
	if count := strings.Count(stderr.String(), abandoned); count != 1 {
		t.Fatalf("leftover warnings across failed setup = %d (%q), want 1", count, stderr.String())
	}
}

func TestPostPublishCurrentDirSyncFailureRetainsTarget(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("first_pointer_precreated_empty_workspace", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		dotGW := filepath.Join(work, DefaultStateDirName)
		if err := os.Mkdir(dotGW, 0o700); err != nil {
			t.Fatal(err)
		}

		// Empty workspace publishes via stage + renameat(2) + parent fsync.
		// Fail parent fsync after rename succeeded.
		var failed atomic.Bool
		origParentSync := fsyncParentDirFunc
		fsyncParentDirFunc = func(fd int) error {
			if failed.CompareAndSwap(false, true) {
				return syscall.EIO
			}
			return syscall.Fsync(fd)
		}
		t.Cleanup(func() { fsyncParentDirFunc = origParentSync })

		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !failed.Load() {
			t.Fatal("expected post-publish parent dir fsync fault to fire")
		}
		if !errors.Is(err, ErrDurabilityUncertain) || !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("Init err = %v, want ErrDurabilityUncertain + ErrLocalCommit", err)
		}
		if res.Generation == "" || res.Name == "" || res.WorkspacePath != dotGW {
			t.Fatalf("InitResult = %+v, want populated published identity", res)
		}
		msg := FormatClientError(err)
		if !strings.Contains(msg, "gateway accepted") || !strings.Contains(msg, "published") || !strings.Contains(msg, "durability uncertain") {
			t.Fatalf("FormatClientError = %q, want published durability-uncertain message", msg)
		}

		// Target generation MUST still exist and load cleanly (no dangling pointer).
		ws, err := DiscoverExisting(t.Context(), work, gw.wrapperEnv(false, nil))
		if err != nil {
			t.Fatalf("DiscoverExisting after post-publish sync EIO: %v", err)
		}
		defer ws.Close()
		loaded, err := ws.LoadCurrentGeneration()
		if err != nil || loaded.ID != res.Generation {
			t.Fatalf("LoadCurrentGeneration = (%v, %v), want %q", loaded, err, res.Generation)
		}
	})

	t.Run("replacement_existing_workspace", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		dotGW := first.WorkspacePath
		var dotGWSt syscall.Stat_t
		if err := syscall.Stat(dotGW, &dotGWSt); err != nil {
			t.Fatal(err)
		}
		gw.Advance(8 * 24 * time.Hour)

		// Fail fsyncDirFunc ONLY once `current` has been replaced with a new ID.
		var failed atomic.Bool
		origSync := fsyncDirFunc
		fsyncDirFunc = func(fd int) error {
			var st syscall.Stat_t
			if syscall.Fstat(fd, &st) == nil && sameFileIdentity(st, dotGWSt) {
				if raw, rerr := os.ReadFile(filepath.Join(dotGW, currentFilename)); rerr == nil &&
					strings.TrimSpace(string(raw)) != first.Generation &&
					failed.CompareAndSwap(false, true) {
					return syscall.EIO
				}
			}
			return syscall.Fsync(fd)
		}
		t.Cleanup(func() { fsyncDirFunc = origSync })

		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !failed.Load() {
			t.Fatal("expected post-replace workspace dir fsync fault to fire")
		}
		if !errors.Is(err, ErrDurabilityUncertain) || !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("replacement Init err = %v, want ErrDurabilityUncertain + ErrLocalCommit", err)
		}
		if res.Outcome != InitReplaced || res.Generation == "" || res.Generation == first.Generation {
			t.Fatalf("InitResult = %+v, want InitReplaced with new generation", res)
		}

		// New target generation MUST be retained and loadable (no dangling pointer).
		ws, err := DiscoverExisting(t.Context(), work, gw.wrapperEnv(false, nil))
		if err != nil {
			t.Fatalf("DiscoverExisting after post-replace sync EIO: %v", err)
		}
		defer ws.Close()
		loaded, err := ws.LoadCurrentGeneration()
		if err != nil || loaded.ID != res.Generation {
			t.Fatalf("LoadCurrentGeneration = (%v, %v), want %q", loaded, err, res.Generation)
		}
	})
}

func TestFirstCurrentPointerAtomicAgainstConcurrentPrepareRun(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	work := t.TempDir()
	dotGW := filepath.Join(work, DefaultStateDirName)
	if err := os.Mkdir(dotGW, 0o700); err != nil {
		t.Fatal(err)
	}

	// Pause the writer right after creating the temp file for `current` inside
	// the private sibling stage (0 bytes written, before rename) and invoke
	// PrepareRun concurrently: the destination `.gw` is still empty so readers
	// never observe an empty `current` file.
	paused := make(chan struct{})
	release := make(chan struct{})
	var hooked atomic.Bool
	origHook := afterCreateExclusiveTempHook
	afterCreateExclusiveTempHook = func(dirFD int, tmpName string) {
		if strings.HasPrefix(tmpName, atomicTempPrefix+currentFilename+".") &&
			hooked.CompareAndSwap(false, true) {
			close(paused)
			<-release
		}
	}
	t.Cleanup(func() { afterCreateExclusiveTempHook = origHook })

	initDone := make(chan struct {
		res InitResult
		err error
	}, 1)
	go func() {
		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		initDone <- struct {
			res InitResult
			err error
		}{res, err}
	}()

	select {
	case <-paused:
	case got := <-initDone:
		t.Fatalf("Init finished without creating temp current file: res=%+v err=%v", got.res, got.err)
	}

	// Concurrent PrepareRun with no token (pure reader) sees ErrNotEnrolled on
	// the empty dir and returns offline wiring immediately without seeing any
	// partial `current` file ("invalid generation ID length 0").
	var readerNotices bytes.Buffer
	_, prepErr := PrepareRun(t.Context(), SessionOptions{
		Cwd:     work,
		Getenv:  gw.wrapperEnv(false, nil),
		Now:     gw.Now,
		Notices: &readerNotices,
	}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
	close(release)

	if prepErr != nil {
		t.Fatalf("concurrent PrepareRun during first current write failed: %v", prepErr)
	}
	got := <-initDone
	if got.err != nil {
		t.Fatalf("Init failed: %v", got.err)
	}
	ws, err := DiscoverExisting(t.Context(), work, gw.wrapperEnv(false, nil))
	if err != nil {
		t.Fatalf("DiscoverExisting: %v", err)
	}
	defer ws.Close()
	loaded, err := ws.LoadCurrentGeneration()
	if err != nil || loaded.ID != got.res.Generation {
		t.Fatalf("LoadCurrentGeneration = (%v, %v), want %q", loaded, err, got.res.Generation)
	}
}

func TestPreCreatedAndReplacementUnchangedBeforeGatewayAccepts(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"

	readNames := func(t *testing.T, dir string) []string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}

	t.Run("precreated_layouts_unchanged_during_post_and_after_401", func(t *testing.T) {
		cases := []struct {
			name     string
			explicit bool
			setup    func(t *testing.T, stateDir string)
			want     []string
		}{
			{
				name: "empty_implicit",
				setup: func(t *testing.T, stateDir string) {
					if err := os.Mkdir(stateDir, 0o700); err != nil {
						t.Fatal(err)
					}
				},
				want: nil,
			},
			{
				name:     "empty_explicit",
				explicit: true,
				setup: func(t *testing.T, stateDir string) {
					if err := os.Mkdir(stateDir, 0o700); err != nil {
						t.Fatal(err)
					}
				},
				want: nil,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				entered := make(chan struct{})
				release := make(chan struct{})
				gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
					if hit == 1 {
						close(entered)
						<-release
					}
				})
				work := t.TempDir()
				stateDir := filepath.Join(work, DefaultStateDirName)
				extra := map[string]string{EnvClientToken: badToken}
				if tc.explicit {
					stateDir = filepath.Join(work, "explicit-state")
					extra[EnvDir] = stateDir
				}
				tc.setup(t, stateDir)

				errCh := make(chan error, 1)
				go func() {
					_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now})
					errCh <- err
				}()
				select {
				case <-entered:
				case err := <-errCh:
					t.Fatalf("Init returned before /gw/v1/enroll: %v", err)
				}

				gotDuring := readNames(t, stateDir)
				if strings.Join(gotDuring, ",") != strings.Join(tc.want, ",") {
					close(release)
					t.Fatalf("entries during held POST = %v, want %v", gotDuring, tc.want)
				}
				close(release)

				if err := <-errCh; err == nil {
					t.Fatal("Init with bad token succeeded unexpectedly")
				}
				gotAfter := readNames(t, stateDir)
				if strings.Join(gotAfter, ",") != strings.Join(tc.want, ",") {
					t.Fatalf("entries after 401 = %v, want %v", gotAfter, tc.want)
				}
			})
		}
	})

	t.Run("replacement_unused_generation_untouched_during_post_and_after_401", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 2 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		unusedDir := filepath.Join(first.WorkspacePath, gensDirName, strings.Repeat("b", 32))
		if err := os.Mkdir(unusedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unusedDir, "note"), []byte("unused"), 0o600); err != nil {
			t.Fatal(err)
		}
		gw.Advance(8 * 24 * time.Hour)

		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{
				Cwd:    work,
				Getenv: gw.wrapperEnv(true, map[string]string{EnvClientToken: badToken}),
				Now:    gw.Now,
			})
			errCh <- err
		}()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("replacement Init returned before /gw/v1/enroll: %v", err)
		}
		if _, err := os.Stat(filepath.Join(unusedDir, "note")); err != nil {
			close(release)
			t.Fatalf("unused generation was pruned before gateway accepted: %v", err)
		}
		close(release)
		if err := <-errCh; err == nil {
			t.Fatal("replacement Init with bad token succeeded unexpectedly")
		}
		if _, err := os.Stat(filepath.Join(unusedDir, "note")); err != nil {
			t.Fatalf("unused generation was removed despite 401 rejection: %v", err)
		}

		// Now accept replacement with valid token: unused generation IS pruned post-publish.
		second, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("valid replacement Init: %v", err)
		}
		if second.Generation == first.Generation {
			t.Fatalf("expected new generation, kept %s", first.Generation)
		}
		if _, err := os.Stat(unusedDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unused generation should have been pruned after accepted replacement: %v", err)
		}
	})

	t.Run("cooperating_concurrent_callers_on_precreated_empty_dir_make_one_post", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		if err := os.Mkdir(filepath.Join(work, DefaultStateDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		env := gw.wrapperEnv(true, nil)

		type initOut struct {
			gen string
			err error
		}
		firstCh := make(chan initOut, 1)
		go func() {
			res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: env, Now: gw.Now})
			firstCh <- initOut{res.Generation, err}
		}()
		select {
		case <-entered:
		case out := <-firstCh:
			t.Fatalf("first Init finished before /gw/v1/enroll: %+v", out)
		}

		var wg sync.WaitGroup
		errs := make(chan error, 4)
		gens := make(chan string, 4)

		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: env, Now: gw.Now})
			if err != nil {
				errs <- fmt.Errorf("second Init: %w", err)
				return
			}
			gens <- res.Generation
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Mode: CallModeControl, Getenv: env, Now: gw.Now, Notices: io.Discard})
			if err != nil {
				errs <- fmt.Errorf("OpenGatewaySession: %w", err)
				return
			}
			defer sess.Close()
			gens <- sess.Generation.ID
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			ws, err := ResolveForInit(t.Context(), work, env)
			if err != nil {
				errs <- fmt.Errorf("ResolveForInit: %w", err)
				return
			}
			defer ws.Close()
			loaded, err := ws.LoadCurrentGeneration()
			if err != nil {
				errs <- fmt.Errorf("ResolveForInit load: %w", err)
				return
			}
			gens <- loaded.ID
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			wiring, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: env, Now: gw.Now, Notices: io.Discard})
			if err != nil {
				errs <- fmt.Errorf("PrepareAWSExec: %w", err)
				return
			}
			gens <- wiring.generation
		}()

		time.Sleep(40 * time.Millisecond)
		close(release)

		first := <-firstCh
		if first.err != nil || first.gen == "" {
			t.Fatalf("first Init = %+v", first)
		}
		wg.Wait()
		close(errs)
		close(gens)
		for err := range errs {
			t.Fatal(err)
		}
		for g := range gens {
			if g != first.gen {
				t.Fatalf("concurrent caller saw generation %q, want %q", g, first.gen)
			}
		}
		if got := gw.enrollHits.Load(); got != 1 {
			t.Fatalf("enroll POSTs across concurrent callers on pre-created dir = %d, want 1", got)
		}
	})
}

func TestPrePublishSyncFailuresCleanUpTrackedEntriesAndReportRetainedPath(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("new_workspace_sync_failure_after_each_file_leaves_zero_stages", func(t *testing.T) {
		// In initNewWorkspace, fsyncDirFunc calls during local commit occur for:
		// 1: lock, 2: gens dir, 3: format, 4: stageFD, 5: key.pem, 6: record.json,
		// 7: genFD, 8: gensFD, 9: current, 10: stageFD final sync.
		for _, failAt := range []int{1, 3, 5, 6, 9} {
			t.Run(fmt.Sprintf("sync_call_%d", failAt), func(t *testing.T) {
				gw := startTestGateway(t, baseNow)
				work := t.TempDir()
				var calls atomic.Int32
				origSync := fsyncDirFunc
				fsyncDirFunc = func(fd int) error {
					if int(calls.Add(1)) == failAt {
						return syscall.EIO
					}
					return syscall.Fsync(fd)
				}
				t.Cleanup(func() { fsyncDirFunc = origSync })

				var warnings bytes.Buffer
				_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Warnings: &warnings})
				if !errors.Is(err, ErrLocalCommit) {
					t.Fatalf("failAt=%d Init err = %v, want ErrLocalCommit", failAt, err)
				}
				assertNoStageDirs(t, work)
				if _, statErr := os.Lstat(filepath.Join(work, DefaultStateDirName)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("failAt=%d .gw should not exist: %v", failAt, statErr)
				}
				if gw.enrollHits.Load() != 1 {
					t.Fatalf("failAt=%d enroll POSTs = %d, want 1", failAt, gw.enrollHits.Load())
				}
			})
		}
	})

	t.Run("replacement_sync_failure_after_key_and_record_leaves_no_extra_generation", func(t *testing.T) {
		for _, failTarget := range []string{"key", "record"} {
			t.Run("replace_"+failTarget, func(t *testing.T) {
				gw := startTestGateway(t, baseNow)
				work := t.TempDir()
				res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
				if err != nil {
					t.Fatal(err)
				}
				prevGen := res.Generation
				gw.Advance(8 * 24 * time.Hour)

				gensDir := filepath.Join(work, DefaultStateDirName, gensDirName)
				var genCalls atomic.Int32
				wantCall := int32(1)
				if failTarget == "record" {
					wantCall = 2
				}
				origSync := fsyncDirFunc
				fsyncDirFunc = func(fd int) error {
					if entries, err := listDirNamesAt(fd); err == nil {
						hasKey := false
						hasRec := false
						for _, e := range entries {
							if e == keyFilename {
								hasKey = true
							}
							if e == recordFilename {
								hasRec = true
							}
						}
						if hasKey && (failTarget == "key" || hasRec) {
							if genCalls.Add(1) == wantCall {
								return syscall.EIO
							}
						}
					}
					return syscall.Fsync(fd)
				}
				t.Cleanup(func() { fsyncDirFunc = origSync })

				_, err = Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
				if !errors.Is(err, ErrLocalCommit) {
					t.Fatalf("Init err = %v, want ErrLocalCommit", err)
				}
				entries, err := os.ReadDir(gensDir)
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) != 1 || entries[0].Name() != prevGen {
					t.Fatalf("gens entries = %v, want only previous gen %q", entries, prevGen)
				}
			})
		}
	})

	t.Run("cleanup_failure_reports_retained_unpublished_gen_path", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now}); err != nil {
			t.Fatal(err)
		}
		gw.Advance(8 * 24 * time.Hour)

		origWrite := writeFileDataFunc
		writeFileDataFunc = func(f *os.File, data []byte) error {
			if f.Name() == recordFilename {
				return syscall.ENOSPC
			}
			return writeFullAndSync(f, data)
		}
		origClean := removeUnpublishedGenHook
		var retainedGenID string
		removeUnpublishedGenHook = func(gensFD int, genID string) error {
			retainedGenID = genID
			return syscall.EIO
		}
		t.Cleanup(func() {
			writeFileDataFunc = origWrite
			removeUnpublishedGenHook = origClean
		})

		var warnings bytes.Buffer
		_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Warnings: &warnings})
		if !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("Init err = %v, want ErrLocalCommit", err)
		}
		wantRetained := filepath.Join(work, DefaultStateDirName, gensDirName, retainedGenID)
		if retainedGenID == "" || !strings.Contains(warnings.String(), wantRetained) {
			t.Fatalf("warnings = %q, want retained path %q", warnings.String(), wantRetained)
		}
		if msg := FormatClientError(err); !strings.Contains(msg, wantRetained) {
			t.Fatalf("FormatClientError = %q, want retained path %q", msg, wantRetained)
		}
	})
}

func TestRestrictiveUmask0200And0400ModeNormalization(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	assertModes := func(t *testing.T, wsPath, genID string) {
		t.Helper()
		for _, dir := range []string{wsPath, filepath.Join(wsPath, gensDirName), filepath.Join(wsPath, gensDirName, genID)} {
			info, err := os.Lstat(dir)
			if err != nil {
				t.Fatalf("lstat %s: %v", dir, err)
			}
			if perm := info.Mode().Perm(); perm != 0o700 {
				t.Fatalf("%s perm = %04o, want 0700", dir, perm)
			}
		}
		for _, file := range []string{
			filepath.Join(wsPath, lockFilename),
			filepath.Join(wsPath, formatFilename),
			filepath.Join(wsPath, currentFilename),
			filepath.Join(wsPath, gensDirName, genID, keyFilename),
			filepath.Join(wsPath, gensDirName, genID, recordFilename),
		} {
			info, err := os.Lstat(file)
			if err != nil {
				t.Fatalf("lstat %s: %v", file, err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s perm = %04o, want 0600", file, perm)
			}
		}
	}

	t.Run("umask_0200_new_precreated_and_replacement_succeed_with_0600_and_0700", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)

		// 1. New workspace under umask 0200, then verify & replace under umask 0200,
		// then load and re-init under normal umask 0022.
		work := t.TempDir()
		workPre := t.TempDir()
		if err := os.Mkdir(filepath.Join(workPre, DefaultStateDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		oldMask := syscall.Umask(0o200)
		res1, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			syscall.Umask(oldMask)
			t.Fatalf("new Init under umask 0200: %v", err)
		}
		assertModes(t, res1.WorkspacePath, res1.Generation)

		// 2. Replacement under umask 0200.
		gw.Advance(8 * 24 * time.Hour)
		res2, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			syscall.Umask(oldMask)
			t.Fatalf("replacement Init under umask 0200: %v", err)
		}
		assertModes(t, res2.WorkspacePath, res2.Generation)

		// 3. Pre-created empty workspace under umask 0200.
		gw.Advance(time.Second)
		res3, err := Init(t.Context(), InitOptions{Cwd: workPre, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		syscall.Umask(oldMask)
		if err != nil {
			t.Fatalf("pre-created Init under umask 0200: %v", err)
		}
		assertModes(t, res3.WorkspacePath, res3.Generation)

		// Subsequent ordinary-umask commands MUST accept all published workspaces.
		for _, tc := range []struct {
			cwd string
			gen string
		}{{work, res2.Generation}, {workPre, res3.Generation}} {
			ws, err := DiscoverExisting(t.Context(), tc.cwd, gw.wrapperEnv(false, nil))
			if err != nil {
				t.Fatalf("DiscoverExisting after umask 0200: %v", err)
			}
			loaded, err := ws.LoadCurrentGeneration()
			_ = ws.Close()
			if err != nil || loaded.ID != tc.gen {
				t.Fatalf("LoadCurrentGeneration = (%v, %v), want %q", loaded, err, tc.gen)
			}
		}
	})

	t.Run("umask_0400_empty_precreated_dir_leaves_clean_empty_dir_and_retry_succeeds", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		dotGW := filepath.Join(work, DefaultStateDirName)
		if err := os.Mkdir(dotGW, 0o700); err != nil {
			t.Fatal(err)
		}

		oldMask := syscall.Umask(0o400)
		_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		syscall.Umask(oldMask)
		if err == nil {
			t.Fatal("Init on pre-created dir succeeded under umask 0400")
		}
		if msg := FormatClientError(err); !strings.Contains(msg, "umask") {
			t.Fatalf("FormatClientError = %q, want actionable umask error", msg)
		}
		entries, err := os.ReadDir(dotGW)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("pre-created .gw left files after umask 0400 failure: %v", entries)
		}

		// Plain retry under ordinary umask MUST succeed.
		gw.Advance(time.Second)
		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("ordinary-umask retry after umask 0400 failed: %v", err)
		}
		assertModes(t, res.WorkspacePath, res.Generation)
	})

	t.Run("preexisting_wrong_mode_file_left_untouched_and_rejected", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		dotGW := filepath.Join(work, DefaultStateDirName)
		if err := os.Mkdir(dotGW, 0o700); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(dotGW, lockFilename)
		if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockPath, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !errors.Is(err, ErrPathRejected) {
			t.Fatalf("Init with pre-existing 0644 lock = %v, want ErrPathRejected", err)
		}
		info, err := os.Lstat(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Fatalf("pre-existing lock mode changed to %04o, want untouched 0644", perm)
		}
	})
}

func TestLocalCommitErrorAcrossInitStatusAWSRunAndGit(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	assertCommitDiagnostic := func(t *testing.T, label, msg, wsPath string, wantOp string) {
		t.Helper()
		for _, want := range []string{"gateway accepted", wantOp, wsPath, "nothing was published"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("%s message = %q, want substring %q", label, msg, want)
			}
		}
		if strings.Contains(msg, "local system operation failed") {
			t.Fatalf("%s message = %q, must not fall back to generic OS error", label, msg)
		}
		if strings.Contains(msg, "could not enroll with the gateway") {
			t.Fatalf("%s message = %q, must not use generic 'could not enroll' prefix", label, msg)
		}
	}

	t.Run("enospc_on_record_write_across_all_commands", func(t *testing.T) {
		origWrite := writeFileDataFunc
		writeFileDataFunc = func(f *os.File, data []byte) error {
			if f.Name() == recordFilename {
				return syscall.ENOSPC
			}
			return writeFullAndSync(f, data)
		}
		t.Cleanup(func() { writeFileDataFunc = origWrite })

		// 1. gw init
		{
			gw := startTestGateway(t, baseNow)
			work := t.TempDir()
			wsPath := filepath.Join(work, DefaultStateDirName)
			_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
			if !errors.Is(err, ErrLocalCommit) {
				t.Fatalf("Init ENOSPC = %v, want ErrLocalCommit", err)
			}
			assertCommitDiagnostic(t, "init", FormatClientError(err), wsPath, "write generation record")
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("init POSTs = %d, want 1", gw.enrollHits.Load())
			}
		}

		// 2. gw status (OpenGatewaySession)
		{
			gw := startTestGateway(t, baseNow)
			work := t.TempDir()
			wsPath := filepath.Join(work, DefaultStateDirName)
			_, err := OpenGatewaySession(t.Context(), SessionOptions{
				Cwd: work, Mode: CallModeControl, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: io.Discard,
			})
			if !errors.Is(err, ErrLocalCommit) {
				t.Fatalf("OpenGatewaySession ENOSPC = %v, want ErrLocalCommit", err)
			}
			assertCommitDiagnostic(t, "status", FormatClientError(err), wsPath, "write generation record")
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("status POSTs = %d, want 1", gw.enrollHits.Load())
			}
		}

		// 3. gw aws (PrepareAWSExec without GW_AWS_TARGET)
		{
			gw := startTestGateway(t, baseNow)
			work := t.TempDir()
			wsPath := filepath.Join(work, DefaultStateDirName)
			var notices bytes.Buffer
			if _, err := PrepareAWSExec(t.Context(), SessionOptions{
				Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
			}); err != nil {
				t.Fatalf("PrepareAWSExec: %v", err)
			}
			assertCommitDiagnostic(t, "aws", notices.String(), wsPath, "write generation record")
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("aws POSTs = %d, want 1", gw.enrollHits.Load())
			}
		}

		// 4. gw run aws (PrepareRun)
		{
			gw := startTestGateway(t, baseNow)
			work := t.TempDir()
			wsPath := filepath.Join(work, DefaultStateDirName)
			var notices bytes.Buffer
			if _, err := PrepareRun(t.Context(), SessionOptions{
				Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Notices: &notices,
			}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"}); err != nil {
				t.Fatalf("PrepareRun: %v", err)
			}
			assertCommitDiagnostic(t, "run", notices.String(), wsPath, "write generation record")
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("run POSTs = %d, want 1", gw.enrollHits.Load())
			}
		}

		// 5. gw git (PrepareGitExec)
		{
			gw := startTestGateway(t, baseNow)
			work := t.TempDir()
			wsPath := filepath.Join(work, DefaultStateDirName)
			var notices bytes.Buffer
			if _, err := PrepareGitExec(t.Context(), []string{"status"}, GitExecOptions{
				Cwd: work, Getenv: gw.wrapperEnv(true, nil), Environ: []string{"PATH=/usr/bin:/bin"}, Now: gw.Now, GitBin: "/usr/bin/git", Notices: &notices,
			}); err != nil {
				t.Fatalf("PrepareGitExec: %v", err)
			}
			assertCommitDiagnostic(t, "git", notices.String(), wsPath, "write generation record")
			if gw.enrollHits.Load() != 1 {
				t.Fatalf("git POSTs = %d, want 1", gw.enrollHits.Load())
			}
		}
	})

	t.Run("destination_created_during_post_reports_publish_local_commit_error", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		wsPath := filepath.Join(work, DefaultStateDirName)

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
		if err := os.Mkdir(wsPath, 0o700); err != nil {
			close(release)
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wsPath, "caller-marker"), []byte("keep"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)

		err := <-errCh
		if !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("Init EEXIST = %v, want ErrLocalCommit", err)
		}
		assertCommitDiagnostic(t, "publish_eexist", FormatClientError(err), wsPath, "publish workspace directory")
		assertNoStageDirs(t, work)
		data, rerr := os.ReadFile(filepath.Join(wsPath, "caller-marker"))
		if rerr != nil || string(data) != "keep" {
			t.Fatalf("caller marker lost: %q, %v", data, rerr)
		}
	})
}

func TestPartialLayoutsRefusedAndEmptyDirAtomicallyReplaced(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("partial_layouts_refused_with_recovery_advice_and_zero_posts", func(t *testing.T) {
		cases := []struct {
			name     string
			explicit bool
			setup    func(t *testing.T, dir string)
		}{
			{
				name: "format_only_implicit",
				setup: func(t *testing.T, dir string) {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, formatFilename), []byte(formatMarker), 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "lock_only_implicit",
				setup: func(t *testing.T, dir string) {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name:     "format_and_lock_without_current_explicit",
				explicit: true,
				setup: func(t *testing.T, dir string) {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, formatFilename), []byte(formatMarker), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "format_lock_gens_without_current_implicit",
				setup: func(t *testing.T, dir string) {
					if err := os.MkdirAll(filepath.Join(dir, gensDirName), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, formatFilename), []byte(formatMarker), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gw := startTestGateway(t, baseNow)
				work := t.TempDir()
				target := filepath.Join(work, DefaultStateDirName)
				var extra map[string]string
				if tc.explicit {
					target = filepath.Join(work, "explicit-state")
					extra = map[string]string{EnvDir: target}
				}
				tc.setup(t, target)
				beforeEntries, err := os.ReadDir(target)
				if err != nil {
					t.Fatal(err)
				}

				_, initErr := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now})
				if !errors.Is(initErr, ErrPathRejected) {
					t.Fatalf("Init(%s) err = %v, want ErrPathRejected", tc.name, initErr)
				}
				msg := FormatClientError(initErr)
				if !strings.Contains(msg, "incomplete workspace") || !strings.Contains(msg, target) || !strings.Contains(msg, "empty directory") {
					t.Fatalf("FormatClientError(%s) = %q, want incomplete workspace recovery advice", tc.name, msg)
				}
				if gw.enrollHits.Load() != 0 {
					t.Fatalf("Init(%s) made %d POSTs, want 0", tc.name, gw.enrollHits.Load())
				}
				afterEntries, err := os.ReadDir(target)
				if err != nil {
					t.Fatal(err)
				}
				if len(afterEntries) != len(beforeEntries) {
					t.Fatalf("partial dir %s mutated: before=%d after=%d", tc.name, len(beforeEntries), len(afterEntries))
				}
				assertNoStageDirs(t, filepath.Dir(target))
			})
		}
	})

	t.Run("empty_dir_replaced_atomically_and_nonempty_race_fails_safe", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		dotGW := filepath.Join(work, DefaultStateDirName)
		if err := os.Mkdir(dotGW, 0o700); err != nil {
			t.Fatal(err)
		}
		var beforeSt syscall.Stat_t
		if err := syscall.Lstat(dotGW, &beforeSt); err != nil {
			t.Fatal(err)
		}

		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("Init on pre-created empty dir: %v", err)
		}
		var afterSt syscall.Stat_t
		if err := syscall.Lstat(dotGW, &afterSt); err != nil {
			t.Fatal(err)
		}
		if sameFileIdentity(beforeSt, afterSt) {
			t.Fatalf("expected atomic stage rename to replace empty dir inode, inode stayed %d:%d", afterSt.Dev, afterSt.Ino)
		}
		assertNoStageDirs(t, work)
		if got := currentGen(t, work, gw); got != res.Generation {
			t.Fatalf("current gen = %q, want %q", got, res.Generation)
		}

		// If an entry appears inside a pre-created empty dir during the POST,
		// renameat(2) must fail with ENOTEMPTY/EEXIST without touching the file.
		entered := make(chan struct{})
		release := make(chan struct{})
		gw2 := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 1 {
				close(entered)
				<-release
			}
		})
		work2 := t.TempDir()
		dotGW2 := filepath.Join(work2, DefaultStateDirName)
		if err := os.Mkdir(dotGW2, 0o700); err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, err := Init(t.Context(), InitOptions{Cwd: work2, Getenv: gw2.wrapperEnv(true, nil), Now: gw2.Now})
			errCh <- err
		}()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("Init finished before POST: %v", err)
		}
		marker := filepath.Join(dotGW2, "user-file")
		if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		if err := <-errCh; !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("Init after empty dir became non-empty = %v, want ErrLocalCommit", err)
		}
		assertNoStageDirs(t, work2)
		if raw, rerr := os.ReadFile(marker); rerr != nil || string(raw) != "keep" {
			t.Fatalf("user file lost: %q, %v", raw, rerr)
		}
	})
}

func TestCurrentGenerationIDRetriesOnReplacementUnlinkRace(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	work := t.TempDir()

	first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)

	// Pause PrepareRun's reader right after opening `current` and before fstat.
	// Complete an in-place replacement while it is paused so the old open fd's
	// link count drops to 0.
	paused := make(chan struct{})
	release := make(chan struct{})
	var hooked atomic.Bool
	origHook := afterOpenCurrentBeforeStatHook
	afterOpenCurrentBeforeStatHook = func() {
		if hooked.CompareAndSwap(false, true) {
			close(paused)
			<-release
		}
	}
	t.Cleanup(func() { afterOpenCurrentBeforeStatHook = origHook })

	prepCh := make(chan error, 1)
	go func() {
		_, err := PrepareRun(t.Context(), SessionOptions{
			Cwd:     work,
			Getenv:  gw.wrapperEnv(false, nil),
			Now:     gw.Now,
			Notices: io.Discard,
		}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
		prepCh <- err
	}()

	select {
	case <-paused:
	case err := <-prepCh:
		t.Fatalf("PrepareRun returned before opening current: %v", err)
	}

	// Complete replacement while reader holds the soon-to-be-unlinked current fd.
	second, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		close(release)
		t.Fatalf("replacement Init: %v", err)
	}
	if second.Generation == first.Generation {
		close(release)
		t.Fatalf("replacement kept old generation %q", first.Generation)
	}
	close(release)

	if err := <-prepCh; err != nil {
		t.Fatalf("PrepareRun failed across legitimate replacement swap: %v", err)
	}
}

func TestAWSWiringDeferredUntilAcceptedAndOfflineOnRejection(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"

	readSortedNames := func(t *testing.T, dir string) []string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		slices.Sort(names)
		return names
	}

	t.Run("prepare_run_with_target_does_not_wire_expired_gen_before_acceptance_or_after_401", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		gw := startTestGatewayWithEnrollHook(t, baseNow, func(hit int64) {
			if hit == 2 {
				close(entered)
				<-release
			}
		})
		work := t.TempDir()
		first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		expiredGenDir := filepath.Join(first.WorkspacePath, gensDirName, first.Generation)
		wantOnly := []string{keyFilename, recordFilename}
		if got := readSortedNames(t, expiredGenDir); !slices.Equal(got, wantOnly) {
			t.Fatalf("initial gen dir entries = %v, want %v", got, wantOnly)
		}
		gw.Advance(8 * 24 * time.Hour)

		errCh := make(chan error, 1)
		go func() {
			_, err := PrepareRun(t.Context(), SessionOptions{
				Cwd: work,
				Getenv: gw.wrapperEnv(true, map[string]string{
					EnvClientToken: badToken,
					EnvAWSTarget:   "qa",
				}),
				Now:     gw.Now,
				Notices: io.Discard,
			}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
			errCh <- err
		}()
		select {
		case <-entered:
		case err := <-errCh:
			t.Fatalf("PrepareRun returned before replacement POST: %v", err)
		}
		if got := readSortedNames(t, expiredGenDir); !slices.Equal(got, wantOnly) {
			close(release)
			t.Fatalf("expired gen dir mutated during replacement POST: got %v, want %v", got, wantOnly)
		}
		close(release)
		if err := <-errCh; err == nil {
			t.Fatal("PrepareRun with GW_AWS_TARGET=qa and bad token succeeded unexpectedly")
		}
		if got := readSortedNames(t, expiredGenDir); !slices.Equal(got, wantOnly) {
			t.Fatalf("expired gen dir mutated after 401 rejection: got %v, want %v", got, wantOnly)
		}
	})

	t.Run("no_target_aws_and_run_use_offline_wiring_on_rejected_replacement", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		expiredGenDir := filepath.Join(first.WorkspacePath, gensDirName, first.Generation)
		wantOnly := []string{keyFilename, recordFilename}
		gw.Advance(8 * 24 * time.Hour)

		badEnv := gw.wrapperEnv(true, map[string]string{EnvClientToken: badToken})

		var awsNotices bytes.Buffer
		wiring, err := PrepareAWSExec(t.Context(), SessionOptions{
			Cwd:     work,
			Getenv:  badEnv,
			Now:     gw.Now,
			Notices: &awsNotices,
		})
		if err != nil {
			t.Fatalf("PrepareAWSExec without target on 401: %v", err)
		}
		if wiring.configPath != "/dev/null" {
			t.Fatalf("PrepareAWSExec configPath = %q, want /dev/null offline wiring", wiring.configPath)
		}
		if !strings.Contains(awsNotices.String(), "gw: warning:") {
			t.Fatalf("PrepareAWSExec notices = %q, want warning", awsNotices.String())
		}
		if got := readSortedNames(t, expiredGenDir); !slices.Equal(got, wantOnly) {
			t.Fatalf("expired gen dir mutated by PrepareAWSExec after 401: got %v, want %v", got, wantOnly)
		}

		var runNotices bytes.Buffer
		runEnv, err := PrepareRun(t.Context(), SessionOptions{
			Cwd:     work,
			Getenv:  badEnv,
			Now:     gw.Now,
			Notices: &runNotices,
		}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
		if err != nil {
			t.Fatalf("PrepareRun without target on 401: %v", err)
		}
		if !slices.Contains(runEnv, "AWS_CONFIG_FILE=/dev/null") {
			t.Fatalf("PrepareRun env = %v, want AWS_CONFIG_FILE=/dev/null offline wiring", runEnv)
		}
		if !strings.Contains(runNotices.String(), "gw: warning:") {
			t.Fatalf("PrepareRun notices = %q, want warning", runNotices.String())
		}
		if got := readSortedNames(t, expiredGenDir); !slices.Equal(got, wantOnly) {
			t.Fatalf("expired gen dir mutated by PrepareRun after 401: got %v, want %v", got, wantOnly)
		}
	})
}

func TestPublishAndReplacementMetadataIOErrors(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("post_rename_dest_fstatat_eio_still_syncs_parent_and_keeps_published_result", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		dotGW := filepath.Join(work, DefaultStateDirName)

		var parentSyncCalls atomic.Int32
		origParentSync := fsyncParentDirFunc
		fsyncParentDirFunc = func(fd int) error {
			parentSyncCalls.Add(1)
			return syscall.Fsync(fd)
		}
		var injected atomic.Bool
		origFstatat := fstatatFunc
		fstatatFunc = func(dirfd int, path string, stat *unix.Stat_t, flags int) error {
			if path == DefaultStateDirName && injected.CompareAndSwap(false, true) {
				return syscall.EIO
			}
			return unix.Fstatat(dirfd, path, stat, flags)
		}
		t.Cleanup(func() {
			fsyncParentDirFunc = origParentSync
			fstatatFunc = origFstatat
		})

		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !injected.Load() {
			t.Fatal("expected destination fstatat EIO fault to fire")
		}
		if parentSyncCalls.Load() != 1 {
			t.Fatalf("parent sync calls = %d, want 1", parentSyncCalls.Load())
		}
		if err == nil {
			t.Fatal("expected post-publish verification error on destination fstatat EIO")
		}
		if res.Generation == "" || res.Name == "" || res.WorkspacePath != dotGW {
			t.Fatalf("InitResult = %+v, want populated published identity", res)
		}
		msg := FormatClientError(err)
		if !strings.Contains(msg, "published") || strings.Contains(msg, "nothing was published") {
			t.Fatalf("FormatClientError = %q, want published status (not 'nothing was published')", msg)
		}
		if strings.Contains(msg, stageNamePrefix) {
			t.Fatalf("FormatClientError = %q, must not name non-existent stage", msg)
		}
		// Published workspace must load cleanly via normal discovery.
		ws, derr := DiscoverExisting(t.Context(), work, gw.wrapperEnv(false, nil))
		if derr != nil {
			t.Fatalf("DiscoverExisting after post-rename fstatat EIO: %v", derr)
		}
		defer ws.Close()
		loaded, lerr := ws.LoadCurrentGeneration()
		if lerr != nil || loaded.ID != res.Generation {
			t.Fatalf("LoadCurrentGeneration = (%v, %v), want %q", loaded, lerr, res.Generation)
		}
	})

	t.Run("pre_rename_stage_fstatat_eio_cleans_stage_without_claiming_relocation", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()

		var injected atomic.Bool
		origFstatat := fstatatFunc
		fstatatFunc = func(dirfd int, path string, stat *unix.Stat_t, flags int) error {
			if strings.HasPrefix(path, stageNamePrefix) && injected.CompareAndSwap(false, true) {
				return syscall.EIO
			}
			return unix.Fstatat(dirfd, path, stat, flags)
		}
		t.Cleanup(func() { fstatatFunc = origFstatat })

		_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !injected.Load() {
			t.Fatal("expected pre-rename source fstatat EIO fault to fire")
		}
		if !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("Init err = %v, want ErrLocalCommit", err)
		}
		if errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("pre-rename fstatat EIO must not claim ErrWorkspaceRelocated: %v", err)
		}
		assertNoStageDirs(t, work)
	})

	t.Run("replacement_current_fstatat_eio_cleans_unpublished_gen_without_claiming_outside_change", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		gw.Advance(8 * 24 * time.Hour)

		var injected atomic.Bool
		origFstatat := fstatatFunc
		fstatatFunc = func(dirfd int, path string, stat *unix.Stat_t, flags int) error {
			if path == currentFilename && injected.CompareAndSwap(false, true) {
				return syscall.EIO
			}
			return unix.Fstatat(dirfd, path, stat, flags)
		}
		t.Cleanup(func() { fstatatFunc = origFstatat })

		_, err = Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if !injected.Load() {
			t.Fatal("expected replacement current fstatat EIO fault to fire")
		}
		if !errors.Is(err, ErrLocalCommit) {
			t.Fatalf("replacement Init err = %v, want ErrLocalCommit", err)
		}
		if errors.Is(err, ErrPathRejected) {
			t.Fatalf("replacement current fstatat EIO must not claim outside change (ErrPathRejected): %v", err)
		}
		entries, err := os.ReadDir(filepath.Join(first.WorkspacePath, gensDirName))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != first.Generation {
			t.Fatalf("gens entries = %v, want only original gen %q", entries, first.Generation)
		}
	})
}

func TestReplacementFailedUnlinkReportsRetainedTempPath(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	work := t.TempDir()

	first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)

	var retainedTempName string
	origWrite := writeFileDataFunc
	writeFileDataFunc = func(f *os.File, data []byte) error {
		if strings.HasPrefix(f.Name(), atomicTempPrefix+currentFilename+".") {
			retainedTempName = f.Name()
			return syscall.ENOSPC
		}
		return writeFullAndSync(f, data)
	}
	origUnlink := unlinkatFunc
	unlinkatFunc = func(dirfd int, path string, flags int) error {
		if path == retainedTempName && retainedTempName != "" {
			return syscall.EIO
		}
		return unix.Unlinkat(dirfd, path, flags)
	}
	t.Cleanup(func() {
		writeFileDataFunc = origWrite
		unlinkatFunc = origUnlink
	})

	var warnings bytes.Buffer
	_, err = Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Warnings: &warnings})
	if !errors.Is(err, ErrLocalCommit) {
		t.Fatalf("Init err = %v, want ErrLocalCommit", err)
	}
	if retainedTempName == "" {
		t.Fatal("expected write fault on temp current file to fire")
	}
	wantRetained := filepath.Join(first.WorkspacePath, retainedTempName)
	if !strings.Contains(warnings.String(), wantRetained) {
		t.Fatalf("warnings = %q, want retained temp path %q", warnings.String(), wantRetained)
	}
	if msg := FormatClientError(err); !strings.Contains(msg, wantRetained) {
		t.Fatalf("FormatClientError = %q, want retained temp path %q", msg, wantRetained)
	}
	// Existing pointer must remain intact and loadable.
	if got := currentGen(t, work, gw); got != first.Generation {
		t.Fatalf("current gen = %q, want intact %q", got, first.Generation)
	}
}

func TestReplacementPrunesAbandonedCurrentTempFiles(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	badToken := "gwc_" + strings.Repeat("b", 42) + "A"
	gw := startTestGateway(t, baseNow)
	work := t.TempDir()

	first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	abandonedTemp := filepath.Join(first.WorkspacePath, atomicTempPrefix+currentFilename+".0123456789abcdef")
	if err := os.WriteFile(abandonedTemp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)

	// 401 rejection must NOT touch the abandoned temp file before gateway acceptance.
	if _, err := Init(t.Context(), InitOptions{
		Cwd:    work,
		Getenv: gw.wrapperEnv(true, map[string]string{EnvClientToken: badToken}),
		Now:    gw.Now,
	}); err == nil {
		t.Fatal("Init with bad token succeeded unexpectedly")
	}
	if _, err := os.Lstat(abandonedTemp); err != nil {
		t.Fatalf("abandoned temp file removed before gateway accepted: %v", err)
	}

	// Accepted replacement cleans up the validated 0-byte `.tmp.current.<16hex>` file under lock.
	var warnings bytes.Buffer
	second, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Warnings: &warnings})
	if err != nil {
		t.Fatalf("accepted replacement Init: %v", err)
	}
	if second.Generation == first.Generation {
		t.Fatalf("expected new generation, kept %q", first.Generation)
	}
	if _, err := os.Lstat(abandonedTemp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned temp file should have been pruned after accepted replacement: %v", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("unexpected warnings after clean temp prune: %q", warnings.String())
	}

	// An unexpected-content `.tmp.current.<16hex>` file must NOT be deleted and
	// MUST be reported in warnings by its full path.
	suspiciousTemp := filepath.Join(first.WorkspacePath, atomicTempPrefix+currentFilename+".fedcba9876543210")
	if err := os.WriteFile(suspiciousTemp, []byte("not-a-generation\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)
	warnings.Reset()
	if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now, Warnings: &warnings}); err != nil {
		t.Fatalf("second replacement Init: %v", err)
	}
	if raw, err := os.ReadFile(suspiciousTemp); err != nil || string(raw) != "not-a-generation\n" {
		t.Fatalf("unexpected-content temp file modified or removed: %q, %v", raw, err)
	}
	if !strings.Contains(warnings.String(), suspiciousTemp) {
		t.Fatalf("warnings = %q, want path %q for unprunable temp file", warnings.String(), suspiciousTemp)
	}
}

func TestAWSPreparationRetriesAcrossConcurrentReplacement(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("prepare_aws_exec_retries_on_concurrent_replacement", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		work := t.TempDir()
		first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		// Advance to 1s before expiry so PrepareAWSExec's local pre-check keeps
		// the current generation, then replace it while paused after load.
		gw.Advance(first.NotAfter.Sub(baseNow) - time.Second)

		paused := make(chan struct{})
		release := make(chan struct{})
		var hooked atomic.Bool
		origHook := afterLoadCurrentForAWSPrepHook
		afterLoadCurrentForAWSPrepHook = func() {
			if hooked.CompareAndSwap(false, true) {
				close(paused)
				<-release
			}
		}
		t.Cleanup(func() { afterLoadCurrentForAWSPrepHook = origHook })

		type awsOut struct {
			wiring AWSWiring
			err    error
		}
		outCh := make(chan awsOut, 1)
		go func() {
			w, err := PrepareAWSExec(t.Context(), SessionOptions{
				Cwd:     work,
				Getenv:  gw.wrapperEnv(false, nil),
				Now:     gw.Now,
				Notices: io.Discard,
			})
			outCh <- awsOut{w, err}
		}()

		select {
		case <-paused:
		case got := <-outCh:
			t.Fatalf("PrepareAWSExec returned before pause hook: %+v", got)
		}

		gw.Advance(3 * time.Second)
		second, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			close(release)
			t.Fatalf("replacement Init: %v", err)
		}
		if second.Generation == first.Generation {
			close(release)
			t.Fatalf("expected replacement generation, kept %q", first.Generation)
		}
		close(release)

		got := <-outCh
		if got.err != nil {
			t.Fatalf("PrepareAWSExec failed across concurrent replacement: %v", got.err)
		}
		if got.wiring.generation != second.Generation {
			t.Fatalf("PrepareAWSExec wired generation %q, want new %q", got.wiring.generation, second.Generation)
		}
		if !strings.Contains(got.wiring.configPath, second.Generation) {
			t.Fatalf("PrepareAWSExec configPath = %q, want generation %q", got.wiring.configPath, second.Generation)
		}
		if _, statErr := os.Stat(got.wiring.configPath); statErr != nil {
			t.Fatalf("wired aws-config missing: %v", statErr)
		}

		// Explicitly generation-bound credential helper must STILL refuse the
		// retired generation rather than silently switching to current.
		if _, credErr := ReadAWSCredentialProcess(t.Context(), first.WorkspacePath, first.Generation, SessionOptions{
			Cwd:    work,
			Getenv: gw.wrapperEnv(false, map[string]string{EnvAWSTarget: "qa"}),
			Now:    gw.Now,
		}); credErr == nil {
			t.Fatal("ReadAWSCredentialProcess for retired generation succeeded unexpectedly")
		}
	})

	t.Run("prepare_run_retries_on_concurrent_replacement", func(t *testing.T) {
		gw := startTestGateway(t, baseNow)
		_, awsConfig, _ := prepareRunHelpers(t, gw)
		work := t.TempDir()
		first, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		gw.Advance(first.NotAfter.Sub(baseNow) - time.Second)

		paused := make(chan struct{})
		release := make(chan struct{})
		var hooked atomic.Bool
		origHook := afterLoadCurrentForAWSPrepHook
		afterLoadCurrentForAWSPrepHook = func() {
			if hooked.CompareAndSwap(false, true) {
				close(paused)
				<-release
			}
		}
		t.Cleanup(func() { afterLoadCurrentForAWSPrepHook = origHook })

		type runOut struct {
			env []string
			err error
		}
		outCh := make(chan runOut, 1)
		go func() {
			env, err := PrepareRun(t.Context(), SessionOptions{
				Cwd:     work,
				Getenv:  gw.wrapperEnv(false, nil),
				Now:     gw.Now,
				Notices: io.Discard,
			}, "/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
			outCh <- runOut{env, err}
		}()

		select {
		case <-paused:
		case got := <-outCh:
			t.Fatalf("PrepareRun returned before pause hook: %+v", got)
		}

		gw.Advance(3 * time.Second)
		second, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			close(release)
			t.Fatalf("replacement Init: %v", err)
		}
		if second.Generation == first.Generation {
			close(release)
			t.Fatalf("expected replacement generation, kept %q", first.Generation)
		}
		close(release)

		got := <-outCh
		if got.err != nil {
			t.Fatalf("PrepareRun failed across concurrent replacement: %v", got.err)
		}
		cfg := awsConfig(got.env)
		if !strings.Contains(cfg, second.Generation) {
			t.Fatalf("PrepareRun AWS_CONFIG_FILE = %q, want generation %q", cfg, second.Generation)
		}
		if _, statErr := os.Stat(cfg); statErr != nil {
			t.Fatalf("wired aws-config missing: %v", statErr)
		}
	})
}

func TestUnrecognizedNonEmptyDirectoryAdvisesInspectionNotRemoval(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("unrecognized_user_directories_never_advise_removal", func(t *testing.T) {
		cases := []struct {
			name     string
			explicit bool
			setup    func(t *testing.T, dir string) string
		}{
			{
				name: "notes_only_implicit",
				setup: func(t *testing.T, dir string) string {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					p := filepath.Join(dir, "notes")
					if err := os.WriteFile(p, []byte("keep my notes\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return p
				},
			},
			{
				name:     "notes_only_explicit",
				explicit: true,
				setup: func(t *testing.T, dir string) string {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					p := filepath.Join(dir, "notes")
					if err := os.WriteFile(p, []byte("keep my notes\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return p
				},
			},
			{
				name:     "format_plus_notes_explicit",
				explicit: true,
				setup: func(t *testing.T, dir string) string {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, formatFilename), []byte(formatMarker), 0o600); err != nil {
						t.Fatal(err)
					}
					p := filepath.Join(dir, "notes")
					if err := os.WriteFile(p, []byte("keep my notes\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return p
				},
			},
			{
				name: "nonempty_lock_file_implicit",
				setup: func(t *testing.T, dir string) string {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					p := filepath.Join(dir, lockFilename)
					if err := os.WriteFile(p, []byte("pid=12345\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return p
				},
			},
			{
				name:     "format_lock_and_nonempty_gens_explicit",
				explicit: true,
				setup: func(t *testing.T, dir string) string {
					if err := os.MkdirAll(filepath.Join(dir, gensDirName), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, formatFilename), []byte(formatMarker), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
						t.Fatal(err)
					}
					p := filepath.Join(dir, gensDirName, "user-file")
					if err := os.WriteFile(p, []byte("keep\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					return p
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gw := startTestGateway(t, baseNow)
				work := t.TempDir()
				target := filepath.Join(work, DefaultStateDirName)
				var extra map[string]string
				if tc.explicit {
					target = filepath.Join(work, "user-dir")
					extra = map[string]string{EnvDir: target}
				}
				preservedFile := tc.setup(t, target)
				wantBytes, err := os.ReadFile(preservedFile)
				if err != nil {
					t.Fatal(err)
				}
				wantMsg := fmt.Sprintf("%s is not empty and is not a gw workspace; inspect it, or point %s at a new empty directory", target, EnvDir)

				for _, cmd := range []struct {
					label string
					run   func() error
				}{
					{"init", func() error {
						_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now})
						return err
					}},
					{"status", func() error {
						_, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Mode: CallModeControl, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now})
						return err
					}},
				} {
					err := cmd.run()
					if !errors.Is(err, ErrPathRejected) {
						t.Fatalf("%s(%s) err = %v, want ErrPathRejected", cmd.label, tc.name, err)
					}
					msg := FormatClientError(err)
					if msg != wantMsg {
						t.Fatalf("%s(%s) FormatClientError = %q, want %q", cmd.label, tc.name, msg, wantMsg)
					}
					if strings.Contains(strings.ToLower(msg), "remove") {
						t.Fatalf("%s(%s) FormatClientError = %q, must not advise removing user directory", cmd.label, tc.name, msg)
					}
				}
				if gw.enrollHits.Load() != 0 {
					t.Fatalf("%s made %d enroll POSTs, want 0", tc.name, gw.enrollHits.Load())
				}
				gotBytes, rerr := os.ReadFile(preservedFile)
				if rerr != nil || !bytes.Equal(gotBytes, wantBytes) {
					t.Fatalf("%s modified preserved file: %q %v", tc.name, gotBytes, rerr)
				}
			})
		}
	})

	t.Run("recognized_leftover_layouts_still_advise_removal", func(t *testing.T) {
		cases := []struct {
			name     string
			explicit bool
			setup    func(t *testing.T, dir string)
		}{
			{
				name: "format_only",
				setup: func(t *testing.T, dir string) {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, formatFilename), []byte(formatMarker), 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "empty_lock_only",
				setup: func(t *testing.T, dir string) {
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name:     "format_lock_empty_gens_explicit",
				explicit: true,
				setup: func(t *testing.T, dir string) {
					if err := os.MkdirAll(filepath.Join(dir, gensDirName), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, formatFilename), []byte(formatMarker), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gw := startTestGateway(t, baseNow)
				work := t.TempDir()
				target := filepath.Join(work, DefaultStateDirName)
				var extra map[string]string
				if tc.explicit {
					target = filepath.Join(work, "leftover-gw")
					extra = map[string]string{EnvDir: target}
				}
				tc.setup(t, target)

				for _, cmd := range []struct {
					label string
					run   func() error
				}{
					{"init", func() error {
						_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now})
						return err
					}},
					{"status", func() error {
						_, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Mode: CallModeControl, Getenv: gw.wrapperEnv(true, extra), Now: gw.Now})
						return err
					}},
				} {
					err := cmd.run()
					if !errors.Is(err, ErrPathRejected) {
						t.Fatalf("%s(%s) err = %v, want ErrPathRejected", cmd.label, tc.name, err)
					}
					msg := FormatClientError(err)
					if !strings.Contains(msg, "remove the incomplete workspace") || !strings.Contains(msg, target) {
						t.Fatalf("%s(%s) FormatClientError = %q, want incomplete-workspace removal advice", cmd.label, tc.name, msg)
					}
				}
				if gw.enrollHits.Load() != 0 {
					t.Fatalf("%s made %d enroll POSTs, want 0", tc.name, gw.enrollHits.Load())
				}
			})
		}
	})
}
