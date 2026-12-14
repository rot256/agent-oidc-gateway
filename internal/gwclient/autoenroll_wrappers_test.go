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
