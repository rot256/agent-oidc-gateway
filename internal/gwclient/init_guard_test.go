package gwclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

// envNoDir is gw's environment for the gateway with GW_DIR unset, so gw
// finds the workspace from the working directory. The search stops just
// above workspace, the test's own directory: discovery from it or below it
// never reaches a workspace of the caller's.
func (g *testGateway) envNoDir(t testing.TB, workspace string) GetenvFunc {
	return makeMapGetenv(map[string]string{EnvOrigin: g.origin, EnvServerCert: g.pinFile, EnvClientToken: g.token,
		EnvCeilingDirs: wsguard.Ceiling(t, workspace)})
}

func currentGeneration(t *testing.T, gwDir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(gwDir, currentFilename))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// TestInitKeepsValidEnrollment: gw init in a workspace already validly
// enrolled with this gateway (checked over real mTLS) changes nothing and
// reports the existing identity, whatever --name says.
func TestInitKeepsValidEnrollment(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	first, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "keep", Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	enrolls := gw.enrollHits.Load()
	for _, slug := range []string{"keep", "other-name", ""} {
		again, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: slug, Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
		if err != nil || !again.Unchanged || again.Name != first.Name || again.Generation != first.Generation ||
			again.PrincipalID != first.PrincipalID || again.EnrollmentExpiresAt.IsZero() {
			t.Fatalf("gw init --name %q over a valid enrollment: %+v, %v", slug, again, err)
		}
	}
	if gw.enrollHits.Load() != enrolls || currentGeneration(t, gwDir) != first.Generation {
		t.Fatal("gw init enrolled again over a valid enrollment")
	}
}

// TestInitRefusesOtherGatewayEnrollment reproduces how a gw init aimed at a
// test gateway replaced a workspace's real enrollment: an enrollment with
// another gateway is kept unless gw init --replace asks for it.
func TestInitRefusesOtherGatewayEnrollment(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	prod, test := startTestGateway(t, base), startTestGateway(t, base)
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	first, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "real", Getenv: prod.envNoDir(t, workDir), Now: prod.Now})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Init(context.Background(), InitOptions{Cwd: workDir, Slug: "test", Getenv: test.envNoDir(t, workDir), Now: test.Now})
	var replace *ReplaceRequiredError
	if !errors.As(err, &replace) || replace.Reason != ReplaceOtherOrigin || replace.Origin != prod.origin ||
		!strings.Contains(FormatClientError(err), `is enrolled with another gateway (`+prod.origin+`) as `+first.Name+`; gw init does not replace it unless you run "gw init --replace"`) {
		t.Fatalf("gw init for another gateway: %v, shown as %q", err, FormatClientError(err))
	}
	if test.enrollHits.Load() != 0 || currentGeneration(t, gwDir) != first.Generation {
		t.Fatal("the refused gw init changed the workspace or enrolled")
	}
	// The real enrollment still works.
	if again, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: prod.envNoDir(t, workDir), Now: prod.Now}); err != nil || !again.Unchanged {
		t.Fatalf("real enrollment after the refusal: %+v, %v", again, err)
	}

	replaced, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "test", Getenv: test.envNoDir(t, workDir), Now: test.Now, Replace: true})
	if err != nil || !replaced.Replaced || replaced.Origin != test.origin || currentGeneration(t, gwDir) != replaced.Generation {
		t.Fatalf("gw init --replace for another gateway: %+v, %v", replaced, err)
	}
}

// TestInitRefusesParentDirectoryWorkspace: gw init run in a subdirectory
// finds the enclosing workspace. A valid enrollment with this gateway is
// reported unchanged; anything gw init would write there (replacing a
// rejected enrollment, or one with another gateway) needs --replace.
func TestInitRefusesParentDirectoryWorkspace(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, base)
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	sub := filepath.Join(workDir, "nested", "project")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "outer", Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Init(context.Background(), InitOptions{Cwd: sub, Getenv: gw.envNoDir(t, workDir), Now: gw.Now}); err != nil || !again.Unchanged || again.WorkspacePath != gwDir {
		t.Fatalf("gw init in a subdirectory of a validly enrolled workspace: %+v, %v", again, err)
	}

	// The gateway rotates its client CA: the enrollment is rejected, but it
	// is the parent directory's.
	freshCA, err := agentpki.GenerateCA("test-gw client CA", gw.Now(), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	gw.reload(freshCA, nil, 7*24*time.Hour, 30*24*time.Hour)
	gw.Advance(time.Hour)
	_, err = Init(context.Background(), InitOptions{Cwd: sub, Slug: "inner", Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	var replace *ReplaceRequiredError
	if !errors.As(err, &replace) || replace.Reason != ReplaceParentDirectory || replace.Workspace != gwDir ||
		!strings.Contains(FormatClientError(err), "is in a parent directory, not in GW_DIR or the current directory; gw init does not replace its enrollment unless you run \"gw init --replace\"") {
		t.Fatalf("gw init in a subdirectory over a rejected enrollment: %v, shown as %q", err, FormatClientError(err))
	}
	if currentGeneration(t, gwDir) != first.Generation {
		t.Fatal("the refused gw init changed the parent workspace")
	}
	// GW_DIR names the workspace explicitly: replaced as usual.
	if res, err := Init(context.Background(), InitOptions{Cwd: sub, Slug: "inner", Getenv: gw.env(gwDir), Now: gw.Now}); err != nil || !res.Replaced {
		t.Fatalf("gw init with GW_DIR over a rejected enrollment: %+v, %v", res, err)
	}
	// And from the subdirectory with --replace.
	freshCA, err = agentpki.GenerateCA("test-gw client CA", gw.Now(), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	gw.reload(freshCA, nil, 7*24*time.Hour, 30*24*time.Hour)
	gw.Advance(time.Hour)
	if res, err := Init(context.Background(), InitOptions{Cwd: sub, Slug: "inner", Getenv: gw.envNoDir(t, workDir), Now: gw.Now, Replace: true}); err != nil || !res.Replaced || res.WorkspacePath != gwDir {
		t.Fatalf("gw init --replace in a subdirectory: %+v, %v", res, err)
	}
}

// TestEnvNoDirStaysInTestWorkspace: the enrollment tests run gw with GW_DIR
// unset, so gw searches upward from the working directory. A caller's
// empty private .gw above the test's directory is never enrolled: the
// search stops at the test's workspace.
func TestEnvNoDirStaysInTestWorkspace(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	caller := t.TempDir()
	if err := os.Mkdir(filepath.Join(caller, ".gw"), 0o700); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(caller, "work")
	if err := os.Mkdir(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "inside", Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Join(caller, ".gw")); err != nil || len(entries) != 0 {
		t.Fatalf("caller's .gw = %v, %v, want it untouched and empty", entries, err)
	}
	if res.WorkspacePath != filepath.Join(workDir, ".gw") || currentGeneration(t, res.WorkspacePath) != res.Generation {
		t.Fatalf("gw init enrolled %q, want the test workspace %q", res.WorkspacePath, workDir)
	}
}
