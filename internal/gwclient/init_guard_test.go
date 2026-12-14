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

// envNoDir is gw's environment for Bastion with BX_DIR unset, so gw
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

// TestInitKeepsValidEnrollment: bx init in a workspace already validly
// enrolled with this Bastion (checked over real mTLS) changes nothing and
// reports the existing identity, with or without --replace.
func TestInitKeepsValidEnrollment(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	first, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	enrolls := gw.enrollHits.Load()
	for _, replace := range []bool{false, true} {
		again, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.envNoDir(t, workDir), Now: gw.Now, Replace: replace})
		if err != nil || again.Outcome != InitKept || again.Name != first.Name || again.Generation != first.Generation ||
			again.PrincipalID != first.PrincipalID || again.EnrollmentExpiresAt.IsZero() {
			t.Fatalf("bx init (replace=%t) over a valid enrollment: %+v, %v", replace, again, err)
		}
	}
	if gw.enrollHits.Load() != enrolls || currentGeneration(t, gwDir) != first.Generation {
		t.Fatal("bx init enrolled again over a valid enrollment")
	}
}

// TestInitRefusesOtherGatewayEnrollment reproduces how a bx init aimed at a
// test Bastion replaced a workspace's real enrollment: an enrollment with
// another Bastion is kept unless bx init --replace asks for it.
func TestInitRefusesOtherGatewayEnrollment(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	prod, test := startTestGateway(t, base), startTestGateway(t, base)
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	first, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: prod.envNoDir(t, workDir), Now: prod.Now})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Init(context.Background(), InitOptions{Cwd: workDir, Getenv: test.envNoDir(t, workDir), Now: test.Now})
	var replace *ReplaceRequiredError
	if !errors.As(err, &replace) || replace.Reason != ReplaceOtherOrigin || replace.Origin != prod.origin ||
		replace.Name != first.Name || replace.Configured != test.origin || !strings.Contains(FormatClientError(err), `bx init --replace`) {
		t.Fatalf("bx init for another Bastion: %v, shown as %q", err, FormatClientError(err))
	}
	if test.enrollHits.Load() != 0 || currentGeneration(t, gwDir) != first.Generation {
		t.Fatal("the refused bx init changed the workspace or enrolled")
	}
	// The real enrollment still works.
	if again, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: prod.envNoDir(t, workDir), Now: prod.Now}); err != nil || again.Outcome != InitKept {
		t.Fatalf("real enrollment after the refusal: %+v, %v", again, err)
	}

	replaced, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: test.envNoDir(t, workDir), Now: test.Now, Replace: true})
	if err != nil || replaced.Outcome != InitReplaced || replaced.Origin != test.origin || currentGeneration(t, gwDir) != replaced.Generation {
		t.Fatalf("bx init --replace for another Bastion: %+v, %v", replaced, err)
	}
}

// TestInitRefusesParentDirectoryWorkspace: bx init run in a subdirectory
// finds the enclosing workspace. A valid enrollment with this Bastion is
// reported unchanged; anything bx init would write there (replacing a
// rejected enrollment, or one with another Bastion) needs --replace.
func TestInitRefusesParentDirectoryWorkspace(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, base)
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	sub := filepath.Join(workDir, "nested", "project")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Init(context.Background(), InitOptions{Cwd: sub, Getenv: gw.envNoDir(t, workDir), Now: gw.Now}); err != nil || again.Outcome != InitKept || again.WorkspacePath != gwDir {
		t.Fatalf("bx init in a subdirectory of a validly enrolled workspace: %+v, %v", again, err)
	}

	// Bastion rotates its client CA: the enrollment is rejected, but it
	// is the parent directory's.
	freshCA, err := agentpki.GenerateCA("test-gw client CA", gw.Now(), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	gw.reload(freshCA, nil, 7*24*time.Hour, 30*24*time.Hour)
	gw.Advance(time.Hour)
	_, err = Init(context.Background(), InitOptions{Cwd: sub, Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	var replace *ReplaceRequiredError
	if !errors.As(err, &replace) || replace.Reason != ReplaceInherited || replace.WorkspacePath != gwDir ||
		!strings.Contains(FormatClientError(err), `bx init --replace`) {
		t.Fatalf("bx init in a subdirectory over a rejected enrollment: %v, shown as %q", err, FormatClientError(err))
	}
	if currentGeneration(t, gwDir) != first.Generation {
		t.Fatal("the refused bx init changed the parent workspace")
	}
	// BX_DIR names the workspace explicitly: replaced as usual.
	if res, err := Init(context.Background(), InitOptions{Cwd: sub, Getenv: gw.env(gwDir), Now: gw.Now}); err != nil || res.Outcome != InitReplaced {
		t.Fatalf("bx init with BX_DIR over a rejected enrollment: %+v, %v", res, err)
	}
	// And from the subdirectory with --replace.
	freshCA, err = agentpki.GenerateCA("test-gw client CA", gw.Now(), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	gw.reload(freshCA, nil, 7*24*time.Hour, 30*24*time.Hour)
	gw.Advance(time.Hour)
	if res, err := Init(context.Background(), InitOptions{Cwd: sub, Getenv: gw.envNoDir(t, workDir), Now: gw.Now, Replace: true}); err != nil || res.Outcome != InitReplaced || res.WorkspacePath != gwDir {
		t.Fatalf("bx init --replace in a subdirectory: %+v, %v", res, err)
	}
}

// TestEnvNoDirStaysInTestWorkspace: the enrollment tests run gw with BX_DIR
// unset, so gw searches upward from the working directory. A caller's
// empty private .gw above the test's directory is never enrolled: the
// search stops at the test's workspace.
func TestEnvNoDirStaysInTestWorkspace(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	caller := t.TempDir()
	if err := os.Mkdir(filepath.Join(caller, ".bx"), 0o700); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(caller, "work")
	if err := os.Mkdir(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.envNoDir(t, workDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Join(caller, ".bx")); err != nil || len(entries) != 0 {
		t.Fatalf("caller's .gw = %v, %v, want it untouched and empty", entries, err)
	}
	if res.WorkspacePath != filepath.Join(workDir, ".bx") || currentGeneration(t, res.WorkspacePath) != res.Generation {
		t.Fatalf("bx init enrolled %q, want the test workspace %q", res.WorkspacePath, workDir)
	}
}
