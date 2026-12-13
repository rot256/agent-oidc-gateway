//go:build e2e

package e2e_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// Pending requests live in the gateway's memory, so a restart loses them.
// gw wait says so, and says to run gw add again, whether the gateway
// restarted while gw wait was waiting or before it ran.
func TestIntegrationWaitAcrossGatewayRestart(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()
	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", ca, enrolled.Token, "")
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	start := func() *gatewayProc {
		p := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
		f.wait(t)
		return p
	}
	proc := start()

	env := runTestEnv(root, f)
	runGW := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}
	if got := runGW([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "restart"); got.code != 0 || got.err != "" {
		t.Fatalf("gw init: %+v", got)
	}
	add := func() {
		t.Helper()
		if got := runGW(nil, "add", "token:use=review@https://review.example.com"); got.code != 10 || got.err != "" {
			t.Fatalf("gw add: %+v", got)
		}
	}

	// The gateway restarts while gw wait waits.
	add()
	var stdout, stderr bytes.Buffer
	wait := exec.CommandContext(t.Context(), gwBin, "wait")
	wait.Dir, wait.Env, wait.Stdout, wait.Stderr = work, env, &stdout, &stderr
	if err := wait.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = wait.Wait()
		close(done)
	}()
	// Let gw wait reach its long poll before the gateway goes away: the
	// gateway logs gw wait's listing of requests when it has answered it,
	// and gw wait starts the long poll next. (The poll itself is logged
	// only when it ends.)
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(proc.logs.String(), `"method":"GET","route":"/gw/v1/requests","principal_id"`) {
		if time.Now().After(deadline) {
			t.Fatal("gw wait did not list its requests within 10s")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	proc.stop()
	proc = start()
	defer proc.stop()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = wait.Process.Kill()
		<-done
		t.Fatal("gw wait still running a minute after the gateway restarted")
	}
	const lost = "gw wait: the gateway no longer has this request: pending requests do not survive a gateway restart; run \"gw add\" again\n"
	if code := wait.ProcessState.ExitCode(); code != 1 || stdout.Len() != 0 || stderr.String() != lost {
		t.Fatalf("gw wait across a restart: exit %d, stdout %q, stderr %q; want exit 1 and %q", code, stdout.String(), stderr.String(), lost)
	}

	// The gateway restarted before gw wait ran.
	add()
	proc.stop()
	start()
	const none = "gw wait: no pending request (pending requests do not survive a gateway restart); run \"gw add\" to request access\n"
	if got := runGW(nil, "wait"); got.code != 1 || got.out != "" || got.err != none {
		t.Fatalf("gw wait after a restart: %+v, want exit 1 and %q", got, none)
	}
}
