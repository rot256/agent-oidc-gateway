//go:build e2e

package e2e_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// TestIntegrationStoredSecrets runs bx against a SOPS-configured Baxter
// process, including restarts after human approval and deletion.
func TestIntegrationStoredSecrets(t *testing.T) {
	const (
		secretValue = "StoredE2EValueCanary 'quoted' λ"
		description = "StoredE2EDescription staging db"
	)
	gwBin := buildRunGW(t, t.TempDir())
	gatewayBin := buildGatewayBinary(t)
	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	ca := enrolled.Namespace(t, time.Now())
	const acl = "idp:ops"
	plain := f.yaml(issuer, "gateway-enrollment", "groups", acl, "unlock: [\"idp:ops\"]\n", ca, enrolled.Token, "")
	plain += "\ntokenize:\n  encryption-key: " + enrolled.TokenizeKey.Reveal() + "\n"
	for _, r := range [][2]string{
		{"credential-groups:\n", "credential-groups:\n  stored: [\"token:redeem\", \"token:delete\"]\n"},
		{"access:\n", "access:\n  stored: [\"" + acl + "\"]\n"},
	} {
		if !strings.Contains(plain, r[0]) {
			t.Fatalf("config fixture lacks %q", r[0])
		}
		plain = strings.Replace(plain, r[0], r[1], 1)
	}
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	recipients := []string{testSymRecipient}
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), recipients, map[string]string{testSymRecipient: lifecyclePassphrase}))
	ui := pki.httpClient(t, "localhost")
	start := func() *gatewayProc {
		t.Helper()
		gateway := startGatewayProcess(t, gatewayBin, f, cfgPath, recipients, "")
		f.wait(t)
		ui.Jar, _ = cookiejar.New(nil)
		submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/unlock", "/login"), http.StatusOK)
		unlock := loadForm(t, ui, f.uiOrigin+"/unlock", "/unlock")
		unlock.Fields.Set("passphrase", lifecyclePassphrase)
		submitForm(t, ui, f.uiOrigin, unlock, http.StatusOK)
		return gateway
	}
	gateway := start()
	restart := func() {
		t.Helper()
		gateway.stop()
		ui.CloseIdleConnections()
		gateway = start()
	}
	getPage := func(path string) string {
		t.Helper()
		resp, err := ui.Get(f.uiOrigin + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", path, resp.StatusCode)
		}
		return string(body)
	}
	approve := func(addOut string) {
		t.Helper()
		link := extractCLIField(t, addOut, "approval_url: ")
		id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
	}

	env := runTestEnv(root, f)
	agent := func(name string) (func(stdin string, extra []string, args ...string) commandResult, string) {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		gw := func(stdin string, extra []string, args ...string) commandResult {
			t.Helper()
			return runCommandInput(t, dir, append(env, extra...), stdin, gwBin, args...)
		}
		got := gw("", []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")
		if got.code != 0 || got.err != "" {
			t.Fatalf("bx init %s: %+v", name, got)
		}
		return gw, extractCLIField(t, got.out, "name: ")
	}
	alpha, alphaName := agent("alpha")
	beta, _ := agent("beta")
	redeem := func(gw func(string, []string, ...string) commandResult, ref string) commandResult {
		t.Helper()
		got := gw("", []string{"SECRET=" + ref}, "run", "/bin/sh", "-c", `printf '%s' "$SECRET"`)
		if strings.Contains(got.err, secretValue) {
			t.Fatal("bx run printed the value on stderr")
		}
		return got
	}

	// Storing gives alpha both grants at once.
	stored := alpha(secretValue+"\n", nil, "tokenize", "--description", description)
	if stored.code != 0 || stored.err != "" || !strings.HasPrefix(stored.out, "bxref:stored/") {
		t.Fatalf("bx tokenize: %+v", stored)
	}
	ref := strings.TrimSpace(stored.out)
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("alpha redeem: %+v", got)
	}
	if got := alpha("", nil, "tokenize", "--list"); got.code != 0 || !strings.Contains(got.out, ref+" stored_by="+alphaName) ||
		!strings.Contains(got.out, `description: "`+description+`"`) || strings.Contains(got.out, secretValue) {
		t.Fatalf("alpha list: %+v", got)
	}

	// beta holds no grant: it is told the bx add to run, and a reference
	// that names nothing is refused.
	if got := redeem(beta, ref); got.code != 4 || got.out != "" || !strings.Contains(got.err, "bx add 'token:redeem="+ref+"'") {
		t.Fatalf("beta redeem without a grant: %+v", got)
	}
	missing := "bxref:stored/" + strings.Repeat("0", 32)
	if got := beta("", nil, "add", "token:redeem="+missing); got.code != 1 || !strings.Contains(got.err, "(stored_missing)") {
		t.Fatalf("bx add for a missing ref: %+v", got)
	}

	// beta asks, the human sees who stored it and its description.
	add := beta("", nil, "add", "token:redeem="+ref)
	if add.code != 10 {
		t.Fatalf("beta bx add: %+v", add)
	}
	page := getPage(strings.TrimPrefix(extractCLIField(t, add.out, "approval_url: "), f.uiOrigin))
	for _, want := range []string{"Secret:Redeem", ref, "Stored by agent <code><bdi>" + alphaName + "</bdi></code>", description} {
		if !strings.Contains(page, want) {
			t.Fatalf("approval page lacks %q", want)
		}
	}
	approve(add.out)
	if got := beta("", nil, "wait"); got.code != 0 {
		t.Fatalf("beta bx wait: %+v", got)
	}
	if got := redeem(beta, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("beta redeem: %+v", got)
	}
	if got := beta("", nil, "tokenize", "--delete", ref); got.code != 1 || !strings.Contains(got.err, "bx add 'token:delete="+ref+"'") {
		t.Fatalf("beta delete without token:delete: %+v", got)
	}

	// bx rm ends beta's grant; the secret stays.
	if got := beta("", nil, "rm", "token:redeem="+ref); got.code != 0 {
		t.Fatalf("beta bx rm: %+v", got)
	}
	if got := redeem(beta, ref); got.code != 4 {
		t.Fatalf("beta redeem after bx rm: %+v", got)
	}

	// The Stored Secrets page lists it without the value.
	secrets := getPage("/secrets")
	for _, want := range []string{ref, description, "Delete " + ref} {
		if !strings.Contains(secrets, want) {
			t.Fatalf("Stored Secrets page lacks %q", want)
		}
	}
	if strings.Contains(secrets, secretValue) || strings.Contains(secrets, "StoredE2EValueCanary") {
		t.Fatal("Stored Secrets page holds the value")
	}

	// Blocking a client retires its enrollments. Use the client and CSRF
	// fields from the toggle to revoke grants while keeping alpha enrolled.
	client := loadForm(t, ui, f.uiOrigin+"/", "/clients/block")
	submitForm(t, ui, f.uiOrigin, uiForm{Action: "/revoke/client", Fields: client.Fields}, http.StatusOK)
	if got := redeem(alpha, ref); got.code != 4 || !strings.Contains(got.err, "bx add 'token:redeem="+ref+"'") {
		t.Fatalf("alpha redeem after client revocation: %+v", got)
	}
	if !strings.Contains(getPage("/secrets"), ref) {
		t.Fatal("client revocation deleted the stored secret")
	}
	readd := alpha("", nil, "add", "token:redeem="+ref)
	if readd.code != 10 {
		t.Fatalf("alpha re-request: %+v", readd)
	}
	approve(readd.out)
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("alpha redeem after approval: %+v", got)
	}

	// Only alpha's human approval should return after a real restart.
	restart()
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatal("human-approved redemption failed after restart")
	}
	if got := redeem(beta, ref); got.code != 4 {
		t.Fatal("released access returned after restart")
	}
	if got := alpha("", nil, "tokenize", "--delete", ref); got.code == 0 {
		t.Fatal("creator delete access returned after restart")
	}

	// Deleting on the page ends every grant on this reference.
	del := loadForm(t, ui, f.uiOrigin+"/secrets", "/secrets/delete")
	if del.Fields.Get("creator_id") == "" || del.Fields.Get("csrf_token") == "" {
		t.Fatalf("delete form = %v", del.Fields)
	}
	submitForm(t, ui, f.uiOrigin, del, http.StatusOK)
	if got := redeem(alpha, ref); got.code != 1 || !strings.Contains(got.err, "no stored secret matches this reference") {
		t.Fatalf("alpha redeem after delete: %+v", got)
	}
	if got := alpha("", nil, "status"); strings.Contains(got.out, ref) {
		t.Fatalf("grants on a deleted secret remain: %+v", got)
	}
	if strings.Contains(getPage("/secrets"), ref) {
		t.Fatal("the deleted secret is still listed")
	}

	restart()
	if got := redeem(alpha, ref); got.code != 1 || !strings.Contains(got.err, "no stored secret matches this reference") {
		t.Fatal("deleted secret returned after restart")
	}
}

// runCommandInput runs name with stdin as its standard input.
func runCommandInput(t *testing.T, dir string, env []string, stdin, name string, args ...string) commandResult {
	t.Helper()
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &out, &stderr
	cmd.Stdin = strings.NewReader(stdin)
	if err := cmd.Run(); err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0) {
		t.Fatalf("run tool: %v", err)
	}
	return commandResult{out.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}
