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

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestIntegrationStoredSecrets drives the real gw binary against the real
// gateway process: an agent stores a secret with a description and redeems
// it under the grants storing gave it; another agent asks for it with the
// reference, a human approves on the approval page (which shows who stored
// it and the description), and it redeems; gw rm and Revoke All end grants
// but keep the secret, after which the creator needs approval again; the
// Stored Secrets page lists the secret without its value and deletes it,
// which ends every grant. The gateway's log never holds the value or the
// description.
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
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	const acl = "idp:ops"
	plain := f.yaml(issuer, "gateway-enrollment", "groups", acl, "", ca, enrolled.Token, "")
	for _, r := range [][2]string{
		{"credential_groups:\n", "credential_groups:\n  stored: [\"token:redeem\", \"token:delete\"]\n"},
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
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	gateway := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/login"), http.StatusOK)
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
		got := gw("", []string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init")
		if got.code != 0 || got.err != "" {
			t.Fatalf("gw init %s: %+v", name, got)
		}
		return gw, extractCLIField(t, got.out, "name: ")
	}
	alpha, alphaName := agent("alpha")
	beta, _ := agent("beta")
	redeem := func(gw func(string, []string, ...string) commandResult, ref string) commandResult {
		t.Helper()
		got := gw("", []string{"SECRET=" + ref}, "run", "/bin/sh", "-c", `printf '%s' "$SECRET"`)
		if strings.Contains(got.err, secretValue) {
			t.Fatal("gw run printed the value on stderr")
		}
		return got
	}

	// Storing gives alpha both grants at once.
	stored := alpha(secretValue+"\n", nil, "tokenize", "--description", description)
	if stored.code != 0 || stored.err != "" || !strings.HasPrefix(stored.out, "gwref:stored/") {
		t.Fatalf("gw tokenize: %+v", stored)
	}
	ref := strings.TrimSpace(stored.out)
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("alpha redeem: %+v", got)
	}
	if got := alpha("", nil, "tokenize", "--list"); got.code != 0 || !strings.Contains(got.out, ref+" stored_by="+alphaName) ||
		!strings.Contains(got.out, `description: "`+description+`"`) || strings.Contains(got.out, secretValue) {
		t.Fatalf("alpha list: %+v", got)
	}

	// beta holds no grant: it is told the gw add to run, and a reference
	// that names nothing is refused.
	if got := redeem(beta, ref); got.code != 4 || got.out != "" || !strings.Contains(got.err, "gw add 'token:redeem="+ref+"'") {
		t.Fatalf("beta redeem without a grant: %+v", got)
	}
	missing := "gwref:stored/" + strings.Repeat("0", 32)
	if got := beta("", nil, "add", "token:redeem="+missing); got.code != 1 || !strings.Contains(got.err, "(stored_missing)") {
		t.Fatalf("gw add for a missing ref: %+v", got)
	}

	// beta asks, the human sees who stored it and its description.
	add := beta("", nil, "add", "token:redeem="+ref)
	if add.code != 10 {
		t.Fatalf("beta gw add: %+v", add)
	}
	page := getPage(strings.TrimPrefix(extractCLIField(t, add.out, "approval_url: "), f.uiOrigin))
	for _, want := range []string{"Secret:Redeem", ref, "Stored by agent <code><bdi>" + alphaName + "</bdi></code>", description} {
		if !strings.Contains(page, want) {
			t.Fatalf("approval page lacks %q", want)
		}
	}
	approve(add.out)
	if got := beta("", nil, "wait"); got.code != 0 {
		t.Fatalf("beta gw wait: %+v", got)
	}
	if got := redeem(beta, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("beta redeem: %+v", got)
	}
	if got := beta("", nil, "tokenize", "--delete", ref); got.code != 1 || !strings.Contains(got.err, "gw add 'token:delete="+ref+"'") {
		t.Fatalf("beta delete without token:delete: %+v", got)
	}

	// gw rm ends beta's grant; the secret stays.
	if got := beta("", nil, "rm", "token:redeem="+ref); got.code != 0 {
		t.Fatalf("beta gw rm: %+v", got)
	}
	if got := redeem(beta, ref); got.code != 4 {
		t.Fatalf("beta redeem after gw rm: %+v", got)
	}

	// The Stored Secrets page lists it without the value.
	secrets := getPage("/secrets")
	for _, want := range []string{ref, "Stored by <code><bdi>" + alphaName + "</bdi></code>", description, "can redeem (given when stored)"} {
		if !strings.Contains(secrets, want) {
			t.Fatalf("Stored Secrets page lacks %q", want)
		}
	}
	if strings.Contains(secrets, secretValue) || strings.Contains(secrets, "StoredE2EValueCanary") {
		t.Fatal("Stored Secrets page holds the value")
	}

	// Revoke All ends alpha's grants and keeps the secret; alpha needs a
	// human's approval to use it again.
	revokeAll := loadForm(t, ui, f.uiOrigin+"/", "/revoke/all")
	submitForm(t, ui, f.uiOrigin, revokeAll, http.StatusOK)
	if got := redeem(alpha, ref); got.code != 4 || !strings.Contains(got.err, "gw add 'token:redeem="+ref+"'") {
		t.Fatalf("alpha redeem after Revoke All: %+v", got)
	}
	if !strings.Contains(getPage("/secrets"), ref) {
		t.Fatal("Revoke All deleted the stored secret")
	}
	readd := alpha("", nil, "add", "token:redeem="+ref)
	if readd.code != 10 {
		t.Fatalf("alpha re-request: %+v", readd)
	}
	approve(readd.out)
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("alpha redeem after approval: %+v", got)
	}

	// Deleting on the page (alpha's Delete All) ends every grant on it.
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

	logs := gateway.logs.String()
	for _, forbidden := range []string{"StoredE2EValueCanary", "StoredE2EDescription"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("gateway log holds %q", forbidden)
		}
	}
	id := strings.TrimPrefix(ref, "gwref:stored/")
	for _, want := range []string{`"msg":"secret_stored"`, `"msg":"stored_secret_shared"`, `"msg":"stored_secret_deleted_by_owner"`, `"ref":"` + id + `"`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("gateway log lacks %s", want)
		}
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
