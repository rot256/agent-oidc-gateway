package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
	"golang.org/x/sys/unix"
)

func TestTokenizeOfflineUsageAndValidation(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	for _, argv := range [][]string{
		{"tokenize", "--help"},
		{"tokenize", "-h"},
		{"help", "tokenize"},
	} {
		var out, errOut bytes.Buffer
		code := runWithOptions(t.Context(), argv, cliOptions{
			getenv: emptyEnv,
			stdin:  strings.NewReader(""),
			stdout: &out,
			stderr: &errOut,
			nowFn:  time.Now,
		})
		if code != exitOK || out.Len() == 0 || errOut.Len() != 0 {
			t.Fatalf("gw %v: code=%d stdout=%q stderr=%q", argv, code, out.String(), errOut.String())
		}
		if strings.Contains(out.String(), "--name") || !strings.Contains(out.String(), "gwref:own/<id>") {
			t.Fatalf("gw %v usage output = %q", argv, out.String())
		}
	}

	hex32 := strings.Repeat("a", 32)
	usageCases := []struct {
		args  []string
		stdin string
	}{
		{[]string{"tokenize", "--unknown-RAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "--name"}, "ok"},
		{[]string{"tokenize", "--name="}, "ok"},
		{[]string{"tokenize", "--name=db-pass"}, "ok"},
		{[]string{"tokenize", "--name", "db-pass"}, "ok"},
		{[]string{"tokenize", "--name", "INVALID_RAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "positional-RAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "--all"}, "ok"},
		{[]string{"tokenize", "--delete"}, ""},
		{[]string{"tokenize", "--delete="}, ""},
		{[]string{"tokenize", "--delete", "--name", "foo", "gwref:own/" + hex32}, ""},
		{[]string{"tokenize", "--delete", "--all", "gwref:own/" + hex32}, ""},
		{[]string{"tokenize", "--delete", "gwref:own/foo-" + hex32}, ""},
		{[]string{"tokenize", "--delete", "foo-" + hex32}, ""},
		{[]string{"tokenize", "--delete", "not-a-ref-RAW_SENTINEL"}, ""},
		{[]string{"tokenize"}, ""},
		{[]string{"tokenize"}, "\n"},
		{[]string{"tokenize"}, "\r\n"},
		{[]string{"tokenize"}, strings.Repeat("a", secretpolicy.MaxOwnTokenValueBytes+1)},
		{[]string{"tokenize"}, strings.Repeat("a", secretpolicy.MaxOwnTokenValueBytes+1) + "\n"},
		{[]string{"tokenize"}, strings.Repeat("a", secretpolicy.MaxOwnTokenValueBytes) + "\n\n"},
		{[]string{"tokenize"}, "bad\xffutf8"},
		{[]string{"tokenize"}, "has\x00nul"},
	}
	for _, tc := range usageCases {
		var out, errOut bytes.Buffer
		code := runWithOptions(t.Context(), tc.args, cliOptions{
			getenv: emptyEnv,
			stdin:  strings.NewReader(tc.stdin),
			stdout: &out,
			stderr: &errOut,
			nowFn:  time.Now,
		})
		if code != exitUsage || out.Len() != 0 || errOut.Len() == 0 {
			t.Fatalf("gw %v (stdin %dB): code=%d stdout=%q stderr=%q", tc.args, len(tc.stdin), code, out.String(), errOut.String())
		}
		if strings.Contains(errOut.String(), "RAW_SENTINEL") {
			t.Fatalf("gw %v echoed raw input: %q", tc.args, errOut.String())
		}
	}
}

func TestTokenizeRefusesTTYStdin(t *testing.T) {
	master, slave, err := openTestPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()

	var out, errOut bytes.Buffer
	code := runWithOptions(t.Context(), []string{"tokenize"}, cliOptions{
		getenv: func(string) string { return "" },
		stdin:  slave,
		stdout: &out,
		stderr: &errOut,
		nowFn:  time.Now,
	})
	if code != exitUsage || out.Len() != 0 || !strings.Contains(errOut.String(), "terminal") {
		t.Fatalf("TTY stdin: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

type dumpableCheckReader struct {
	data     *strings.Reader
	checked  bool
	disabled bool
	checkErr error
}

func (r *dumpableCheckReader) Read(p []byte) (int, error) {
	if !r.checked {
		r.checked = true
		r.disabled, r.checkErr = gwclient.CoreDumpsDisabled()
	}
	return r.data.Read(p)
}

func TestTokenizeDisablesCoreDumpsBeforeReadingStdin(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatalf("reset PR_SET_DUMPABLE=1: %v", err)
	}
	reader := &dumpableCheckReader{data: strings.NewReader("")}
	var out, errOut bytes.Buffer
	code := runWithOptions(t.Context(), []string{"tokenize"}, cliOptions{
		getenv: func(string) string { return "" },
		stdin:  reader,
		stdout: &out,
		stderr: &errOut,
		nowFn:  time.Now,
	})
	if code != exitUsage {
		t.Fatalf("expected exitUsage for empty stdin, got %d (%q)", code, errOut.String())
	}
	if !reader.checked || reader.checkErr != nil || !reader.disabled {
		t.Fatalf("core dumps were not disabled before reading stdin: checked=%v disabled=%v err=%v", reader.checked, reader.disabled, reader.checkErr)
	}
}

func TestScrubLaunchDiagnosticControlAndMultilineSecrets(t *testing.T) {
	cases := []struct {
		name    string
		message string
		secrets []string
		want    string
	}{
		{"trailing newline", "gw tokenize: error mentioning SuperSecret123\n", []string{"SuperSecret123\n"}, "[REDACTED]"},
		{"crlf vs lf", "gw tokenize: err line1\r\nline2", []string{"line1\nline2"}, "[REDACTED]"},
		{"tab", "gw run: err tab\there", []string{"tab\there"}, "[REDACTED]"},
		{"control char", "gw run: err ctrl\x01char", []string{"ctrl\x01char"}, "[REDACTED]"},
		{"normalized match", "gw run: err line1 line2", []string{"line1\nline2"}, "[REDACTED]"},
		{"whitespace-only does not mask unrelated", "gw run: program not found", []string{"\t"}, "gw run: program not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scrubLaunchDiagnostic(tc.message, tc.secrets); got != tc.want {
				t.Fatalf("scrubLaunchDiagnostic = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRunExecFailureScrubsOwnValues(t *testing.T) {
	var stderr bytes.Buffer
	hex32 := "0123456789abcdef0123456789abcdef"
	parent := []string{"OWN=gwref:own/" + hex32, "LITERAL=keep"}
	child := []string{"OWN=could not execute", "LITERAL=program"}
	values := rawRunValues(parent, child)
	if code := runExecFailure(&stderr, 126, values...); code != 126 || stderr.String() != "[REDACTED]\n" {
		t.Fatalf("exec diagnostic did not scrub own value: code=%d stderr=%q", code, stderr.String())
	}
}

func TestTokenizeEndToEndRoundTripIsolationAndNoDiskOrLogLeak(t *testing.T) {
	const (
		bootstrapToken = "gwc_tokenize_e2e_bootstrap_token_0123456789___A"
		secretCanary   = "TokenizeE2ECanary-4b8e21 with 'quotes'\nand unicode λ"
	)

	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)

	now := time.Now().UTC()
	nsDir := filepath.Join(root, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nsRep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("tokenize-e2e CA", now.Add(-time.Hour), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	pinPath := filepath.Join(root, "server.pem")
	if err := os.WriteFile(pinPath, srvPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Instance: "tokenize-e2e",
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(ca.CertPEM),
			CAKey:        string(ca.KeyPEM),
			NameStateDir: nsDir,
			NamespaceID:  nsRep.NamespaceID,
		},
		Clients: map[string]config.ClientConfig{
			"agent-client": {TokenHash: config.HashClientToken(bootstrapToken), MaxSessions: 4},
		},
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(time.Hour),
		},
	}

	var logBuf bytes.Buffer
	audit := auditlog.New(&logBuf, 128)
	mgr, err := credservice.NewUnlocked(cfg, audit)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	tlsLn, err := tlsutil.ListenAgent("127.0.0.1:0", tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}, mgr.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + tlsLn.Addr().String()
	srv := agenthttp.NewServer(agenthttp.New(mgr, audit))
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Shutdown(context.Background())

	workA := filepath.Join(root, "work-a")
	workB := filepath.Join(root, "work-b")
	for _, dir := range []string{workA, workB} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	baseEnv := func(dir string, extra ...string) []string {
		env := append(awsFixtureEnv(dir, "/usr/bin:/bin"),
			gwclient.EnvOrigin+"="+origin,
			gwclient.EnvServerCert+"="+pinPath,
		)
		return append(env, extra...)
	}

	runGW := func(dir string, env []string, args []string, stdin string) (string, string, int) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), gw, args...)
		cmd.Dir = dir
		cmd.Env = env
		cmd.Stdin = strings.NewReader(stdin)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := 0
		if err != nil {
			if !strings.Contains(err.Error(), "exit status") {
				t.Fatalf("exec gw %v: %v", args, err)
			}
			code = err.(*exec.ExitError).ExitCode()
		}
		return out.String(), errOut.String(), code
	}

	// Enroll identity A and identity B.
	for _, item := range []struct {
		dir, name string
	}{{workA, "alpha"}, {workB, "beta"}} {
		out, errOut, code := runGW(item.dir, baseEnv(item.dir, gwclient.EnvClientToken+"="+bootstrapToken), []string{"init", "--name", item.name}, "")
		if code != 0 {
			t.Fatalf("gw init (%s) failed: code=%d stdout=%q stderr=%q", item.name, code, out, errOut)
		}
	}

	// Identity A tokenizes a secret with a single trailing newline (like `echo $X | gw tokenize`):
	// exactly one trailing \n is stripped; internal newline and Unicode are preserved.
	tokOut, tokErr, code := runGW(workA, baseEnv(workA), []string{"tokenize"}, secretCanary+"\n")
	if code != 0 || tokErr != "" {
		t.Fatalf("gw tokenize failed: code=%d stdout=%q stderr=%q", code, tokOut, tokErr)
	}
	ref := strings.TrimSuffix(tokOut, "\n")
	ownID, ok := strings.CutPrefix(ref, "gwref:own/")
	if !ok || secretpolicy.ValidateOwnTokenRef(ownID) != nil {
		t.Fatalf("unexpected tokenize ref: %q", ref)
	}
	if strings.Contains(tokOut, secretCanary) {
		t.Fatal("gw tokenize printed the secret value")
	}

	// Legacy --name flag and <name>-<id> references are rejected.
	if _, _, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--name", "db-pass"}, "rejected"); code != exitUsage {
		t.Fatalf("gw tokenize --name: code=%d, want %d", code, exitUsage)
	}
	if _, _, code := runGW(workA, baseEnv(workA, "MY_SECRET=gwref:own/db-pass-"+ownID),
		[]string{"run", "/bin/sh", "-c", "exit 0"}, ""); code != exitUsage {
		t.Fatalf("gw run with legacy named ref: code=%d, want %d", code, exitUsage)
	}

	// Identity A redeems the reference in gw run; argv ref passes through literally.
	runOut, runErr, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `test "$1" = "$2" && printf '%s' "$MY_SECRET"`, "sh", ref, ref}, "")
	if code != 0 || runErr != "" || runOut != secretCanary {
		t.Fatalf("gw run round trip: code=%d stdout=%q stderr=%q", code, runOut, runErr)
	}

	// Trailing \r\n strips one \r\n; double \n\n preserves one \n; exact 64 KiB + \r\n fits.
	for _, tc := range []struct {
		name  string
		stdin string
		want  string
	}{
		{"crlf", "crlf-secret\r\n", "crlf-secret"},
		{"double-nl", "keep-one-nl\n\n", "keep-one-nl\n"},
		{"exact-64k-crlf", strings.Repeat("Z", secretpolicy.MaxOwnTokenValueBytes) + "\r\n", strings.Repeat("Z", secretpolicy.MaxOwnTokenValueBytes)},
	} {
		out, errOut, code := runGW(workA, baseEnv(workA), []string{"tokenize"}, tc.stdin)
		if code != 0 || errOut != "" {
			t.Fatalf("tokenize %s failed: code=%d stderr=%q", tc.name, code, errOut)
		}
		r := strings.TrimSpace(out)
		got, gotErr, code := runGW(workA, baseEnv(workA, "VAL="+r), []string{"run", "/bin/sh", "-c", `printf '%s' "$VAL"`}, "")
		if code != 0 || gotErr != "" || got != tc.want {
			t.Fatalf("round trip %s: code=%d got=%dB want=%dB stderr=%q", tc.name, code, len(got), len(tc.want), gotErr)
		}
		delArg := r
		if tc.name == "crlf" {
			delArg = strings.TrimPrefix(r, "gwref:own/")
		}
		if _, delErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete", delArg}, ""); code != 0 || delErr != "" {
			t.Fatalf("delete %s (%q): code=%d stderr=%q", tc.name, delArg, code, delErr)
		}
	}

	// Identity A can redeem the same reference again (reusable, no budget).
	runOut2, runErr2, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `printf '%s' "$MY_SECRET"`}, "")
	if code != 0 || runErr2 != "" || runOut2 != secretCanary {
		t.Fatalf("second gw run round trip: code=%d stdout=%q stderr=%q", code, runOut2, runErr2)
	}

	// Identity B cannot redeem identity A's reference.
	bOut, bErr, code := runGW(workB, baseEnv(workB, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `printf 'should-not-run'`}, "")
	if code != 1 || bOut != "" || !strings.Contains(bErr, `"MY_SECRET"`) || strings.Contains(bErr, secretCanary) || strings.Contains(bErr, ref) {
		t.Fatalf("other identity redeem: code=%d stdout=%q stderr=%q", code, bOut, bErr)
	}

	// Identity B cannot delete identity A's reference.
	_, bDelErr, code := runGW(workB, baseEnv(workB), []string{"tokenize", "--delete", ref}, "")
	if code != 1 || bDelErr == "" {
		t.Fatalf("other identity delete: code=%d stderr=%q", code, bDelErr)
	}

	// Embedded docs topic is served.
	docsOut, docsErr, code := runGW(workA, baseEnv(workA), []string{"docs", "tokenize"}, "")
	if code != 0 || docsErr != "" || !strings.Contains(docsOut, "gwref:own/") {
		t.Fatalf("gw docs tokenize: code=%d stderr=%q", code, docsErr)
	}

	// Scan every file on disk under workA, workB, and nsDir: secret must never appear.
	for _, scanRoot := range []string{workA, workB, nsDir} {
		err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if bytes.Contains(data, []byte(secretCanary)) || bytes.Contains(data, []byte("TokenizeE2ECanary")) {
				t.Errorf("secret value written to disk at %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// Identity A deletes the secret; subsequent gw run fails unless GW_ALLOW_MISSING=1.
	delOut, delErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete=" + ref}, "")
	if code != 0 || delOut != "" || delErr != "" {
		t.Fatalf("gw tokenize --delete=<ref>: code=%d stdout=%q stderr=%q", code, delOut, delErr)
	}
	_, afterDelErr, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `printf 'should-not-run'`}, "")
	if code != 1 || !strings.Contains(afterDelErr, `"MY_SECRET"`) {
		t.Fatalf("post-delete gw run: code=%d stderr=%q", code, afterDelErr)
	}
	allowOut, allowErr, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref, gwclient.EnvAllowMissing+"=1"),
		[]string{"run", "/bin/sh", "-c", `test "${MY_SECRET+set}" = "" && printf 'omitted'`}, "")
	if code != 0 || allowErr != "" || allowOut != "omitted" {
		t.Fatalf("post-delete allow_missing gw run: code=%d stdout=%q stderr=%q", code, allowOut, allowErr)
	}

	// Multi-ref delete continues deleting remaining refs even when an earlier ref is missing.
	refStayOut, _, code := runGW(workA, baseEnv(workA), []string{"tokenize"}, "second-val")
	if code != 0 {
		t.Fatalf("tokenize second failed: %d", code)
	}
	refStay := strings.TrimSpace(refStayOut)
	missingRef := "gwref:own/" + strings.Repeat("0", 32)
	_, multiErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete", missingRef, refStay}, "")
	if code != 1 || multiErr == "" {
		t.Fatalf("multi-ref delete with missing first: code=%d stderr=%q", code, multiErr)
	}
	if _, _, code := runGW(workA, baseEnv(workA, "S="+refStay), []string{"run", "/bin/sh", "-c", "exit 0"}, ""); code != 1 {
		t.Fatalf("expected %q to be deleted despite earlier 404, got code=%d", refStay, code)
	}

	// Store two secrets and remove both with --delete --all.
	ref1Out, _, code := runGW(workA, baseEnv(workA), []string{"tokenize"}, "first-ephemeral")
	if code != 0 {
		t.Fatalf("tokenize first failed: %d", code)
	}
	ref2Out, _, code := runGW(workA, baseEnv(workA), []string{"tokenize"}, "second-ephemeral")
	if code != 0 {
		t.Fatalf("tokenize second failed: %d", code)
	}
	if _, delAllErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete", "--all"}, ""); code != 0 || delAllErr != "" {
		t.Fatalf("tokenize --delete --all: code=%d stderr=%q", code, delAllErr)
	}
	for _, gone := range []string{strings.TrimSpace(ref1Out), strings.TrimSpace(ref2Out)} {
		if _, _, code := runGW(workA, baseEnv(workA, "S="+gone), []string{"run", "/bin/sh", "-c", "exit 0"}, ""); code != 1 {
			t.Fatalf("expected ref %q to be deleted by --delete --all, got code=%d", gone, code)
		}
	}

	// gw tokenize scrubs the stdin secret value from stderr diagnostics.
	var scrubErr bytes.Buffer
	code = runWithOptions(t.Context(), []string{"tokenize"}, cliOptions{
		cwd:    workA,
		getenv: func(string) string { return "" }, // triggers GW_ORIGIN is not set
		stdin:  strings.NewReader("GW_ORIGIN is not set\n"),
		stdout: &bytes.Buffer{},
		stderr: &scrubErr,
		nowFn:  time.Now,
	})
	if code != exitError || scrubErr.String() != "[REDACTED]\n" {
		t.Fatalf("gw tokenize error diagnostic not scrubbed: code=%d stderr=%q", code, scrubErr.String())
	}

	// Scan gateway logs and audit tail: secret and ref must never appear.
	for _, forbidden := range []string{secretCanary, "TokenizeE2ECanary", ownID} {
		if strings.Contains(logBuf.String(), forbidden) {
			t.Fatalf("gateway log leaked %q:\n%s", forbidden, logBuf.String())
		}
	}
	for _, entry := range audit.Tail() {
		for _, attr := range entry.Attrs {
			if slices.Contains([]string{secretCanary, ownID}, attr.Value) ||
				strings.Contains(attr.Value, "TokenizeE2ECanary") || strings.Contains(attr.Value, ownID) {
				t.Fatalf("audit tail leaked %q in %+v", attr.Value, entry)
			}
		}
	}
}
