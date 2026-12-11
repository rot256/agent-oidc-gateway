package oracletools

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fetch in provision-latest-oracle-tools.py takes only HTTPS URLs; a
// redirect from one to a plain-HTTP URL must be refused, not followed.
func TestProvisionLatestRefusesPlainHTTPRedirect(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required: %v", err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := repoRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain-http-body"))
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-plain":
			http.Redirect(w, r, plain.URL+"/payload", http.StatusFound)
		case "/to-https":
			http.Redirect(w, r, "/payload", http.StatusFound)
		default:
			_, _ = w.Write([]byte("https-body"))
		}
	}))
	defer secure.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	const program = `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("provision", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
try:
    print("fetched:" + mod.fetch(sys.argv[2]).decode())
except RuntimeError as e:
    print("refused:" + str(e))
`
	run := func(url string) string {
		cmd := exec.Command(python, "-I", "-B", "-c", program, filepath.Join(root, "scripts", "provision-latest-oracle-tools.py"), url)
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caFile, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python fetch %s: %v\n%s", url, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run(secure.URL + "/to-https"); got != "fetched:https-body" {
		t.Fatalf("HTTPS redirect: %q", got)
	}
	if got := run(secure.URL + "/to-plain"); !strings.HasPrefix(got, "refused:refusing redirect to non-HTTPS URL: http://") {
		t.Fatalf("plain-HTTP redirect: %q, want a refusal", got)
	}
}
