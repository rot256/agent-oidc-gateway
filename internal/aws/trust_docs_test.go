package aws_test

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// These tests pin the claims in agent.md about trusting a private gateway CA
// for the pinned Go SDK: AWS_CA_BUNDLE does not apply to the container
// credentials fetch, SSL_CERT_FILE does, and a credential_process that calls
// curl --cacert works.

const trustChildEnv = "AWS_DOCS_TRUST_CHILD"

// TestTrustChild runs in a child process (the Go root pool is read once per process).
func TestTrustChild(t *testing.T) {
	if os.Getenv(trustChildEnv) == "" {
		t.Skip("helper process")
	}
	cfg, err := awsconfig.LoadDefaultConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	creds, err := cfg.Credentials.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("RETRIEVE_FAILED: %v", err)
	}
	t.Logf("RETRIEVED %s", creds.AccessKeyID)
}

func credentialsServer(t *testing.T) (url, caPath string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "gwt_test_token" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"Code":"Success","AccessKeyId":"AKTEST","SecretAccessKey":"secret","Token":"session","Expiration":"2099-01-01T00:00:00Z"}`))
	}))
	t.Cleanup(srv.Close)
	caPath = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, caPath
}

func runTrustChild(t *testing.T, env ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTrustChild$", "-test.v")
	cmd.Env = append([]string{
		trustChildEnv + "=1", "HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"),
		"AWS_EC2_METADATA_DISABLED=true", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_CONFIG_FILE=/dev/null",
	}, env...)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func TestGoSDKContainerCredentialsTrust(t *testing.T) {
	url, ca := credentialsServer(t)
	container := []string{"AWS_CONTAINER_CREDENTIALS_FULL_URI=" + url, "AWS_CONTAINER_AUTHORIZATION_TOKEN=gwt_test_token"}

	if out := runTrustChild(t, append(container, "AWS_CA_BUNDLE="+ca)...); !strings.Contains(out, "unknown authority") {
		t.Errorf("AWS_CA_BUNDLE alone unexpectedly worked or failed differently (docs say it does not apply):\n%s", out)
	}
	if out := runTrustChild(t, container...); !strings.Contains(out, "unknown authority") {
		t.Errorf("an untrusted CA must fail verification:\n%s", out)
	}
	if out := runTrustChild(t, append(container, "SSL_CERT_FILE="+ca)...); !strings.Contains(out, "RETRIEVED AKTEST") {
		t.Errorf("SSL_CERT_FILE should make the fetch trust the CA:\n%s", out)
	}
}

func TestGoSDKCredentialProcessWithCurlCACert(t *testing.T) {
	for _, tool := range []string{"curl", "jq", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	url, ca := credentialsServer(t)
	dir := t.TempDir()
	header := filepath.Join(dir, "aws-header")
	if err := os.WriteFile(header, []byte("Authorization: gwt_test_token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Same script and config as in agent.md, with the placeholders filled.
	script := "#!/bin/bash\nset -euo pipefail\ncurl -fsS --cacert '" + ca + "' -H @" + header + " '" + url + "' \\\n" +
		"  | jq '{Version: 1, AccessKeyId, SecretAccessKey, SessionToken: .Token, Expiration}'\n"
	scriptPath := filepath.Join(dir, "aws-creds.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "aws-config")
	if err := os.WriteFile(cfgPath, []byte("[profile gateway]\ncredential_process = "+scriptPath+"\nregion = us-east-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runTrustChild(t, "AWS_CONFIG_FILE="+cfgPath, "AWS_PROFILE=gateway",
		"AWS_ACCESS_KEY_ID=competing", "AWS_SECRET_ACCESS_KEY=competing") // set below, then check precedence
	// Environment access keys win over a profile: this is why agent.md says to unset them.
	if !strings.Contains(out, "RETRIEVED competing") {
		t.Errorf("environment keys should take precedence over the profile (docs say to unset them):\n%s", out)
	}
	out = runTrustChild(t, "AWS_CONFIG_FILE="+cfgPath, "AWS_PROFILE=gateway")
	if !strings.Contains(out, "RETRIEVED AKTEST") {
		t.Errorf("credential_process with curl --cacert did not yield the gateway credentials:\n%s", out)
	}
}
