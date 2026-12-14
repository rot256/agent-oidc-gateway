//go:build e2e

package e2e_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestLocalE2EZeroExternalConnections runs the default local e2e lifecycle
// fixture behind a loopback proxy that refuses and records every outbound
// request (including CONNECT tunnels). Local e2e fixtures must point GitHub
// at local endpoints so startup and token scope checks make zero external
// connections.
func TestLocalE2EZeroExternalConnections(t *testing.T) {
	var (
		mu       sync.Mutex
		attempts []string
	)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts = append(attempts, r.Method+" "+r.Host+" "+r.URL.String())
		mu.Unlock()
		http.Error(w, "external connection refused in local e2e", http.StatusServiceUnavailable)
	}))
	defer proxy.Close()

	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "127.0.0.1,localhost,::1")

	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gatewayBin := buildGatewayBinary(t)

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()
	cfgPath := filepath.Join(root, "bastion.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))

	proc := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(proc.logs.String(), `"msg":"github_token_scopes`); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("Bastion logged no token scope check:\n%s", proc.logs.String())
		}
	}

	mu.Lock()
	got := append([]string(nil), attempts...)
	mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("local e2e fixture attempted %d external connection(s): %v\nlogs:\n%s", len(got), got, proc.logs.String())
	}
	if !strings.Contains(proc.logs.String(), `"msg":"github_token_scopes"`) {
		t.Fatalf("expected clean local github_token_scopes check, got:\n%s", proc.logs.String())
	}
}
