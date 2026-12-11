//go:build e2e

package e2e_test

import (
	"net"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// runIntegrationGatewayPortsHeld reproduces the CI flake where another process
// bound a gateway port after the test picked it but before the gateway
// started, so the gateway failed with "listen status page failed". Here the
// other process deterministically tries to take both ports first; the gateway
// must still come up on them.
func runIntegrationGatewayPortsHeld(t *testing.T, bin string, pki *e2ePKI, issuer string) {
	t.Helper()
	f := newLifecycle(t, pki)
	for _, origin := range []string{f.uiOrigin, f.agentOrigin} {
		u, err := url.Parse(origin)
		if err != nil {
			t.Fatal(err)
		}
		addr := net.JoinHostPort("127.0.0.1", u.Port())
		squatter, err := net.Listen("tcp", addr)
		if err == nil {
			t.Cleanup(func() { _ = squatter.Close() })
			t.Errorf("another process bound the gateway address %s before the gateway started", addr)
		}
	}

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "unlock: [\"idp:ops\"]\n", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	enrolled.WritePrivateFile(t, path, encryptSOPSConfig(t, []byte(plain), []string{testSymRecipient}, map[string]string{testSymRecipient: lifecyclePassphrase}))
	proc := startGatewayProcess(t, bin, f, path, []string{testSymRecipient}, "")
	defer proc.stop()
	f.wait(t)
}
