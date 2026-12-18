//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/namestore"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	stsfake "github.com/zksecurity/baxter/internal/testfixture/sts"
	"github.com/zksecurity/baxter/internal/tlsutil"
	"golang.org/x/net/html"
)

const lifecyclePassphrase = "e2e-sym-enrollment-passphrase"

type lifecycle struct {
	pki                   *e2ePKI
	uiOrigin, agentOrigin string
	stsOrigin             string
	githubOrigin          string
	githubKey             string
	listeners             *gatewayListeners
}

func newLifecycle(t *testing.T, pki *e2ePKI) lifecycle {
	t.Helper()
	l := &gatewayListeners{status: holdTCPListener(t), agent: holdUDP(t)}
	githubOrigin := ""
	if pki != nil {
		githubOrigin = startLocalGitHubAPI(t, pki)
	}
	return lifecycle{
		pki:          pki,
		uiOrigin:     fmt.Sprintf("https://localhost:%d", l.status.Addr().(*net.TCPAddr).Port),
		agentOrigin:  "https://" + l.agent.LocalAddr().String(),
		githubOrigin: githubOrigin,
		githubKey:    makeSSHKeyPair(t).privPEM,
		listeners:    l,
	}
}

// startLocalGitHubAPI starts a local TLS stub for GitHub API requests that
// answers GET /rate_limit (the startup/reload token scope check) and fails
// the test on any other request, keeping local e2e fixtures from contacting
// api.github.com.
func startLocalGitHubAPI(t *testing.T, pki *e2ePKI) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/rate_limit" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"resources":{}}`)
			return
		}
		t.Errorf("unexpected GitHub API call in local fixture: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leafCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func (f lifecycle) yaml(issuer, clientID, groupsScope, acl, unlock string, ca *config.AgentIdentityConfig, bearer, cutoff string) string {
	extra := ""
	if cutoff != "" {
		extra = fmt.Sprintf("    identities-not-before: %q\n", cutoff)
	}
	stsLine := ""
	if f.stsOrigin != "" {
		stsLine = fmt.Sprintf("  sts-endpoint-url: %q\n", f.stsOrigin)
	}
	githubAPILine := ""
	if f.githubOrigin != "" {
		githubAPILine = fmt.Sprintf("  api-base-url: %q\n", f.githubOrigin)
	}
	if unlock != "" {
		unlock = "# baxter-bootstrap\n" + unlock
	}
	return fmt.Sprintf(`# baxter-bootstrap
instance: enroll-e2e
# baxter-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# baxter-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent: {https-origin: %q}
lifetimes: {idle: 1h}
github:
  token: ghp_enrollment_fixture
%s  ssh-key: %q
  ssh-upstream-addr: "127.0.0.1:1"
  identity: {name: Fixture Owner, email: owner@example.com}
# baxter-bootstrap
idp:
  issuer: %q
  client-id: %q
  groups-claim: groups
  groups-scope: %q
  username-claim: preferred_username
  username-claim-unique: true
credential-groups:
  fixture-access: ["token:use fixture@https://api.example.com"]
  review-access: ["token:use review@https://review.example.com"]
  fixture-aws: ["aws:assume fixture"]
  fixture-raw: ["token:raw raw-fixture"]
aws:
  region: us-east-1
%s  access-key-id: integration-sts-key
  secret-access-key: integration-sts-secret
  templates:
    fixture:
      role-arn: arn:aws:iam::123456789012:role/fixture
      source-ips: ["93.184.216.0/24", "2606:2800:220::/48"]
      source-ip-from-agent: false
      session-policy: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:GetScopedCredentials"],"Resource":"*"}]}'
secrets:
  raw-fixture:
    raw: true
    value: test-only-raw-secret
  fixture:
    value: test-only-upstream-secret
    destinations: ["https://api.example.com"]
    inject: {header: "Authorization: Bearer {}"}
  review:
    value: test-only-review-secret
    destinations: ["https://review.example.com"]
    inject: {header: "Authorization: Bearer {}"}
access:
  "gateway:sessions": [%q]
  "gateway:revoke": [%q]
  fixture-access: none
  fixture-aws: none
  review-access: [%q]
  fixture-raw: {approvers: [%q], max-redemptions: 1}
clients:
  test-agent:
    token-hash: %q
%s`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin, f.agentOrigin,
		githubAPILine, f.githubKey,
		issuer, clientID, groupsScope, stsLine, acl, acl, acl, acl, config.HashClientToken(bearer), extra) + unlock + enrolled.YAML(ca)
}

func (f lifecycle) wait(t *testing.T) {
	t.Helper()
	waitForTLSListener(t, f.pki, strings.TrimPrefix(f.uiOrigin, "https://"), "localhost")
	c := f.agent(t, nil)
	defer c.CloseIdleConnections()
	resp, err := c.Get(f.agentOrigin + "/")
	if err != nil {
		t.Fatalf("agent QUIC endpoint: %v", err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 3 {
		t.Fatalf("agent protocol: %s", resp.Proto)
	}
}

func (f lifecycle) agent(t *testing.T, cert *tls.Certificate) *http.Client {
	t.Helper()
	origin, err := tlsutil.CanonicalizeOrigin(f.agentOrigin)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := tlsutil.LoadPinnedServerCerts(f.pki.leafCertFn)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tlsutil.PinnedGatewayTLSConfig(origin, pins, tlsutil.PinnedTLSOptions{ClientCert: cert})
	if err != nil {
		t.Fatal(err)
	}
	if cert != nil {
		// Force presentation even after issuer retirement, to test TLS rejection.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	}
	client := &http.Client{Transport: &http3.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func (f lifecycle) post(t *testing.T, c *http.Client, route, bearer string, body any) (*http.Response, []byte, error) {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.agentOrigin+route, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw, nil
}

func (f lifecycle) expect(t *testing.T, c *http.Client, route, bearer string, body any, status int, out any) *http.Response {
	t.Helper()
	resp, wire, err := f.post(t, c, route, bearer, body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s received status %d and cache policy %q, wanted %d and no-store", route, resp.StatusCode, resp.Header.Get("Cache-Control"), status)
	}
	if out != nil {
		if err := json.Unmarshal(wire, out); err != nil {
			t.Fatal(err)
		}
	}
	return resp
}

func (f lifecycle) enroll(t *testing.T, bootstrap *http.Client, bearer string) (enrollproto.EnrollResponse, *tls.Certificate) {
	t.Helper()
	key, csr := enrolled.CSR(t)
	var issued enrollproto.EnrollResponse
	resp := f.expect(t, bootstrap, enroll.RouteEnroll, bearer, enrollproto.EnrollRequest{Origin: f.agentOrigin, CSR: csr}, http.StatusOK, &issued)
	if resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 || resp.TLS.DidResume {
		t.Fatal("unexpected enrollment TLS profile")
	}
	leaf := enrolled.Certificate(t, issued.Certificate)
	return issued, &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

func TestIntegration(t *testing.T) {
	pki := newE2EPKI(t, t.TempDir())
	stsCalls := make(chan stsfake.Call, 16)
	sts := stsfake.NewTLSServer(t, pki.leafCert, time.Now, func(_ *http.Request, call stsfake.Call) bool {
		select {
		case stsCalls <- call:
			return true
		default:
			t.Error("unexpected extra STS calls")
			return false
		}
	})
	f := newLifecycle(t, pki)
	f.stsOrigin = sts.URL
	issuer := integrationIssuer(t, pki)
	bin := buildGatewayBinary(t, "-race")
	ca := enrolled.Namespace(t, time.Now())
	ca.CertLifetime = config.Duration(48 * time.Hour)
	ca.MaxIdentityAge = config.Duration(24 * time.Hour)
	token := enrolled.Token
	symRecipient := testSymRecipient
	plain := func(identity *config.AgentIdentityConfig, bearer, cutoff string) string {
		return f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "unlock: [\"idp:ops\"]\n", identity, bearer, cutoff)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "baxter.yaml")
	write := func(source string) {
		t.Helper()
		if _, err := config.ParseStrict([]byte(source)); err != nil {
			t.Fatal(err)
		}
		encrypted := encryptSOPSConfig(t, []byte(source), []string{symRecipient}, map[string]string{symRecipient: lifecyclePassphrase})
		tmp := path + ".next"
		enrolled.WritePrivateFile(t, tmp, encrypted)
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	write(plain(ca, token, ""))
	proc := startGatewayProcess(t, bin, f, path, []string{symRecipient}, "")
	f.wait(t)
	bootstrap := f.agent(t, nil)
	check := enrollproto.CheckRequest{Origin: f.agentOrigin}
	f.expect(t, bootstrap, enroll.RouteEnrollCheck, token, check, http.StatusServiceUnavailable, nil)
	// Renewal needs a client certificate; without one the locked Baxter
	// answers 401, and 503 locked only to authenticated agents.
	f.expect(t, bootstrap, enroll.RouteRenew, "", enrollproto.RenewRequest{}, http.StatusUnauthorized, nil)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/unlock", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)
	unlock := loadForm(t, ui, f.uiOrigin+"/unlock", "/unlock")
	unlock.Fields.Set("passphrase", "wrong-passphrase")
	submitForm(t, ui, f.uiOrigin, unlock, http.StatusForbidden)
	f.expect(t, bootstrap, enroll.RouteEnrollCheck, token, check, http.StatusServiceUnavailable, nil)
	unlock = loadForm(t, ui, f.uiOrigin+"/unlock", "/unlock")
	unlock.Fields.Set("passphrase", lifecyclePassphrase)
	submitForm(t, ui, f.uiOrigin, unlock, http.StatusOK)
	runUnauthenticatedProbes(t, f, token, []string{token, lifecyclePassphrase, "BEGIN PRIVATE KEY"})

	var checked enrollproto.CheckResponse
	f.expect(t, bootstrap, enroll.RouteEnrollCheck, token, check, http.StatusOK, &checked)
	f.expect(t, bootstrap, enroll.RouteEnrollCheck, token, enrollproto.CheckRequest{Origin: "https://other.example"}, http.StatusBadRequest, nil)
	f.expect(t, bootstrap, enroll.RouteRenew, token, enrollproto.RenewRequest{}, http.StatusUnauthorized, nil)
	for _, route := range []string{"/mcp", "/aws/creds/example"} {
		f.expect(t, bootstrap, route, token, struct{}{}, http.StatusNotFound, nil)
	}
	for _, route := range []string{"/fwd/https/example.com", "/hcloud/example/v1/servers", "/hetzner/example/v1/storage_boxes", "/gw/v1/bearers"} {
		f.expect(t, bootstrap, route, token, struct{}{}, http.StatusUnauthorized, nil)
	}

	f.expect(t, bootstrap, "/gw/v1/requests", token, struct{}{}, http.StatusUnauthorized, nil)
	initial, cert := f.enroll(t, bootstrap, token)
	if initial.Name == "" || initial.IssuerSPKI != checked.IssuerSPKI || initial.Client != checked.Client {
		t.Fatal("bootstrap check allocated a name or differed from enrollment")
	}
	authenticated := f.agent(t, cert)
	capabilities := func(client *http.Client, status int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.agentOrigin+"/gw/v1/capabilities", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("capabilities returned %d and %v: %s", resp.StatusCode, err, body)
		}
		return body
	}
	var caps struct {
		PrincipalID         string            `json:"principal_id"`
		NotAfter            string            `json:"not_after"`
		EnrollmentExpiresAt string            `json:"enrollment_expires_at"`
		LiveGrants          []json.RawMessage `json:"live_grants"`
	}
	if err := json.Unmarshal(capabilities(authenticated, http.StatusOK), &caps); err != nil ||
		caps.PrincipalID != initial.PrincipalID || caps.NotAfter != initial.NotAfter ||
		caps.EnrollmentExpiresAt != initial.EnrollmentExpiresAt || len(caps.LiveGrants) != 0 {
		t.Fatalf("initial capabilities: %+v, %v", caps, err)
	}
	pair := map[string]string{"permission": "token:use", "target": "fixture@https://api.example.com"}
	// A lifetime asks for a grant, which the approval-free rule gives at once.
	batch := map[string]any{"pairs": []map[string]string{pair, {"permission": "not:a-permission"}}, "defaults": map[string]string{"lifetime": "default"}}
	f.expect(t, authenticated, "/gw/v1/requests", "", batch, http.StatusBadRequest, nil)
	if err := json.Unmarshal(capabilities(authenticated, http.StatusOK), &caps); err != nil || len(caps.LiveGrants) != 0 {
		t.Fatalf("rejected batch changed live grants: %+v, %v", caps, err)
	}
	batch["pairs"] = []map[string]string{pair}
	var granted struct {
		RequestID string `json:"request_id"`
		Pairs     []struct {
			Outcome string `json:"outcome"`
			GrantID string `json:"grant_id"`
		} `json:"pairs"`
	}
	f.expect(t, authenticated, "/gw/v1/requests", "", batch, http.StatusOK, &granted)
	if granted.RequestID == "" || len(granted.Pairs) != 1 || granted.Pairs[0].Outcome != "new" || granted.Pairs[0].GrantID == "" {
		t.Fatalf("unexpected automatic grant: %+v", granted)
	}
	awsCreds := assertIntegrationAWS(t, f, ui, bootstrap, authenticated, stsCalls)
	exerciseRawApproval(t, f, ui, bootstrap, authenticated)
	f.expect(t, authenticated, enroll.RouteEnrollCheck, token, check, http.StatusBadRequest, nil)
	var renewed enrollproto.RenewResponse
	f.expect(t, authenticated, enroll.RouteRenew, "", enrollproto.RenewRequest{}, http.StatusOK, &renewed)
	if renewed.Renewed || renewed.PrincipalID != initial.PrincipalID || renewed.EnrollmentExpiresAt != initial.EnrollmentExpiresAt {
		t.Fatal("renewal at the enrollment ceiling changed the identity")
	}
	// The separate UI listener must never request the enrollment certificate.
	uiTLS := tlsutil.GatewayClientConfig("localhost", pki.certPool(t))
	uiTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return nil, fmt.Errorf("UI requested an enrollment certificate")
	}
	uiConn, err := tls.Dial("tcp", strings.TrimPrefix(f.uiOrigin, "https://"), uiTLS)
	if err != nil {
		t.Fatal(err)
	}
	_ = uiConn.Close()

	const replacementBearer = "gwc_test_rotated_enrollment_0123456789________A"
	write(plain(ca, replacementBearer, ""))
	if err := proc.signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForCheck(t, f, bootstrap, replacementBearer, checked.IssuerSPKI)
	f.expect(t, bootstrap, enroll.RouteEnrollCheck, token, check, http.StatusUnauthorized, nil)
	f.expect(t, authenticated, enroll.RouteRenew, "", enrollproto.RenewRequest{}, http.StatusOK, nil)
	grantID := granted.Pairs[0].GrantID
	batch["defaults"] = map[string]string{"lifetime": "30m"}
	held := granted
	held.Pairs = nil
	f.expect(t, authenticated, "/gw/v1/requests", "", batch, http.StatusOK, &held)
	if len(held.Pairs) != 1 || held.Pairs[0].Outcome != "held" || held.Pairs[0].GrantID != grantID {
		t.Fatalf("bootstrap rotation affected the live grant: %+v", held)
	}
	var released struct {
		ReleasedGrantIDs []string `json:"released_grant_ids"`
	}
	f.expect(t, authenticated, "/gw/v1/release", "", map[string]any{"pairs": []map[string]string{pair}}, http.StatusOK, &released)
	if len(released.ReleasedGrantIDs) != 1 || released.ReleasedGrantIDs[0] != held.Pairs[0].GrantID {
		t.Fatalf("release did not report the granted pair: %+v", released)
	}
	exerciseApproval(t, f, ui, authenticated, initial)
	// Publish a larger ceiling with a distinct bearer as a reload observation.
	// The certificate remains authenticated and renewal issues a distinct leaf.
	const finalBearer = "gwc_test_renewal_enrollment_0123456789________A"
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	write(plain(ca, finalBearer, ""))
	if err := proc.signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForCheck(t, f, bootstrap, finalBearer, checked.IssuerSPKI)
	nextKey, csr := enrolled.CSR(t)
	f.expect(t, authenticated, enroll.RouteRenew, "", enrollproto.RenewRequest{CSR: csr}, http.StatusOK, &renewed)
	if !renewed.Renewed || renewed.PrincipalID != initial.PrincipalID || renewed.Name != initial.Name {
		t.Fatal("renewal changed enrollment")
	}
	f.expect(t, authenticated, enroll.RouteRenew, "", enrollproto.RenewRequest{}, http.StatusTooManyRequests, nil)
	leaf := enrolled.Certificate(t, renewed.Certificate)
	if leaf.SerialNumber.Cmp(cert.Leaf.SerialNumber) == 0 || !leaf.NotAfter.After(cert.Leaf.NotAfter) {
		t.Fatal("renewal did not issue a distinct leaf with a later expiry")
	}
	currentCert := &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: nextKey, Leaf: leaf}
	old := authenticated
	authenticated = f.agent(t, currentCert)
	capabilities(authenticated, http.StatusOK)
	capabilities(old, http.StatusUnauthorized)
	if _, _, err := f.post(t, f.agent(t, cert), enroll.RouteRenew, "", enrollproto.RenewRequest{}); err == nil {
		t.Fatal("retired key completed a new handshake")
	}

	write(plain(ca, finalBearer, initial.EnrolledAt))
	if err := proc.signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForRenewStatus(t, f, authenticated, http.StatusForbidden)

	rotated, err := agentCAWithNewKey(t, ca)
	if err != nil {
		t.Fatal(err)
	}
	write(plain(rotated, finalBearer, initial.EnrolledAt))
	if err := proc.signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForCheck(t, f, bootstrap, finalBearer, rotated.SPKIDigest())
	stale := f.agent(t, currentCert)
	if _, _, err := f.post(t, stale, enroll.RouteRenew, "", enrollproto.RenewRequest{}); err == nil {
		t.Fatal("fresh TLS connection accepted a retired issuer")
	}
	replacement, _ := f.enroll(t, bootstrap, finalBearer)
	if replacement.Name == initial.Name || replacement.PrincipalID == initial.PrincipalID {
		t.Fatal("issuer retirement reused enrollment authority")
	}
	for _, secret := range []string{token, replacementBearer, finalBearer, lifecyclePassphrase, "BEGIN PRIVATE KEY", awsCreds.AccessKeyID, awsCreds.SecretAccessKey.Reveal(), awsCreds.Token.Reveal(), "test-only-raw-secret"} {
		if strings.Contains(proc.logs.String(), secret) {
			t.Fatal("Baxter log exposed a credential")
		}
	}
	proc.stop()
	verifyNamespaceRecovery(t, bin, ca.NameStateDir)
	restarted := startGatewayProcess(t, bin, f, path, []string{symRecipient}, "")
	defer restarted.stop()
	f.wait(t)
	ui = pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login = loadForm(t, ui, f.uiOrigin+"/unlock", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)
	unlock = loadForm(t, ui, f.uiOrigin+"/unlock", "/unlock")
	unlock.Fields.Set("passphrase", lifecyclePassphrase)
	submitForm(t, ui, f.uiOrigin, unlock, http.StatusOK)
	afterRecovery, _ := f.enroll(t, f.agent(t, nil), finalBearer)
	if afterRecovery.Name == initial.Name || afterRecovery.Name == replacement.Name {
		t.Fatal("restart after namespace recovery reissued an allocated name")
	}
	restarted.stop()

	t.Run("typed GitHub operations", func(t *testing.T) {
		runIntegrationGitHub(t, bin, pki, issuer)
	})
	t.Run("SSH git sign and box", func(t *testing.T) {
		runIntegrationSSHGitSignBox(t, bin, pki, issuer)
	})
	t.Run("Baxter ports held before start", func(t *testing.T) {
		runIntegrationGatewayPortsHeld(t, bin, pki, issuer)
	})
}

func exerciseRawApproval(t *testing.T, f lifecycle, ui, bootstrap, agent *http.Client) {
	t.Helper()
	const route = "/gw/v1/raw/redeem"
	const fixtureValue = "test-only-raw-secret"
	in := json.RawMessage(`{"items":[{"secret":"raw-fixture","max_value_bytes":128},{"secret":"raw-fixture","max_value_bytes":128}],"available_value_bytes":256}`)
	f.expect(t, bootstrap, route, enrolled.Token, in, http.StatusUnauthorized, nil)
	f.expect(t, agent, route, "", in, http.StatusForbidden, nil)
	var request struct {
		ID     string `json:"request_id"`
		Status string `json:"status"`
	}
	batch := json.RawMessage(`{"pairs":[{"permission":"token:raw","target":"raw-fixture","max_redemptions":1}]}`)
	f.expect(t, agent, "/gw/v1/requests", "", batch, http.StatusOK, &request)
	if request.ID == "" || request.Status != "pending" {
		t.Fatal("raw grant did not require human approval")
	}
	path := "/approve/" + request.ID
	form := loadForm(t, ui, f.uiOrigin+path, path+"/continue")
	approved := submitForm(t, ui, f.uiOrigin, form, http.StatusOK)
	if !strings.Contains(approved, "Access Approved") ||
		!strings.Contains(approved, "its process receives the secret value") ||
		!strings.Contains(approved, "Redemption Limit 1") || strings.Contains(approved, fixtureValue) {
		t.Fatal("approval page did not safely describe raw delivery and the budget")
	}
	var out struct {
		Results []struct {
			Index int    `json:"index"`
			Value string `json:"value"`
		} `json:"results"`
	}
	f.expect(t, agent, route, "", in, http.StatusOK, &out)
	if len(out.Results) != 2 || out.Results[0].Index != 0 || out.Results[1].Index != 1 ||
		out.Results[0].Value != fixtureValue || out.Results[1].Value != fixtureValue {
		t.Fatal("mTLS redemption did not return both indexed aliases")
	}
	f.expect(t, agent, route, "", in, http.StatusForbidden, nil)
}

func assertIntegrationAWS(t *testing.T, f lifecycle, ui, bootstrap, agent *http.Client, calls <-chan stsfake.Call) aws.Credentials {
	t.Helper()
	const route = "/gw/v1/aws/credentials"
	const target = "fixture@arn:aws:s3:::fixture/object"
	in := map[string]string{"target": target}
	f.expect(t, bootstrap, route, enrolled.Token, in, http.StatusUnauthorized, nil)
	// fixture-aws is approval-free: standing access vends without a grant.
	var standing aws.Credentials
	f.expect(t, agent, route, "", in, http.StatusOK, &standing)
	if want := stsfake.VendCredentials(1, "scoped"); standing.AccessKeyID != want.AccessKeyID {
		t.Fatal("standing AWS access returned the wrong credentials")
	}
	for range 3 {
		select {
		case <-calls:
		default:
			t.Fatal("missing STS call for standing AWS access")
		}
	}
	batch := map[string]any{"pairs": []map[string]any{
		{"permission": "aws:assume", "target": target, "lifetime": "2m", "refresh": false},
	}}
	var granted struct {
		Pairs []struct {
			ID        string    `json:"grant_id"`
			ExpiresAt time.Time `json:"expires_at"`
		}
	}
	f.expect(t, agent, "/gw/v1/requests", "", batch, http.StatusOK, &granted)
	var out aws.Credentials
	f.expect(t, agent, route, "", in, http.StatusOK, &out)
	want := stsfake.VendCredentials(2, "scoped")
	if len(granted.Pairs) != 1 || out.AccessKeyID != want.AccessKeyID || out.SecretAccessKey.Reveal() != want.SecretAccessKey ||
		out.Token.Reveal() != want.SessionToken || out.Expiration.After(granted.Pairs[0].ExpiresAt.Truncate(time.Second)) {
		t.Fatal("mTLS vend returned the wrong credential stage or expiry")
	}
	nextCall := func() stsfake.Call {
		t.Helper()
		select {
		case call := <-calls:
			return call
		default:
			t.Fatal("missing STS call")
			return stsfake.Call{}
		}
	}
	assume, scopeTemplate, scopeGrant := nextCall(), nextCall(), nextCall()
	if !assume.SignedBy("integration-sts-key", "") || assume.Form.Get("Action") != "AssumeRole" ||
		assume.Form.Get("Policy") != scopeTemplate.Form.Get("Policy") || scopeTemplate.Form.Get("Action") != "GetScopedCredentials" ||
		scopeGrant.Form.Get("Action") != "GetScopedCredentials" {
		t.Fatal("unexpected STS chain")
	}
	duration, err := strconv.Atoi(scopeGrant.Form.Get("DurationSeconds"))
	if err != nil || duration < 1 || duration >= 120 || assume.Form.Get("DurationSeconds") != "900" {
		t.Fatalf("unexpected final STS duration %d (%v) for two-minute grant", duration, err)
	}
	policy := scopeGrant.Form.Get("Policy")
	for _, part := range []string{
		`"NotResource":"arn:aws:s3:::fixture/object"`,
		`"Effect":"Deny","Action":"sts:*"`,
		`"NotIpAddress":{"aws:SourceIp":["93.184.216.0/24","2606:2800:220::/48"]}`,
		`"DateGreaterThanEquals":{"aws:CurrentTime":["` + granted.Pairs[0].ExpiresAt.UTC().Format(time.RFC3339) + `"]}`,
	} {
		if !strings.Contains(policy, part) {
			t.Errorf("missing from final STS policy: %s", part)
		}
	}
	// The active grant page should describe the same exact target and IP
	// ranges the final STS policy enforces.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.uiOrigin+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ui.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("active agents returned %d: %v", resp.StatusCode, err)
	}
	for _, term := range []string{"AWS:Assume", target, "Allowed IPs <code>93.184.216.0/24, 2606:2800:220::/48</code>"} {
		if !bytes.Contains(page, []byte(term)) {
			t.Errorf("active AWS grant is missing %q", term)
		}
	}
	for _, secret := range []string{out.AccessKeyID, out.SecretAccessKey.Reveal(), out.Token.Reveal()} {
		if bytes.Contains(page, []byte(secret)) {
			t.Fatal("active grant page exposed vended AWS credentials")
		}
	}
	f.expect(t, agent, "/gw/v1/release", "", map[string][]string{"grant_ids": {granted.Pairs[0].ID}}, http.StatusOK, nil)
	// Standing access still covers the target, with its cached credentials.
	var after aws.Credentials
	f.expect(t, agent, route, "", in, http.StatusOK, &after)
	if after.AccessKeyID != standing.AccessKeyID {
		t.Fatal("standing AWS access after release returned other credentials")
	}
	select {
	case <-calls:
		t.Fatal("released grant or cached standing access called STS")
	default:
	}
	return out
}

func verifyNamespaceRecovery(t *testing.T, bin, dir string) {
	t.Helper()
	report, err := namestore.Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, namestore.FencedFilename)
	enrolled.WritePrivateFile(t, marker, []byte("dirty\n"))
	base := []string{"recover-namespace", "--dir", dir, "--expect-namespace-id", report.NamespaceID,
		"--expect-sha256", report.SHA256, "--expect-revision"}
	_, wrongErr := exec.CommandContext(t.Context(), bin, append(base, strconv.FormatUint(report.Revision+1, 10))...).CombinedOutput()
	if wrongErr == nil {
		t.Fatal("recovery accepted a mismatched checkpoint")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("mismatched recovery changed the fence marker: %v", err)
	}
	out, err := exec.CommandContext(t.Context(), bin, append(base, strconv.FormatUint(report.Revision, 10))...).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "fenced: false") {
		t.Fatalf("recovery rejected the matching checkpoint: %v, %s", err, out)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("matching recovery left a fence marker: %v", err)
	}

}

func waitForCheck(t *testing.T, f lifecycle, client *http.Client, bearer, issuer string) {
	t.Helper()
	var lastErr error
	var lastStatus int
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		resp, body, err := f.post(t, client, enroll.RouteEnrollCheck, bearer, enrollproto.CheckRequest{Origin: f.agentOrigin})
		lastErr = err
		if err != nil {
			continue
		}
		lastStatus = resp.StatusCode
		var out enrollproto.CheckResponse
		if resp.StatusCode == http.StatusOK && json.Unmarshal(body, &out) == nil && out.IssuerSPKI == issuer {
			return
		}
	}
	t.Fatalf("updated issuer did not become visible (last HTTP status %d, transport error %v)", lastStatus, lastErr)
}

func waitForRenewStatus(t *testing.T, f lifecycle, client *http.Client, want int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		resp, _, err := f.post(t, client, enroll.RouteRenew, "", enrollproto.RenewRequest{})
		if err == nil && resp.StatusCode == want {
			reused := false
			traced := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
			})
			request, err := http.NewRequestWithContext(traced, http.MethodPost, f.agentOrigin+enroll.RouteRenew, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			check, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			check.Body.Close()
			if !reused || check.StatusCode != want {
				t.Fatalf("reused connection received status %d, reused=%v", check.StatusCode, reused)
			}
			return
		}
	}
	t.Fatalf("renewal did not return %d after cutoff", want)
}

func agentCAWithNewKey(t *testing.T, previous *config.AgentIdentityConfig) (*config.AgentIdentityConfig, error) {
	t.Helper()
	rotated := enrolled.Namespace(t, time.Now())
	rotated.NameStateDir, rotated.NamespaceID = previous.NameStateDir, previous.NamespaceID
	rotated.MaxIdentityAge = previous.MaxIdentityAge
	return rotated, rotated.Validate()
}

type uiForm struct {
	Action string
	Fields url.Values
}

func loadForm(t *testing.T, client *http.Client, endpoint, action string) uiForm {
	t.Helper()
	response, err := client.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	doc, err := html.Parse(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	attr := func(node *html.Node, key string) string {
		for _, attribute := range node.Attr {
			if attribute.Key == key {
				return attribute.Val
			}
		}
		return ""
	}
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode || node.Data != "form" || attr(node, "action") != action {
			continue
		}
		form := uiForm{Action: action, Fields: make(url.Values)}
		for field := range node.Descendants() {
			if field.Type == html.ElementNode && field.Data == "input" && attr(field, "type") == "hidden" {
				form.Fields.Set(attr(field, "name"), attr(field, "value"))
			}
		}
		return form
	}
	t.Fatalf("missing %s form at %s (status %d)", action, endpoint, response.StatusCode)
	return uiForm{}
}

func revokeIdentity(t *testing.T, ui *http.Client, origin, principalID string) string {
	t.Helper()
	// The agent tree offers deletion, which also ends the enrollment.
	// Exercise access-only revocation with the signed-in session's CSRF token.
	csrf := loadForm(t, ui, origin, "/logout").Fields.Get("csrf_token")
	return submitForm(t, ui, origin, uiForm{Action: "/revoke/identity", Fields: url.Values{
		"csrf_token":   {csrf},
		"principal_id": {principalID},
	}}, http.StatusOK)
}

func exerciseApproval(t *testing.T, f lifecycle, ui, agent *http.Client, identity enrollproto.EnrollResponse) {
	t.Helper()
	batch := map[string]any{
		"pairs": []map[string]any{{
			"permission": "token:use", "target": "review@https://review.example.com",
			"lifetime": "1h", "refresh": false,
		}},
	}
	var result struct {
		ID     string `json:"request_id"`
		URL    string `json:"approval_url"`
		Status string `json:"status"`
	}
	start := func() string {
		t.Helper()
		f.expect(t, agent, "/gw/v1/requests", "", batch, http.StatusOK, &result)
		path := "/approve/" + result.ID
		if result.ID == "" || result.URL != f.uiOrigin+path || result.Status != "pending" {
			t.Fatalf("unexpected approval response: %+v", result)
		}
		return path
	}
	checkPage := func(body string, terms ...string) {
		t.Helper()
		for _, term := range terms {
			if !strings.Contains(body, term) {
				t.Fatalf("browser page is missing %q", term)
			}
		}
	}

	path := start()
	decline := loadForm(t, ui, result.URL, path+"/decline")
	checkPage(submitForm(t, ui, f.uiOrigin, decline, http.StatusOK), "Request Declined", "No grants were created")

	path = start()
	delReq, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, f.agentOrigin+"/gw/v1/requests", nil)
	if err != nil {
		t.Fatal(err)
	}
	delResp, err := agent.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /gw/v1/requests returned %d", delResp.StatusCode)
	}
	resp, err := ui.Get(f.uiOrigin + path)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("canceled review returned %d: %v", resp.StatusCode, err)
	}
	checkPage(string(body), "Request Canceled", identity.Name)

	path = start()
	previous := loadForm(t, ui, result.URL, path+"/continue")
	checkPage(revokeIdentity(t, ui, f.uiOrigin, identity.PrincipalID), "Active Agents", ">0 agents<")
	checkPage(submitForm(t, ui, f.uiOrigin, previous, http.StatusNotFound), "This access request was not found")

	path = start()
	approve := loadForm(t, ui, result.URL, path+"/continue")
	approve.Fields.Set("approval_terms", "stale")
	bodyText := submitForm(t, ui, f.uiOrigin, approve, http.StatusConflict)
	checkPage(bodyText, "Approval terms changed", identity.Name,
		"review@https://review.example.com", "1h Fixed", ">Approve</button>")
	if spki := agentpki.SPKIDigest(enrolled.Certificate(t, identity.Certificate).RawSubjectPublicKeyInfo); strings.Contains(bodyText, spki) {
		t.Fatalf("approval page unexpectedly leaked fingerprint %q", spki)
	}
	approve = loadForm(t, ui, result.URL, path+"/continue")
	checkPage(submitForm(t, ui, f.uiOrigin, approve, http.StatusOK), "Access Approved", identity.Name)
	checkPage(revokeIdentity(t, ui, f.uiOrigin, identity.PrincipalID), "Active Agents", ">0 agents<")
	resp, err = agent.Get(f.agentOrigin + "/gw/v1/capabilities")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var caps struct {
		Name       string            `json:"name"`
		LiveGrants []json.RawMessage `json:"live_grants"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&caps); err != nil ||
		resp.StatusCode != http.StatusOK || caps.Name != identity.Name || len(caps.LiveGrants) != 0 {
		t.Fatalf("revoke changed the enrollment or left live grants: status %d, %+v, %v", resp.StatusCode, caps, err)
	}
}

func submitForm(t *testing.T, client *http.Client, origin string, form uiForm, want int) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+form.Action, strings.NewReader(form.Fields.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != want {
		t.Fatalf("UI form %s returned %d, want %d: %s", form.Action, resp.StatusCode, want, string(raw))
	}
	return string(raw)
}

func integrationIssuer(t *testing.T, pki *e2ePKI) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "issuer-key"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var nonce string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks",
				"code_challenge_methods_supported": []string{"S256"},
			})
		case "/authorize":
			q := r.URL.Query()
			mu.Lock()
			nonce = q.Get("nonce")
			mu.Unlock()
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {"owner"}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "issuer-key", Algorithm: "ES256", Use: "sig"}}})
		case "/token":
			mu.Lock()
			n := nonce
			mu.Unlock()
			now := time.Now()
			idToken, err := jwt.Signed(signer).Claims(map[string]any{
				"iss": issuer, "aud": "gateway-enrollment", "sub": "owner",
				"preferred_username": "owner", "groups": []string{"ops"}, "nonce": n,
				"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
			}).Serialize()
			if err != nil {
				http.Error(w, "signing failed", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "access_token": "owner-access", "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leafCert}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL
}
