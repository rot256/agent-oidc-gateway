//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// TestIntegrationLogs drives the real gw binary against the real gateway:
// gw logs is refused without a gateway:logs grant and names the command to
// add it, prints every agent's entries as one JSON object per line once the
// grant is approved by a person or by an approval-free rule, logs each read,
// and is refused again after gw rm. It also reads the log over HTTP/2 and
// ends transfers mid-stream, which once crashed the gateway.
func TestIntegrationLogs(t *testing.T) {
	gwBin := buildRunGW(t, t.TempDir())
	gatewayBin := buildGatewayBinary(t)
	for _, tc := range []struct {
		name   string
		access string // the gateway:logs access rule; "" means the approvers
	}{
		{name: "approved"},
		{name: "approval-free", access: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testGWLogs(t, gwBin, gatewayBin, tc.access)
		})
	}
}

func testGWLogs(t *testing.T, gwBin, gatewayBin, access string) {
	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	const acl = "idp:ops"
	rule := `["` + acl + `"]`
	if access != "" {
		rule = access
	}
	plain := f.yaml(issuer, "gateway-enrollment", "groups", acl, "", ca, enrolled.Token, "")
	plain = strings.Replace(plain, "credential_groups:\n", "credential_groups:\n  gateway-logs: [\"gateway:logs\"]\n", 1)
	plain = strings.Replace(plain, "access:\n", "access:\n  gateway-logs: "+rule+"\n", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, pki, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	env := runTestEnv(root, f)
	workspace := func(name string) func(args ...string) commandResult {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		run := func(extra []string, args ...string) commandResult {
			t.Helper()
			return runCommand(t, dir, append(slices.Clone(env), extra...), gwBin, args...)
		}
		if got := run([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", name); got.code != 0 || got.err != "" {
			t.Fatalf("gw init %s: %+v", name, got)
		}
		return func(args ...string) commandResult {
			t.Helper()
			return run(nil, args...)
		}
	}
	reader := workspace("reader")
	writer := workspace("writer")

	// The writer leaves its own entries: an approval-free grant.
	if got := writer("add", "token:use=fixture@https://api.example.com"); got.code != 0 || !strings.Contains(got.out, "status: approved") {
		t.Fatalf("writer gw add: %+v", got)
	}

	refused := func(when string) {
		t.Helper()
		got := reader("logs")
		if got.code == 0 || got.out != "" || !strings.Contains(got.err, "grant_missing") ||
			!strings.Contains(got.err, "run: gw add 'gateway:logs'") {
			t.Fatalf("gw logs %s: %+v", when, got)
		}
	}
	refused("without the grant")

	add := reader("add", "gateway:logs")
	if access == "none" {
		if add.code != 0 || !strings.Contains(add.out, "status: approved") {
			t.Fatalf("approval-free gw add gateway:logs: %+v", add)
		}
	} else {
		if add.code != 10 {
			t.Fatalf("gw add gateway:logs: %+v", add)
		}
		refused("while the request is pending")
		link := extractCLIField(t, add.out, "approval_url: ")
		id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
		if got := reader("wait"); got.code != 0 || !strings.Contains(got.out, "gateway:logs") {
			t.Fatalf("gw wait: %+v", got)
		}
	}

	type entry struct {
		Msg         string `json:"msg"`
		Level       string `json:"level"`
		Time        string `json:"time"`
		PrincipalID string `json:"principal_id"`
	}
	read := func() []entry {
		t.Helper()
		got := reader("logs")
		if got.code != 0 || got.err != "" || !strings.HasSuffix(got.out, "\n") {
			t.Fatalf("gw logs: %+v", got)
		}
		var entries []entry
		for _, line := range strings.Split(strings.TrimSuffix(got.out, "\n"), "\n") {
			var e entry
			dec := json.NewDecoder(strings.NewReader(line))
			if err := dec.Decode(&e); err != nil || dec.More() || e.Msg == "" || e.Level == "" || e.Time == "" {
				t.Fatalf("gw logs line is not one JSON entry: %q (%v)", line, err)
			}
			entries = append(entries, e)
		}
		return entries
	}
	entries := read()
	agents := map[string]bool{}
	for _, e := range entries {
		if e.PrincipalID != "" {
			agents[e.PrincipalID] = true
		}
	}
	if len(agents) < 2 {
		t.Fatalf("gw logs shows entries from %d agents, want both reader and writer: %+v", len(agents), entries)
	}
	// Each read is logged; the next read shows it.
	reads := func(entries []entry) map[string]int {
		n := map[string]int{}
		for _, e := range entries {
			if e.Msg == "gateway_logs_read" {
				n[e.PrincipalID]++
			}
		}
		return n
	}
	if n := reads(entries); len(n) != 0 {
		t.Fatalf("the first gw logs already shows reads: %v", n)
	}
	n := reads(read())
	if len(n) != 1 {
		t.Fatalf("a later gw logs shows reads by %v, want the reader's one read", n)
	}
	var readerID string
	for id, count := range n {
		if count != 1 || !agents[id] {
			t.Fatalf("a later gw logs shows reads by %v, want one by the reader", n)
		}
		readerID = id
	}

	readOverHTTP2(t, f, writer)
	n = reads(read())
	if n[readerID] != 2 || len(n) != 2 {
		t.Fatalf("gw logs after the HTTP/2 reads shows reads by %v, want two by the reader and the HTTP/2 reader's", n)
	}

	if got := reader("rm", "gateway:logs"); got.code != 0 || !strings.Contains(got.out, "released_grants: 1") {
		t.Fatalf("gw rm gateway:logs: %+v", got)
	}
	refused("after gw rm")
}

// readOverHTTP2 enrolls a third agent outside gw, gives it gateway:logs and
// reads the log over HTTP/2: in full, then ending the stream early many
// times. The gateway must stay up and keep serving gw.
func readOverHTTP2(t *testing.T, f lifecycle, alive func(args ...string) commandResult) {
	t.Helper()
	_, cert := f.enroll(t, f.agent(t, nil), enrolled.Token)
	client := f.http2Agent(t, cert)

	var sub struct {
		RequestID string `json:"request_id"`
		Status    string `json:"status"`
	}
	resp := f.expectWith(t, client, http.MethodPost, "/gw/v1/requests", `{"pairs":[{"permission":"gateway:logs"}]}`)
	if err := json.Unmarshal(resp, &sub); err != nil {
		t.Fatal(err)
	}
	if sub.Status != "approved" {
		ui := f.pki.httpClient(t, "localhost")
		ui.Jar, _ = cookiejar.New(nil)
		submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/login"), http.StatusOK)
		form := loadForm(t, ui, f.uiOrigin+"/approve/"+sub.RequestID, "/approve/"+sub.RequestID+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm the HTTP/2 reader's grant")
		}
	}

	// Enough authenticated traffic that a logs transfer is still in
	// flight when the client ends it.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.agentOrigin+"/gw/v1/capabilities", nil)
				if resp, err := client.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}
		}()
	}
	wg.Wait()

	get := func() *http.Response {
		t.Helper()
		// The identity has one transfer at a time; one this client just
		// abandoned may still be ending.
		var resp *http.Response
		for deadline := time.Now().Add(10 * time.Second); ; {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.agentOrigin+"/gw/v1/logs", nil)
			var err error
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusTooManyRequests || time.Now().After(deadline) {
				break
			}
			resp.Body.Close()
			time.Sleep(10 * time.Millisecond)
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("logs over HTTP/2 = %s %d: %.300s", resp.Proto, resp.StatusCode, body)
		}
		return resp
	}
	full := get()
	body, err := io.ReadAll(full.Body)
	full.Body.Close()
	if err != nil || int64(len(body)) != full.ContentLength || !bytes.Contains(body, []byte(`"msg":"gateway_logs_read"`)) {
		t.Fatalf("full logs read over HTTP/2: %d of %d bytes, %v", len(body), full.ContentLength, err)
	}
	for i := range 100 {
		resp := get()
		_, _ = io.ReadFull(resp.Body, make([]byte, 1+i*512))
		resp.Body.Close()
	}
	// The gateway is still up and serving.
	time.Sleep(200 * time.Millisecond)
	if got := alive("status"); got.code != 0 {
		t.Fatalf("gw status after HTTP/2 logs reads: %+v", got)
	}
}

// http2Agent is an agent client that speaks HTTP/2 to the gateway.
func (f lifecycle) http2Agent(t *testing.T, cert *tls.Certificate) *http.Client {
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
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}, Timeout: time.Minute}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

// expectWith sends a control request and returns its 200 body.
func (f lifecycle) expectWith(t *testing.T, c *http.Client, method, route, body string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.agentOrigin+route, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s = %d: %s", method, route, resp.StatusCode, raw)
	}
	return raw
}
