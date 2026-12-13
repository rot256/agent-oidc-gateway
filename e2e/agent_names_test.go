//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestE2EGatewayChosenNamesAndAutoEnroll(t *testing.T) {
	root := t.TempDir()
	gwBin := buildRunGW(t, root)
	bin := buildGatewayBinary(t)
	pki := newE2EPKI(t, root)
	issuer := integrationIssuer(t, pki)

	f := newLifecycle(t, pki)
	ca := enrolled.Namespace(t, time.Now())
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))

	const token = enrolled.Token
	plain := f.yaml(issuer, "gateway", "groups", "idp:ops", "", ca, token, "")
	cfgPath := filepath.Join(root, "gateway.yaml")
	recipient := identity.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))

	startProc := func() *gatewayProc {
		t.Helper()
		proc := startGatewayProcess(t, bin, f, cfgPath, []string{recipient}, keyPath)
		f.wait(t)
		return proc
	}

	proc := startProc()

	baseEnv := append(runTestEnv(root, f), "GW_CLIENT_TOKEN="+token)
	mkWork := func(name string) string {
		t.Helper()
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	initName := func(out string) string {
		t.Helper()
		for line := range strings.SplitSeq(out, "\n") {
			if name, ok := strings.CutPrefix(line, "name: "); ok {
				return strings.TrimSpace(name)
			}
		}
		t.Fatalf("gw init output names no agent: %q", out)
		return ""
	}
	unsuffixed := func(name string) {
		t.Helper()
		if slug, seq, err := agentpki.ValidateName(name); err != nil || slug != name || seq != 0 || !strings.Contains(name, "-") {
			t.Fatalf("name %q is not a gateway-chosen adjective-noun name", name)
		}
	}
	readCaps := func(dir string) gwclient.CapabilitiesResponse {
		t.Helper()
		res := runCommand(t, dir, runTestEnv(root, f), gwBin, "caps", "--full", "--json")
		if res.code != 0 {
			t.Fatalf("gw caps in %s: code=%d err=%q", dir, res.code, res.err)
		}
		var caps gwclient.CapabilitiesResponse
		if err := json.Unmarshal([]byte(res.out), &caps); err != nil {
			t.Fatalf("decode caps: %v", err)
		}
		return caps
	}

	// 1. The enroll API takes no name: a request proposing one is refused
	//    like any other unknown field.
	bootstrap := f.agent(t, nil)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := agentpki.CreateCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	var errEnv struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	f.expect(t, bootstrap, enroll.RouteEnroll, token, map[string]string{
		"origin": f.agentOrigin,
		"slug":   "topic",
		"csr":    string(csr),
	}, http.StatusBadRequest, &errEnv)
	if errEnv.Error.Code != "invalid_json" {
		t.Fatalf("enroll with a slug = %q (%q), want invalid_json", errEnv.Error.Code, errEnv.Error.Message)
	}

	// 1b. Old gw (v0.2.3) is rejected with HTTP 426 before reserving a name.
	oldBody, err := json.Marshal(enrollproto.EnrollRequest{
		Origin: f.agentOrigin,
		CSR:    string(csr),
	})
	if err != nil {
		t.Fatal(err)
	}
	oldReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.agentOrigin+enroll.RouteEnroll, bytes.NewReader(oldBody))
	if err != nil {
		t.Fatal(err)
	}
	oldReq.Header.Set("Authorization", "Bearer "+token)
	oldReq.Header.Set("Content-Type", "application/json")
	oldReq.Header.Set("User-Agent", "gw/v0.2.3")
	oldResp, err := bootstrap.Do(oldReq)
	if err != nil {
		t.Fatalf("old gw enroll request: %v", err)
	}
	oldRaw, _ := io.ReadAll(oldResp.Body)
	oldResp.Body.Close()
	if oldResp.StatusCode != http.StatusUpgradeRequired || oldResp.Header.Get(gwcompat.MinimumHeader) != gwcompat.Minimum {
		t.Fatalf("old gw enroll = %d hdr=%v body=%q, want 426 %s=%s",
			oldResp.StatusCode, oldResp.Header, string(oldRaw), gwcompat.MinimumHeader, gwcompat.Minimum)
	}

	// 2. Without a bootstrap token, a command that needs the gateway fails
	//    as not enrolled and writes no state.
	ws0 := mkWork("ws0")
	if res := runCommand(t, ws0, runTestEnv(root, f), gwBin, "status"); res.code != 1 || !strings.Contains(res.err, "workspace not found") {
		t.Fatalf("gw status without enrollment or token: code=%d out=%q err=%q", res.code, res.out, res.err)
	}
	if _, err := os.Lstat(filepath.Join(ws0, ".gw")); !os.IsNotExist(err) {
		t.Fatalf("gw status without a token created state: %v", err)
	}

	// 3. With a token, the first command enrolls on its own, says so once on
	//    stderr, and carries on; the gateway chose the name.
	ws1 := mkWork("ws1")
	auto := runCommand(t, ws1, baseEnv, gwBin, "caps", "--full", "--json")
	if auto.code != 0 {
		t.Fatalf("first gw caps: code=%d err=%q", auto.code, auto.err)
	}
	var caps1 gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(auto.out), &caps1); err != nil {
		t.Fatalf("decode caps 1: %v", err)
	}
	unsuffixed(caps1.Name)
	if want := "gw: enrolled with the gateway as " + caps1.Name + "\n"; auto.err != want {
		t.Fatalf("first gw caps stderr = %q, want %q", auto.err, want)
	}
	if caps1.BranchPrefix != "agent/"+caps1.Name+"/" {
		t.Fatalf("branch prefix = %q for %q", caps1.BranchPrefix, caps1.Name)
	}
	if _, err := os.Stat(filepath.Join(ws1, ".gw", "current")); err != nil {
		t.Fatalf("automatic enrollment did not go to .gw in the working directory: %v", err)
	}
	if res := runCommand(t, ws1, baseEnv, gwBin, "status"); res.code != 0 || res.err != "" {
		t.Fatalf("second command re-enrolled or warned: code=%d err=%q", res.code, res.err)
	}

	// 4. gw init on an accepted identity keeps it, here and from a
	//    subdirectory (the parent's .gw).
	sub := filepath.Join(ws1, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{ws1, sub} {
		res := runCommand(t, dir, baseEnv, gwBin, "init")
		if res.code != 0 || res.err != "" || !strings.Contains(res.out, "status: unchanged\n") || initName(res.out) != caps1.Name ||
			!strings.Contains(res.out, "workspace: "+filepath.Join(ws1, ".gw")+"\n") {
			t.Fatalf("gw init over the accepted identity in %s: code=%d out=%q err=%q", dir, res.code, res.out, res.err)
		}
	}
	if caps := readCaps(ws1); caps.PrincipalID != caps1.PrincipalID {
		t.Fatalf("gw init changed the identity: %s -> %s", caps1.PrincipalID, caps.PrincipalID)
	}

	// Verify embedded enrollment docs tell agents they never pick a name.
	docsRes := runCommand(t, ws1, runTestEnv(root, f), gwBin, "docs", "enrollment")
	if docsRes.code != 0 || !strings.Contains(docsRes.out, "You never pick a name") || strings.Contains(docsRes.out, "--name") {
		t.Fatalf("gw docs enrollment missing updated naming docs: code=%d out=%q err=%q", docsRes.code, docsRes.out, docsRes.err)
	}

	// 5. gw init in another workspace enrolls a distinct identity.
	ws2 := mkWork("ws2")
	res2 := runCommand(t, ws2, baseEnv, gwBin, "init")
	if res2.code != 0 || res2.err != "" || !strings.Contains(res2.out, "status: enrolled\n") {
		t.Fatalf("second gw init: code=%d out=%q err=%q", res2.code, res2.out, res2.err)
	}
	caps2 := readCaps(ws2)
	if caps2.Name != initName(res2.out) || caps2.Name == caps1.Name || caps2.PrincipalID == caps1.PrincipalID {
		t.Fatalf("caps 2 = (%+v), want a distinct gateway-chosen name and principal", caps2)
	}
	seen := map[string]bool{caps1.Name: true, caps2.Name: true}

	// 6. A gateway restart keeps every name allocated.
	proc.stop()
	proc2 := startProc()
	defer proc2.stop()

	ws3 := mkWork("ws3")
	res3 := runCommand(t, ws3, baseEnv, gwBin, "init")
	if res3.code != 0 {
		t.Fatalf("post-restart gw init: code=%d out=%q err=%q", res3.code, res3.out, res3.err)
	}
	if name := initName(res3.out); seen[name] {
		t.Fatalf("post-restart gw init reused %q", name)
	} else {
		seen[name] = true
	}
	if caps := readCaps(ws1); caps.PrincipalID != caps1.PrincipalID {
		t.Fatalf("restart changed the first identity: %+v", caps)
	}

	// 7. Concurrent enrollments get distinct names.
	const workers = 6
	var wg sync.WaitGroup
	gotNames := make([]string, workers)
	gotErrs := make([]error, workers)
	for i := range workers {
		ws := mkWork(fmt.Sprintf("concurrent-%d", i))
		wg.Add(1)
		go func(idx int, dir string) {
			defer wg.Done()
			res := runCommand(t, dir, slices.Clone(baseEnv), gwBin, "init")
			if res.code != 0 {
				gotErrs[idx] = fmt.Errorf("worker %d exit %d: %s", idx, res.code, res.err)
				return
			}
			for line := range strings.SplitSeq(res.out, "\n") {
				if name, ok := strings.CutPrefix(line, "name: "); ok {
					gotNames[idx] = strings.TrimSpace(name)
					return
				}
			}
			gotErrs[idx] = fmt.Errorf("worker %d missing name in stdout: %q", idx, res.out)
		}(i, ws)
	}
	wg.Wait()

	for i, err := range gotErrs {
		if err != nil {
			t.Fatalf("concurrent enrollment %d failed: %v", i, err)
		}
		if seen[gotNames[i]] {
			t.Fatalf("duplicate enrollment name %q in %v", gotNames[i], gotNames)
		}
		seen[gotNames[i]] = true
	}
}
