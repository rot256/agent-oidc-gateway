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

func TestE2EAgentNames(t *testing.T) {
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

	// 1. Digit-suffixed slug refused by gw init --name before contacting the gateway.
	wsBad := mkWork("ws-bad")
	for _, bad := range []string{"topic-0", "topic-2", "topic-00000000"} {
		res := runCommand(t, wsBad, baseEnv, gwBin, "init", "--name", bad)
		if res.code != 2 || res.out != "" || !strings.Contains(res.err, "-<digits>") {
			t.Fatalf("gw init --name %s: code=%d out=%q err=%q, want exit 2 explaining -<digits>", bad, res.code, res.out, res.err)
		}
	}

	// 2. Digit-suffixed slug also refused by the gateway directly via invalid_slug.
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
	f.expect(t, bootstrap, enroll.RouteEnroll, token, enrollproto.EnrollRequest{
		Origin: f.agentOrigin,
		Slug:   "topic-2",
		CSR:    string(csr),
	}, http.StatusBadRequest, &errEnv)
	if errEnv.Error.Code != "invalid_slug" || !strings.Contains(errEnv.Error.Message, "-<digits>") {
		t.Fatalf("gateway digit-suffixed slug error = (%q, %q), want code invalid_slug mentioning -<digits>", errEnv.Error.Code, errEnv.Error.Message)
	}

	// 2b. Old gw (v0.2.3) is rejected with HTTP 426 before reserving "topic".
	oldBody, err := json.Marshal(enrollproto.EnrollRequest{
		Origin: f.agentOrigin,
		Slug:   "topic",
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

	// 3. First enrollment gets bare slug and agent/<slug>/ branch prefix (old gw did not burn it).
	ws1 := mkWork("ws1")
	res1 := runCommand(t, ws1, baseEnv, gwBin, "init", "--name", "topic")
	if res1.code != 0 || !strings.Contains(res1.out, "name: topic\n") {
		t.Fatalf("first gw init: code=%d out=%q err=%q", res1.code, res1.out, res1.err)
	}
	caps1Res := runCommand(t, ws1, runTestEnv(root, f), gwBin, "caps", "--full", "--json")
	if caps1Res.code != 0 {
		t.Fatalf("caps 1: code=%d err=%q", caps1Res.code, caps1Res.err)
	}
	var caps1 gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(caps1Res.out), &caps1); err != nil {
		t.Fatalf("decode caps 1: %v", err)
	}
	if caps1.Name != "topic" || caps1.BranchPrefix != "agent/topic/" {
		t.Fatalf("caps 1 = (name=%q, branch_prefix=%q), want (topic, agent/topic/)", caps1.Name, caps1.BranchPrefix)
	}

	// Verify embedded enrollment docs reflect the new naming rule.
	docsRes := runCommand(t, ws1, runTestEnv(root, f), gwBin, "docs", "enrollment")
	if docsRes.code != 0 || !strings.Contains(docsRes.out, "<slug>-2") || !strings.Contains(docsRes.out, "-<digits>") {
		t.Fatalf("gw docs enrollment missing updated naming docs: code=%d out=%q err=%q", docsRes.code, docsRes.out, docsRes.err)
	}

	// 4. Second enrollment of same slug gets topic-2 and agent/topic-2/ branch prefix.
	ws2 := mkWork("ws2")
	res2 := runCommand(t, ws2, baseEnv, gwBin, "init", "--name", "topic")
	if res2.code != 0 || !strings.Contains(res2.out, "name: topic-2\n") {
		t.Fatalf("second gw init: code=%d out=%q err=%q", res2.code, res2.out, res2.err)
	}
	caps2Res := runCommand(t, ws2, runTestEnv(root, f), gwBin, "caps", "--full", "--json")
	if caps2Res.code != 0 {
		t.Fatalf("caps 2: code=%d err=%q", caps2Res.code, caps2Res.err)
	}
	var caps2 gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(caps2Res.out), &caps2); err != nil {
		t.Fatalf("decode caps 2: %v", err)
	}
	if caps2.Name != "topic-2" || caps2.BranchPrefix != "agent/topic-2/" || caps2.PrincipalID == caps1.PrincipalID {
		t.Fatalf("caps 2 = (%+v), want name=topic-2 branch_prefix=agent/topic-2/ distinct principal", caps2)
	}

	// 5. Gateway restart preserves counters and never reuses names.
	proc.stop()
	proc2 := startProc()
	defer proc2.stop()

	ws3 := mkWork("ws3")
	res3 := runCommand(t, ws3, baseEnv, gwBin, "init", "--name", "topic")
	if res3.code != 0 || !strings.Contains(res3.out, "name: topic-3\n") {
		t.Fatalf("post-restart gw init: code=%d out=%q err=%q", res3.code, res3.out, res3.err)
	}

	// 6. Concurrent enrollments of the same slug get distinct names (race, race-2, ..., race-N).
	const workers = 6
	var wg sync.WaitGroup
	gotNames := make([]string, workers)
	gotErrs := make([]error, workers)
	for i := range workers {
		ws := mkWork(fmt.Sprintf("concurrent-%d", i))
		wg.Add(1)
		go func(idx int, dir string) {
			defer wg.Done()
			res := runCommand(t, dir, slices.Clone(baseEnv), gwBin, "init", "--name", "race")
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

	seen := make(map[string]struct{}, workers)
	for i, err := range gotErrs {
		if err != nil {
			t.Fatalf("concurrent enrollment %d failed: %v", i, err)
		}
		if _, dup := seen[gotNames[i]]; dup {
			t.Fatalf("duplicate concurrent enrollment name %q in %v", gotNames[i], gotNames)
		}
		seen[gotNames[i]] = struct{}{}
	}
	if _, ok := seen["race"]; !ok {
		t.Fatalf("concurrent enrollments missing bare slug \"race\": %v", gotNames)
	}
	for i := 2; i <= workers; i++ {
		want := fmt.Sprintf("race-%d", i)
		if _, ok := seen[want]; !ok {
			t.Fatalf("concurrent enrollments missing %q: %v", want, gotNames)
		}
	}
}
