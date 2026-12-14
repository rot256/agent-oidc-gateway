//go:build e2e

package e2e_test

import (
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
)

func extractCLIField(t *testing.T, out, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if val, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(val)
		}
	}
	t.Fatalf("missing %q in output:\n%s", prefix, out)
	return ""
}

func TestIntegrationAddWaitClearRmWorkflow(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", ca, enrolled.Token, "")
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "bastion.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	env := runTestEnv(root, f)
	runGW := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}

	// Enroll workspace.
	if got := runGW([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	// bx wait with no pending request says so and exits 1.
	if got := runGW(nil, "wait"); got.code != 1 || got.out != "" || !strings.Contains(got.err, "no pending request") {
		t.Fatalf("bx wait with no pending: %+v", got)
	}

	// 1. Add-to-pending: first bx add creates a pending request; second bx add appends
	// to the same pending request with the same link, changes the terms digest, and
	// prevents a stale approval page from approving the old view.
	add1 := runGW(nil, "add", "token:use=review@https://review.example.com")
	if add1.code != 10 || add1.err != "" {
		t.Fatalf("first bx add: %+v", add1)
	}
	reqID1 := extractCLIField(t, add1.out, "request_id: ")
	link1 := extractCLIField(t, add1.out, "approval_url: ")
	if link1 != f.uiOrigin+"/approve/"+reqID1 {
		t.Fatalf("approval_url = %q, want %q", link1, f.uiOrigin+"/approve/"+reqID1)
	}

	// Open the approval page before the second bx add (captures stale approval_terms).
	staleForm := loadForm(t, ui, link1, "/approve/"+reqID1+"/continue")
	staleTerms := staleForm.Fields.Get("approval_terms")
	if staleTerms == "" {
		t.Fatal("stale form missing approval_terms")
	}

	add2 := runGW(nil, "add", "token:raw=raw-fixture", "--max-redemptions", "1")
	if add2.code != 10 || add2.err != "" {
		t.Fatalf("second bx add: %+v", add2)
	}
	reqID1Append := extractCLIField(t, add2.out, "request_id: ")
	if reqID1Append == "" || reqID1Append == reqID1 {
		t.Fatalf("second bx add request_id = %q, want distinct record ID != %q", reqID1Append, reqID1)
	}
	if gotLink := extractCLIField(t, add2.out, "approval_url: "); gotLink != link1 {
		t.Fatalf("second bx add approval_url = %q, want same %q", gotLink, link1)
	}

	// Stale approval page must fail with HTTP 409 and show the updated two permissions.
	conflictBody := submitForm(t, ui, f.uiOrigin, staleForm, http.StatusConflict)
	for _, want := range []string{"Approval terms changed", "review@https://review.example.com", "raw-fixture", ">Approve</button>"} {
		if !strings.Contains(conflictBody, want) {
			t.Fatalf("409 conflict page missing %q", want)
		}
	}

	// Refreshed page has a different approval_terms digest.
	freshForm := loadForm(t, ui, link1, "/approve/"+reqID1+"/continue")
	if freshForm.Fields.Get("approval_terms") == staleTerms {
		t.Fatal("refreshed approval_terms digest did not change after bx add")
	}

	// Start bx wait concurrently with approving via the refreshed form (no sleep
	// head-start: even if approval finishes before bx wait lists requests, bx wait
	// reports the recent approved request and exits 0 with both grants).
	waitCh := make(chan commandResult, 1)
	go func() {
		waitCh <- runGW(nil, "wait")
	}()
	approveBody := submitForm(t, ui, f.uiOrigin, freshForm, http.StatusOK)
	if !strings.Contains(approveBody, "Access Approved") {
		t.Fatalf("approval page did not confirm approval")
	}
	waitRes := <-waitCh
	if waitRes.code != 0 || waitRes.err != "" ||
		!strings.Contains(waitRes.out, "pending_id: "+reqID1) ||
		!strings.Contains(waitRes.out, "status: approved") ||
		!strings.Contains(waitRes.out, "token:raw raw-fixture grant_id=gr_") {
		t.Fatalf("bx wait after approve: %+v", waitRes)
	}

	// Fast-approve race: running bx wait strictly after approval already completed
	// still reports the newest add approved (exit 0), and bx status on the first
	// add also shows its approved grant.
	fastApproveWait := runGW(nil, "wait")
	if fastApproveWait.code != 0 || fastApproveWait.err != "" ||
		!strings.Contains(fastApproveWait.out, "request_id: "+reqID1Append) ||
		!strings.Contains(fastApproveWait.out, "pending_id: "+reqID1) ||
		!strings.Contains(fastApproveWait.out, "status: approved") ||
		!strings.Contains(fastApproveWait.out, "token:raw raw-fixture grant_id=gr_") {
		t.Fatalf("fast-approve bx wait: %+v", fastApproveWait)
	}
	if st1 := runGW(nil, "status", reqID1); st1.code != 0 || st1.err != "" ||
		!strings.Contains(st1.out, "status: approved") ||
		!strings.Contains(st1.out, "token:use review@https://review.example.com grant_id=gr_") {
		t.Fatalf("bx status first add after approve: %+v", st1)
	}

	// 2. Release single grant with bx rm <pair>, leaving the other grant live.
	if got := runGW(nil, "rm", "token:use=review@https://review.example.com"); got.code != 0 || !strings.Contains(got.out, "released_grants: 1") {
		t.Fatalf("bx rm single pair: %+v", got)
	}
	if st := runGW(nil, "status", "--full"); st.code != 0 || !strings.Contains(st.out, "live_grants: 1") || !strings.Contains(st.out, "token:raw raw-fixture") {
		t.Fatalf("status after single bx rm: %+v", st)
	}

	// 3. Add after decision creates a brand-new request with a new link; fast-decline
	// (human declines strictly before bx wait runs) -> bx wait still exits 11.
	add3 := runGW(nil, "add", "token:use=review@https://review.example.com")
	if add3.code != 10 || add3.err != "" {
		t.Fatalf("bx add after approve: %+v", add3)
	}
	reqID2 := extractCLIField(t, add3.out, "request_id: ")
	link2 := extractCLIField(t, add3.out, "approval_url: ")
	if reqID2 == reqID1 || link2 == link1 {
		t.Fatalf("bx add after decision reused link: %q == %q", link2, link1)
	}

	declineForm := loadForm(t, ui, link2, "/approve/"+reqID2+"/decline")
	if body := submitForm(t, ui, f.uiOrigin, declineForm, http.StatusOK); !strings.Contains(body, "Request Declined") {
		t.Fatalf("decline page did not confirm decline")
	}
	waitDeclined := runGW(nil, "wait")
	if waitDeclined.code != 11 || !strings.Contains(waitDeclined.out, "request_id: "+reqID2) || !strings.Contains(waitDeclined.out, "status: declined") {
		t.Fatalf("bx wait after fast decline: %+v", waitDeclined)
	}

	// 4. bx clear cancels the pending request and leaves active grants untouched;
	// bx rm never touches the pending request.
	add4 := runGW(nil, "add", "token:use=review@https://review.example.com")
	if add4.code != 10 {
		t.Fatalf("bx add after decline: %+v", add4)
	}
	reqID3 := extractCLIField(t, add4.out, "request_id: ")
	if reqID3 == reqID2 {
		t.Fatalf("bx add after decline reused ID %q", reqID2)
	}
	if got := runGW(nil, "rm", "token:use=review@https://review.example.com"); got.code != 0 {
		t.Fatalf("bx rm matching pending pair: %+v", got)
	}
	if st := runGW(nil, "status", reqID3); st.code != 10 || !strings.Contains(st.out, "status: pending") {
		t.Fatalf("bx rm touched pending request: %+v", st)
	}
	waitCh = make(chan commandResult, 1)
	go func() {
		waitCh <- runGW(nil, "wait")
	}()
	if clr := runGW(nil, "clear"); clr.code != 0 || clr.err != "" || !strings.Contains(clr.out, "canceled: "+reqID3) {
		t.Fatalf("bx clear: %+v", clr)
	}
	waitCanceled := <-waitCh
	if waitCanceled.code != 1 || !strings.Contains(waitCanceled.out, "status: canceled") {
		t.Fatalf("bx wait after clear: %+v", waitCanceled)
	}
	if st := runGW(nil, "status", "--full"); st.code != 0 || !strings.Contains(st.out, "live_grants: 1") || !strings.Contains(st.out, "token:raw raw-fixture") {
		t.Fatalf("bx clear must not touch live grants: %+v", st)
	}
	// An instant-only bx add after clear (a lifetime asks for a grant rather
	// than standing access) records an approved request so bx wait exits 0.
	if autoAdd := runGW(nil, "add", "--lifetime", "default", "token:use=fixture@https://api.example.com"); autoAdd.code != 0 || autoAdd.err != "" || !strings.Contains(autoAdd.out, "status: approved") {
		t.Fatalf("auto-only bx add after clear: %+v", autoAdd)
	}
	if waitAuto := runGW(nil, "wait"); waitAuto.code != 0 || waitAuto.err != "" || !strings.Contains(waitAuto.out, "status: approved") ||
		!strings.Contains(waitAuto.out, "token:use fixture@https://api.example.com grant_id=gr_") {
		t.Fatalf("bx wait after clear + auto-only add: %+v", waitAuto)
	}

	// 5. bx rm --all releases all remaining live grants.
	if rmAll := runGW(nil, "rm", "--all"); rmAll.code != 0 || !strings.Contains(rmAll.out, "released_grants: 2") || !strings.Contains(rmAll.out, "remaining_grants: 0") {
		t.Fatalf("bx rm --all: %+v", rmAll)
	}
	if st := runGW(nil, "status", "--full"); st.code != 0 || !strings.Contains(st.out, "live_grants: 0") {
		t.Fatalf("status after bx rm --all: %+v", st)
	}

	// 6. Concurrent bx add processes append both pairs into a single pending request.
	var (
		wg  sync.WaitGroup
		res [2]commandResult
	)
	invocations := [][]string{
		{"add", "token:use=review@https://review.example.com"},
		{"add", "token:raw=raw-fixture", "--max-redemptions", "1"},
	}
	start := make(chan struct{})
	for i, argv := range invocations {
		wg.Add(1)
		go func(i int, argv []string) {
			defer wg.Done()
			<-start
			res[i] = runGW(nil, argv...)
		}(i, argv)
	}
	close(start)
	wg.Wait()

	for i, r := range res {
		if r.code != 10 || r.err != "" {
			t.Fatalf("concurrent bx add[%d]: %+v", i, r)
		}
	}
	concID0 := extractCLIField(t, res[0].out, "request_id: ")
	concID1 := extractCLIField(t, res[1].out, "request_id: ")
	concLink0 := extractCLIField(t, res[0].out, "approval_url: ")
	concLink1 := extractCLIField(t, res[1].out, "approval_url: ")
	if concID0 == "" || concID1 == "" || concID0 == concID1 {
		t.Fatalf("concurrent bx add reused record ID: (%q, %q)", concID0, concID1)
	}
	if concLink0 == "" || concLink0 != concLink1 {
		t.Fatalf("concurrent bx add created distinct pending links: %q vs %q", concLink0, concLink1)
	}
	concPendingID := strings.TrimPrefix(concLink0, f.uiOrigin+"/approve/")
	concForm := loadForm(t, ui, concLink0, "/approve/"+concPendingID+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, concForm, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatalf("concurrent approval failed")
	}
	if st := runGW(nil, "status", "--full"); st.code != 0 || !strings.Contains(st.out, "live_grants: 2") {
		t.Fatalf("expected 2 approved grants after concurrent bx add, got:\n%s", st.out)
	}
}
