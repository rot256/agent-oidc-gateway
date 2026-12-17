package statuspage

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestOperatorActions(t *testing.T) {
	svc, peer, id := storedPageService(t)
	storeForPage(t, svc, peer, "release")
	request := renderTestUI(t, svc, auditlog.New(io.Discard, 10))
	get := func() string { return request("GET", "/", nil).Body.String() }
	post := func(path, label string) {
		t.Helper()
		fields := url.Values{"csrf_token": {extractCSRF(t, get())}, "agent_id": {id}, "client": {enrolled.Client}, "name": {label}, "next": {"//outside"}}
		rec := request("POST", path, fields)
		if rec.Code != 303 || rec.Header().Get("Location") != "/" {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if err := svc.ManageOperator(t.Context(), "nobody", nil, "rename", id, "fake"); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("unauthorized rename: %v", err)
	}
	for _, path := range []string{"/agents/name", "/agents/delete", "/clients/block", "/clients/unblock", "/revoke/client", "/theme"} {
		if rec := request("GET", path, nil); rec.Code != 405 {
			t.Fatalf("GET %s: %d", path, rec.Code)
		}
		if rec := request("POST", path, url.Values{"theme": {"dark"}}); rec.Code != 403 {
			t.Fatalf("no csrf %s: %d", path, rec.Code)
		}
	}
	post("/agents/name", "  Release <CI>  ")
	if !strings.Contains(get(), `title="`+id+`">Release &lt;CI&gt;</bdi>`) {
		t.Fatal("missing escaped label")
	}
	if snap, err := svc.StatusSnapshot(t.Context()); err != nil || len(snap.Sessions) != 1 || snap.Sessions[0].Identity.Name != id {
		t.Fatal("rename changed identity")
	}
	rec := request("POST", "/agents/name", url.Values{"csrf_token": {extractCSRF(t, get())}, "agent_id": {id}, "name": {"   "}, "inline": {"1"}})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("inline rename returned %d", rec.Code)
	}
	if svc.OperatorInfo(id, "").Label != "" {
		t.Fatal("name not removed")
	}
	post("/revoke/client", "")
	if snap, err := svc.StatusSnapshot(t.Context()); err != nil || len(snap.Sessions) != 0 {
		t.Fatal("client still active")
	}
	if _, err := svc.Admit(peer); err != nil {
		t.Fatalf("revoke disabled enrollment: %v", err)
	}
	post("/clients/block", "")
	if _, err := svc.Admit(peer); err == nil {
		t.Fatal("blocked peer admitted")
	}
	post("/clients/unblock", "")
	if _, err := svc.Admit(peer); err == nil {
		t.Fatal("retired peer admitted")
	}
}

func TestThemeForm(t *testing.T) {
	request := renderTestUI(t, &mockLockableService{}, nil)
	for _, mode := range []string{"auto", "light", "dark", "invalid"} {
		token := extractCSRF(t, request("GET", "/", nil).Body.String())
		rec := request("POST", "/theme", url.Values{"csrf_token": {token}, "theme": {mode}, "next": {"//outside"}})
		if mode == "invalid" {
			if rec.Code != 400 {
				t.Fatal(rec.Code)
			}
			continue
		}
		if rec.Code != 303 || rec.Header().Get("Location") != "/" {
			t.Fatal(rec.Code)
		}
		c := rec.Result().Cookies()[0]
		if c.Name != themeCookie || c.Value != mode || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
			t.Fatal("invalid theme cookie")
		}
	}
}

// IBM Plex Mono 2.5.0 with the OFL text normalized to LF.
func TestVendoredPlex(t *testing.T) {
	for file, want := range map[string]string{
		"IBMPlexMono-Bold.woff2":     "ea576f38d05cc44cca48c45314984beb8cc1d2b886f58e1dce99f15dc344eb1d",
		"IBMPlexMono-Italic.woff2":   "2024bf2b08027dcd6d09091385756e327744bbe26b782c411381dffc40ffc622",
		"IBMPlexMono-Medium.woff2":   "33faf307fa6031fb4062276d7320a6d632de890cbb347576fd80cfa01077bc25",
		"IBMPlexMono-Regular.woff2":  "ba204497f16b6d334cee9d1e963a831b73e3a56e1d6300a8489d18df7214b350",
		"IBMPlexMono-SemiBold.woff2": "6a825b4824c01cbb401e829e5a066a1818411bcb3538b5a5792c5ca9b82343c3",
		"OFL.txt":                    "d741e57d5f865e294df801f96b7b5161a88b211df65887e4358d271c9fc5fb4f",
	} {
		asset := staticAssets["/static/fonts/"+file]
		if got := fmt.Sprintf("%x", sha256.Sum256(asset.body)); got != want {
			t.Errorf("%s digest %s", file, got)
		}
	}
}

func TestRenameDuringApproval(t *testing.T) {
	svc, _ := lifetimePages(t, config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))})
	identity := newUIIdentity(t, svc)
	req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{{Permission: "token:use", Target: "https://api.openai.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	view, err := svc.ApprovePageView(t.Context(), req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	request := renderTestUI(t, svc, nil)
	path := "/approve/" + req.RequestID
	page := request("GET", path, nil)
	expectPage(t, page, 200, []string{`action="/agents/name"`, `name="agent_id" value="` + view.Identity.Name + `"`}, nil)
	rec := request("POST", "/agents/name", url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}, "agent_id": {view.Identity.Name}, "next": {path}, "name": {"Build worker"}})
	if rec.Code != 303 || rec.Header().Get("Location") != path {
		t.Fatal(rec.Code)
	}
	expectPage(t, request("GET", path, nil), 200, []string{`title="` + view.Identity.Name + `">Build worker</bdi>`}, nil)
	if _, err := svc.ApproveRequest(approveCtx(t.Context(), view), req.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("rename invalidated previously reviewed approval: %v", err)
	}
}

func TestOperatorOriginAndViewerRestrictions(t *testing.T) {
	svc, peer, id := storedPageService(t)
	storeForPage(t, svc, peer, "release")
	h := NewHandler(svc, &stubUIAuth{}, nil, "", WithBaseURL("https://ui.example"))
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example", idp.User{Sub: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	req := httptest.NewRequest("GET", "https://ui.example/", nil)
	req.AddCookie(cookie)
	page := httptest.NewRecorder()
	h.ServeHTTP(page, req)
	token := extractCSRF(t, page.Body.String())
	for _, path := range []string{"/agents/name", "/agents/delete", "/clients/block", "/clients/unblock", "/revoke/client", "/theme"} {
		fields := url.Values{"csrf_token": {token}, "agent_id": {id}, "name": {"forbidden"}, "client": {enrolled.Client}, "theme": {"dark"}}
		req := httptest.NewRequest("POST", "https://ui.example"+path, strings.NewReader(fields.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://other.example")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatalf("cross-origin %s: %d", path, rec.Code)
		}
	}
	viewer := renderTestUI(t, &storedViewerService{}, nil)
	expectPage(t, viewer("GET", "/", nil), 200, nil, []string{"/agents/name", "/agents/delete", "/clients/block", "/revoke/client"})
	for _, path := range []string{"/agents/name", "/agents/delete", "/clients/block", "/clients/unblock", "/revoke/client"} {
		if rec := viewer("POST", path, nil); rec.Code != 403 || !strings.Contains(rec.Body.String(), messageForbidden) {
			t.Fatalf("viewer %s: %d", path, rec.Code)
		}
	}
}

func TestDeleteAgentRetiresIdentity(t *testing.T) {
	svc, peer, id := storedPageService(t)
	ref := storeForPage(t, svc, peer, "release")
	request := renderTestUI(t, svc, auditlog.New(io.Discard, 10))
	page := request("GET", "/", nil)
	token := extractCSRF(t, page.Body.String())
	res := request("POST", "/agents/delete", url.Values{"csrf_token": {token}, "agent_id": {id}})
	if res.Code != 303 {
		t.Fatalf("delete: %d", res.Code)
	}
	if _, err := svc.Admit(peer); err == nil {
		t.Fatal("deleted certificate admitted")
	}
	if snap, err := svc.StatusSnapshot(t.Context()); err != nil || len(snap.Sessions) != 0 {
		t.Fatal("deleted agent remains active")
	}
	if stored, err := svc.StoredSecrets(t.Context()); err != nil || len(stored) != 1 || stored[0].Ref != ref || len(stored[0].Grants) != 0 {
		t.Fatal("expected secret preserved without grants")
	}
	other, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	if _, err := svc.Admit(other); err != nil {
		t.Fatalf("client was disabled: %v", err)
	}
}

func TestTreeIncludesIdleParentOfActiveAgent(t *testing.T) {
	now := time.Now()
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Sessions:    []credservice.SessionView{{Identity: credservice.IdentityView{Name: "worker", Client: "t3", EnrolledAt: now}, Parent: "boat"}},
		IdleParents: []credservice.SessionView{{Identity: credservice.IdentityView{Name: "boat", Client: "t3", EnrolledAt: now.Add(-time.Hour)}}},
	}}
	request := renderTestUI(t, svc, auditlog.New(io.Discard, 10))
	body := request("GET", "/", nil).Body.String()
	for _, want := range []string{"Toggle children of boat", "2 agents", "worker"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q from tree", want)
		}
	}
}
