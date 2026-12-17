package statuspage

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	storedPageValue = "StoredPageValueCanary-31f9"
	// A description is agent-supplied: printable, but anything else goes.
	storedPageDescription = `<script>alert("x")</script> & 'prod' db`
)

func storedPageService(t *testing.T) (*credservice.Manager, *http.Request, string) {
	t.Helper()
	cfg := testStatusConfig()
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"example-service": {
			Value:        secret.New("ConfiguredPageCanary"),
			Destinations: []string{"https://api.example.com"},
			Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		},
	}
	cfg.CredentialGroups["stored"] = []string{"token:redeem", "token:delete"}
	cfg.Access["stored"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	peer, enrollment := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	return svc, peer, enrollment.Name
}

func agentCall(t *testing.T, svc *credservice.Manager, peer *http.Request, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, enrolled.Origin+path, strings.NewReader(body))
	req.TLS = peer.TLS
	rec := httptest.NewRecorder()
	svc.AgentHandler().ServeHTTP(rec, req)
	return rec
}

func storeForPage(t *testing.T, svc *credservice.Manager, peer *http.Request, description string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"value": storedPageValue, "description": description})
	rec := agentCall(t, svc, peer, http.MethodPost, "/gw/v1/tokenize", string(body))
	var out struct {
		Ref string `json:"ref"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("tokenize = %d %s", rec.Code, rec.Body)
	}
	return out.Ref
}

// Tokenized references and unverified descriptions are visible, values and owners are not.
func TestStoredSecretsPageListsWithoutValues(t *testing.T) {
	svc, peer, storer := storedPageService(t)
	request := renderTestUI(t, svc, auditlog.New(io.Discard, 10))
	expectPage(t, request(http.MethodGet, "/secrets", nil), http.StatusOK,
		[]string{"Configured Secrets", "example-service", "Proxy", "Tokenized by Agents", "bx tokenize"},
		[]string{"No stored secrets.", "ConfiguredPageCanary", "/secrets/delete"})

	ref := storeForPage(t, svc, peer, storedPageDescription)
	plain := storeForPage(t, svc, peer, "")

	page := request(http.MethodGet, "/secrets", nil)
	expectPage(t, page, http.StatusOK, []string{
		`aria-current="page">Credentials</a>`, "Tokenized", ref, plain, "not checked", "<q><bdi>" + html.EscapeString(storedPageDescription) + "</bdi></q>", "No description", "Never", `action="/secrets/delete"`, `name="ref" value="` + ref + `"`,
		"example-service",
	}, []string{storedPageValue, "ConfiguredPageCanary", "bx tokenize", "<script>", ">" + storer + "<", "Delete All", "26 bytes", "can redeem"})
}

// Deleting on the page needs a CSRF token and gateway:revoke, ends the
// grants on the secret, and redirects back to the list.
func TestStoredSecretsPageDeletes(t *testing.T) {
	svc, peer, _ := storedPageService(t)
	ref := storeForPage(t, svc, peer, "one")
	other := storeForPage(t, svc, peer, "two")
	request := renderTestUI(t, svc, auditlog.New(io.Discard, 10))
	// Each form submission uses a token from a freshly rendered page.
	csrf := func() string { return extractCSRF(t, request(http.MethodGet, "/secrets", nil).Body.String()) }
	views, err := svc.StoredSecrets(t.Context())
	if err != nil || len(views) != 2 {
		t.Fatalf("StoredSecrets = %+v, %v", views, err)
	}
	creator := views[0].CreatorID

	// Without a valid CSRF token nothing is deleted.
	for _, form := range []url.Values{
		{"creator_id": {creator}, "ref": {ref}},
		{"csrf_token": {"forged"}, "creator_id": {creator}, "ref": {ref}},
	} {
		if got := request(http.MethodPost, "/secrets/delete", form); got.Code != http.StatusForbidden {
			t.Fatalf("POST without a valid CSRF token = %d", got.Code)
		}
	}
	if got := request(http.MethodGet, "/secrets/delete", nil); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /secrets/delete = %d", got.Code)
	}
	if got := request(http.MethodPost, "/secrets/delete", url.Values{"csrf_token": {csrf()}, "creator_id": {creator}, "ref": {"not-a-ref"}}); got.Code != http.StatusBadRequest {
		t.Fatalf("POST with a malformed ref = %d", got.Code)
	}
	if views, _ := svc.StoredSecrets(t.Context()); len(views) != 2 {
		t.Fatal("a refused form deleted a secret")
	}

	got := request(http.MethodPost, "/secrets/delete", url.Values{"csrf_token": {csrf()}, "creator_id": {creator}, "ref": {ref}})
	if got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/secrets" {
		t.Fatalf("delete one = %d %s", got.Code, got.Header().Get("Location"))
	}
	if views, _ := svc.StoredSecrets(t.Context()); len(views) != 1 || views[0].Ref != other {
		t.Fatalf("after deleting one: %+v", views)
	}
	redeem := agentCall(t, svc, peer, http.MethodPost, "/gw/v1/raw/redeem",
		`{"items":[{"stored":"`+strings.TrimPrefix(ref, "bxref:stored/")+`","max_value_bytes":64}],"available_value_bytes":64}`)
	if redeem.Code != http.StatusNotFound {
		t.Fatalf("redeem of a deleted secret = %d", redeem.Code)
	}

	got = request(http.MethodPost, "/secrets/delete", url.Values{"csrf_token": {csrf()}, "creator_id": {creator}})
	if got.Code != http.StatusSeeOther {
		t.Fatalf("delete all = %d", got.Code)
	}
	if views, _ := svc.StoredSecrets(t.Context()); len(views) != 0 {
		t.Fatalf("after deleting all: %+v", views)
	}
}

type storedViewerService struct {
	mockLockableService
}

func (s *storedViewerService) CanRevokeAll(string, []string) bool { return false }

// Viewing needs gateway:sessions, like the Agents page; without
// gateway:revoke the page has no delete controls and refuses deletes.
func TestStoredSecretsPagePermissions(t *testing.T) {
	stored := []credservice.StoredSecretView{{
		Ref: "bxref:stored/0123456789abcdef0123456789abcdef", StoredBy: "storer", CreatorID: "sha256:x",
		CreatedAt: time.Date(2026, 12, 6, 9, 12, 0, 0, time.UTC), Size: 3,
	}}
	viewer := &storedViewerService{mockLockableService{stored: stored}}
	request := renderTestUI(t, viewer, auditlog.New(io.Discard, 10))
	expectPage(t, request(http.MethodGet, "/secrets", nil), http.StatusOK,
		[]string{stored[0].Ref, "Never"}, []string{"Delete", `action="/secrets/delete"`})
	if got := request(http.MethodPost, "/secrets/delete", url.Values{"creator_id": {"sha256:x"}}); got.Code != http.StatusForbidden {
		t.Fatalf("delete without gateway:revoke = %d", got.Code)
	}
	if len(viewer.storedDeletes) != 0 {
		t.Fatal("a delete went through without gateway:revoke")
	}

	hidden := &reviewRenderService{hideSessions: true}
	if got := renderTestUI(t, hidden, auditlog.New(io.Discard, 10))(http.MethodGet, "/secrets", nil); got.Code != http.StatusForbidden {
		t.Fatalf("GET /secrets without gateway:sessions = %d", got.Code)
	}
}

type storedDeleterService struct {
	mockLockableService
}

func (s *storedDeleterService) CanViewSessions(string, []string) bool { return false }

// Without gateway:sessions the page cannot be shown after a delete, so the
// confirmation says what was deleted: one secret, or all of an agent's.
func TestStoredSecretsDeleteConfirmation(t *testing.T) {
	deleter := &storedDeleterService{}
	request := renderTestUI(t, deleter, auditlog.New(io.Discard, 10))
	csrf := func() string { return extractCSRF(t, request(http.MethodGet, "/log", nil).Body.String()) }
	for _, tc := range []struct {
		form   url.Values
		want   string
		absent string
	}{
		{url.Values{"creator_id": {"sha256:x"}, "ref": {"bxref:stored/0123456789abcdef0123456789abcdef"}},
			"The secret is deleted and every grant on it has ended.", "Every secret this agent stored"},
		{url.Values{"creator_id": {"sha256:x"}},
			"Every secret this agent stored is deleted and every grant on them has ended.", "The secret is deleted"},
	} {
		tc.form.Set("csrf_token", csrf())
		expectPage(t, request(http.MethodPost, "/secrets/delete", tc.form), http.StatusOK, []string{tc.want}, []string{tc.absent})
	}
	if len(deleter.storedDeletes) != 2 || deleter.storedDeletes[0].id == "" || deleter.storedDeletes[1].id != "" {
		t.Fatalf("deletes = %+v", deleter.storedDeletes)
	}
}

// A share an approval-free rule made is the agent's doing: it is logged to
// the agent's client ring, never the operator ring, so an agent looping
// bx add and bx rm cannot evict operator entries from /log.
func TestStoredAutoShareLoggedToClientRing(t *testing.T) {
	if _, ok := operatorUILogEvents["stored_secret_auto_shared"]; ok {
		t.Fatal("stored_secret_auto_shared is in the operator ring")
	}
	if _, ok := unattributedUILogEvents["stored_secret_auto_shared"]; ok {
		t.Fatal("stored_secret_auto_shared is unattributed")
	}
	fields, ok := uiLogFields["stored_secret_auto_shared"]
	if !ok || !slices.Equal(fields, []string{"session", "grant", "principal_id", "actor", "ref", "owner", "intent"}) {
		t.Fatalf("/log fields = %v, %t", fields, ok)
	}
}

// The approval page escapes the agent-supplied description and says when
// the secret has been deleted.
func TestApprovalPageStoredSecretRows(t *testing.T) {
	pair := grants.Pair{Permission: "token:redeem", Target: grants.Target{Kind: grants.TargetStoredSecret, Secret: "0123456789abcdef0123456789abcdef"}}
	for _, tc := range []struct {
		pv     credservice.ApprovePairView
		want   []string
		absent []string
	}{
		{credservice.ApprovePairView{Pair: pair, AccessDuration: time.Hour, StoredBy: "storer", StoredDescription: storedPageDescription},
			[]string{"Stored by agent <code><bdi>storer</bdi></code>", html.EscapeString(storedPageDescription)}, []string{"<script>"}},
		{credservice.ApprovePairView{Pair: pair, AccessDuration: time.Hour, StoredBy: "storer"},
			[]string{"No description given.", `type="submit">Approve</button>`}, []string{"Description from"}},
		// A deleted secret cannot be approved: no Approve button, only
		// Decline.
		{credservice.ApprovePairView{Pair: pair, AccessDuration: time.Hour, StoredGone: true},
			[]string{"This stored secret has been deleted.", "Approval is blocked", `type="submit">Decline</button>`},
			[]string{"Stored by agent", `type="submit">Approve</button>`, "identity could not be verified"}},
	} {
		svc := &approvalTargetService{pair: pair}
		h, cookie := newApprovalTargetHandler(t, svc)
		svc.override = &tc.pv
		got := getApprovalTargetPage(h, cookie)
		for _, want := range tc.want {
			if !strings.Contains(got.Body.String(), want) {
				t.Fatalf("approval page lacks %q:\n%s", want, got.Body)
			}
		}
		for _, absent := range tc.absent {
			if strings.Contains(got.Body.String(), absent) {
				t.Fatalf("approval page contains %q:\n%s", absent, got.Body)
			}
		}
	}
}
