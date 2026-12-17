package credservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const storedCanary = "StoredSecretCanary-98765\nline2 'quotes' λ\n"

// storedConfig is rawConfig with approver-1 approving token:redeem and
// token:delete on any stored secret.
func storedConfig() *config.Config {
	cfg := rawConfig()
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	cfg.CredentialGroups["stored"] = []string{"token:redeem", "token:delete"}
	cfg.Access["stored"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
	return cfg
}

func tokenizePost(t *testing.T, m *Manager, p *http.Request, body string, status int) tokenizeOutput {
	t.Helper()
	r := control(m, t.Context(), p, http.MethodPost, routeTokenize, body)
	if status != http.StatusOK {
		controlProblem(t, r, status)
		return tokenizeOutput{}
	}
	return controlResult[tokenizeOutput](t, r, status)
}

// storeSecret stores value with description and returns its id.
func storeSecret(t *testing.T, m *Manager, p *http.Request, value, description string) (string, tokenizeOutput) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"value": value, "description": description})
	out := tokenizePost(t, m, p, string(body), http.StatusOK)
	id, err := secretpolicy.ParseStoredRef(out.Ref)
	if err != nil {
		t.Fatalf("unexpected ref %q", out.Ref)
	}
	return id, out
}

func storedItem(id string) string {
	return fmt.Sprintf(`{"stored":%q,"max_value_bytes":65536}`, id)
}

func redeemStored(t *testing.T, m *Manager, p *http.Request, id string) string {
	t.Helper()
	res := redeemItems(t, m, p, storedItem(id), false, 65536, http.StatusOK)
	if len(res) != 1 || res[0].Value == nil || res[0].Error != nil {
		t.Fatalf("unexpected redeem result: %+v", res)
	}
	return *res[0].Value
}

func redeemStoredProblem(t *testing.T, m *Manager, p *http.Request, id string, status int) apiProblem {
	t.Helper()
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, storedItem(id)))
	if strings.Contains(r.Body.String(), "StoredSecretCanary") {
		t.Fatal("refusal disclosed the stored value")
	}
	return controlProblem(t, r, status)
}

func deleteStored(m *Manager, ctx context.Context, p *http.Request, id string) *httptest.ResponseRecorder {
	return control(m, ctx, p, http.MethodDelete, routeTokenize+"/"+id, "")
}

// storedGrantTerms returns p's live grants on stored secrets, by
// permission and target.
func storedGrantTerms(t *testing.T, m *Manager, p *http.Request) map[string]RequestPairResult {
	t.Helper()
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	out := make(map[string]RequestPairResult)
	for _, g := range caps.LiveGrantTerms {
		if secretpolicy.IsStoredPermission(g.Permission) {
			out[g.Permission+" "+g.Target] = g
		}
	}
	return out
}

func listStored(t *testing.T, m *Manager, p *http.Request) []StoredSecretView {
	t.Helper()
	return controlResult[storedListOutput](t, control(m, t.Context(), p, http.MethodGet, routeTokenize, ""), http.StatusOK).Secrets
}

func requireStoredNeed(t *testing.T, prob apiProblem, permission, id string) {
	t.Helper()
	if prob.Code != errcode.GrantMissing || len(prob.Need) != 1 || prob.Need[0].Permission != permission ||
		prob.Need[0].Target != "bxref:stored/"+id || prob.Need[0].Refused {
		t.Fatalf("problem = %+v, want grant_missing naming %s=bxref:stored/%s", prob, permission, id)
	}
}

// Storing a secret gives the creator a token:redeem and a token:delete
// grant at once; another identity holds neither and is told which pair to
// ask for; deleting needs token:delete and ends every grant.
func TestTokenizeRoundTripCrossIdentityAndDelete(t *testing.T) {
	m := newConcManager(t, storedConfig())
	pA, _ := enrollTestPeer(t, m)
	pB, _ := enrollTestPeer(t, m)

	// Unauthenticated requests are rejected.
	tokenizePost(t, m, nil, `{"value":"abc"}`, http.StatusUnauthorized)

	defID, _ := storeSecret(t, m, pA, "first-secret", "")
	id, out := storeSecret(t, m, pA, storedCanary, "")
	if out.RedeemGrant == "" || out.DeleteGrant == "" || out.RedeemGrant == out.DeleteGrant || out.GrantsExpireAt.IsZero() {
		t.Fatalf("tokenize output = %+v, want two creator grants", out)
	}
	terms := storedGrantTerms(t, m, pA)
	redeemGrant, deleteGrant := terms["token:redeem bxref:stored/"+id], terms["token:delete bxref:stored/"+id]
	if redeemGrant.GrantID != out.RedeemGrant || deleteGrant.GrantID != out.DeleteGrant || len(terms) != 4 {
		t.Fatalf("creator grants = %+v, want both grants on both secrets", terms)
	}

	// The creator redeems repeatedly under its grant; no budget.
	for range 3 {
		if got := redeemStored(t, m, pA, id); got != storedCanary {
			t.Fatalf("redeemed %q", got)
		}
	}

	// Another identity is told to ask for token:redeem, and for
	// token:delete when it tries to delete.
	requireStoredNeed(t, redeemStoredProblem(t, m, pB, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
	resBAllow := redeemItems(t, m, pB, storedItem(id), true, 65536, http.StatusOK)
	if len(resBAllow) != 1 || resBAllow[0].Value != nil || resBAllow[0].Error == nil || resBAllow[0].Error.Code != errcode.GrantMissing {
		t.Fatalf("other identity allow_missing = %+v", resBAllow)
	}
	requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), pB, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
	if got := redeemStored(t, m, pA, id); got != storedCanary {
		t.Fatal("B's attempts damaged the secret")
	}

	// The creator deletes it: both of its grants on it end, and the
	// reference names nothing any more.
	if del := deleteStored(m, t.Context(), pA, id); del.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d %s", del.Code, del.Body)
	}
	if terms := storedGrantTerms(t, m, pA); len(terms) != 2 || terms["token:redeem bxref:stored/"+id].GrantID != "" {
		t.Fatalf("grants after delete = %+v", terms)
	}
	if prob := controlProblem(t, deleteStored(m, t.Context(), pA, id), http.StatusNotFound); prob.Code != errcode.StoredMissing {
		t.Fatalf("second delete = %+v", prob)
	}
	if prob := redeemStoredProblem(t, m, pA, id, http.StatusNotFound); prob.Code != errcode.StoredMissing {
		t.Fatalf("redeem after delete = %+v", prob)
	}

	// DELETE /gw/v1/tokenize removes what the caller may delete.
	redeemStored(t, m, pA, defID)
	if delAll := control(m, t.Context(), pA, http.MethodDelete, routeTokenize, ""); delAll.Code != http.StatusNoContent {
		t.Fatalf("delete all status = %d", delAll.Code)
	}
	redeemStoredProblem(t, m, pA, defID, http.StatusNotFound)

	// Method checks advertise allowed methods.
	put := control(m, t.Context(), pA, http.MethodPut, routeTokenize, "")
	if put.Code != http.StatusMethodNotAllowed || put.Header().Get("Allow") != "GET, POST, DELETE" {
		t.Fatalf("PUT /tokenize = %d Allow=%q", put.Code, put.Header().Get("Allow"))
	}
	getItem := control(m, t.Context(), pA, http.MethodGet, routeTokenize+"/"+id, "")
	if getItem.Code != http.StatusMethodNotAllowed || getItem.Header().Get("Allow") != "DELETE" {
		t.Fatalf("GET /tokenize/{ref} = %d Allow=%q", getItem.Code, getItem.Header().Get("Allow"))
	}
}

// Holding token:redeem never allows deleting, and holding token:delete
// never allows redeeming.
func TestStoredRedeemAndDeleteGrantsStaySeparate(t *testing.T) {
	m := newConcManager(t, storedConfig())
	p, _ := enrollTestPeer(t, m)
	release := func(perm, id string) {
		t.Helper()
		body := fmt.Sprintf(`{"pairs":[{"permission":%q,"target":"bxref:stored/%s"}]}`, perm, id)
		rel := controlResult[releaseResult](t, control(m, t.Context(), p, http.MethodPost, routeRelease, body), http.StatusOK)
		if len(rel.ReleasedGrantIDs) != 1 {
			t.Fatalf("release %s: %+v", perm, rel)
		}
	}

	// Only token:redeem left: redeeming works, deleting is refused.
	keep, _ := storeSecret(t, m, p, "redeem-only", "")
	release(secretpolicy.PermTokenDelete, keep)
	if redeemStored(t, m, p, keep) != "redeem-only" {
		t.Fatal("redeem under token:redeem failed")
	}
	requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), p, keep), http.StatusForbidden), secretpolicy.PermTokenDelete, keep)
	if delAll := control(m, t.Context(), p, http.MethodDelete, routeTokenize, ""); delAll.Code != http.StatusNoContent {
		t.Fatalf("delete all = %d", delAll.Code)
	}
	if redeemStored(t, m, p, keep) != "redeem-only" {
		t.Fatal("delete --all deleted a secret without a token:delete grant")
	}

	// Only token:delete left: redeeming is refused, deleting works.
	gone, _ := storeSecret(t, m, p, "delete-only", "")
	release(secretpolicy.PermTokenRedeem, gone)
	requireStoredNeed(t, redeemStoredProblem(t, m, p, gone, http.StatusForbidden), secretpolicy.PermTokenRedeem, gone)
	if del := deleteStored(m, t.Context(), p, gone); del.Code != http.StatusNoContent {
		t.Fatalf("delete under token:delete = %d %s", del.Code, del.Body)
	}
	redeemStoredProblem(t, m, p, gone, http.StatusNotFound)
}

func TestTokenizeDescription(t *testing.T) {
	var logs bytes.Buffer
	log := auditlog.New(&logs, 64)
	m, err := NewUnlocked(enrolled.Config(t, storedConfig(), time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	p, _ := enrollTestPeer(t, m)

	const description = `DescriptionCanary "prod" λ-db`
	id, _ := storeSecret(t, m, p, "described", description)
	list := listStored(t, m, p)
	if len(list) != 1 || list[0].Ref != "bxref:stored/"+id || list[0].Description != description {
		t.Fatalf("list = %+v", list)
	}
	for _, bad := range []string{
		strings.Repeat("a", secretpolicy.MaxStoredDescriptionBytes+1),
		"line\nCanaryBreak",
		"bidi \u202e CanaryBidi",
		"escape \x1b[31mCanaryEsc",
	} {
		body, _ := json.Marshal(map[string]string{"value": "x", "description": bad})
		r := control(m, t.Context(), p, http.MethodPost, routeTokenize, string(body))
		prob := controlProblem(t, r, http.StatusBadRequest)
		if prob.Code != errcode.InvalidRequest || strings.Contains(r.Body.String(), "Canary") {
			t.Fatalf("description %q: %+v", bad, prob)
		}
	}
	if len(listStored(t, m, p)) != 1 {
		t.Fatal("a refused description stored a secret")
	}
	for _, entry := range log.Tail() {
		raw, _ := json.Marshal(entry)
		if bytes.Contains(raw, []byte("DescriptionCanary")) || bytes.Contains(raw, []byte("described")) {
			t.Fatalf("audit tail holds the description or value: %s", raw)
		}
	}
	if strings.Contains(logs.String(), "DescriptionCanary") {
		t.Fatal("audit log holds the description")
	}
}

func TestTokenizeSizeLimitsValidationAndMixedRawBatch(t *testing.T) {
	m := newConcManager(t, storedConfig())
	p, _ := enrollTestPeer(t, m)

	// Exact 64 KiB succeeds, including worst-case JSON-escaped control bytes.
	exact64K := strings.Repeat("\x01", secretpolicy.MaxStoredValueBytes)
	id, _ := storeSecret(t, m, p, exact64K, "")
	if redeemStored(t, m, p, id) != exact64K {
		t.Fatal("64 KiB escaped secret did not round trip")
	}

	// 64 KiB + 1 byte is rejected with 413.
	over64K, _ := json.Marshal(map[string]string{"value": strings.Repeat("a", secretpolicy.MaxStoredValueBytes+1)})
	tokenizePost(t, m, p, string(over64K), http.StatusRequestEntityTooLarge)
	tokenizePost(t, m, p, strings.Repeat(" ", maxTokenizeRequestBytes+1), http.StatusRequestEntityTooLarge)

	// Validation errors; "name" is an unknown field.
	for _, bad := range []string{
		`{}`,
		`{"value":""}`,
		`{"value":null}`,
		`{"value":123}`,
		`{"name":"db-pass","value":"x"}`,
		`{"value":"x","description":7}`,
		`{"value":"has\u0000nul"}`,
		`{"value":"ok","extra":"nope"}`,
	} {
		tokenizePost(t, m, p, bad, http.StatusBadRequest)
	}

	// Redeem selector validation: no secret plus stored, no stored plus
	// grant, no full reference or old "own" field.
	for _, bad := range []string{
		`{"items":[{"max_value_bytes":16}],"available_value_bytes":16}`,
		fmt.Sprintf(`{"items":[{"secret":"deploy","stored":%q,"max_value_bytes":16}],"available_value_bytes":16}`, id),
		fmt.Sprintf(`{"items":[{"stored":%q,"grant":"gr_%s","max_value_bytes":16}],"available_value_bytes":16}`, id, strings.Repeat("a", 64)),
		`{"items":[{"stored":"not-a-valid-ref","max_value_bytes":16}],"available_value_bytes":16}`,
		fmt.Sprintf(`{"items":[{"stored":"bxref:stored/%s","max_value_bytes":16}],"available_value_bytes":16}`, id),
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, bad), http.StatusBadRequest)
	}
	controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":16}],"available_value_bytes":16}`, id)), http.StatusBadRequest)
	controlProblem(t, deleteStored(m, t.Context(), p, "secret-"+id), http.StatusNotFound)

	// Mixed raw + stored batch: a missing stored ref aborts before spending raw budget.
	rawGrant := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":1}`, http.StatusOK).Pairs[0]
	rawItem := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1024}`, rawGrant.GrantID)
	missing := storedItem(strings.Repeat("0", 32))
	controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[%s,%s],"available_value_bytes":2048}`, rawItem, missing)), http.StatusNotFound)
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	for _, g := range caps.LiveGrantTerms {
		if g.GrantID == rawGrant.GrantID && (g.RemainingRedemptions == nil || *g.RemainingRedemptions != 1) {
			t.Fatalf("missing stored item spent raw grant: %+v", g)
		}
	}

	// With allow_missing=true, raw succeeds and the missing stored item returns stored_missing.
	mixed := redeemItems(t, m, p, rawItem+","+missing, true, 66000, http.StatusOK)
	if len(mixed) != 2 || mixed[0].Value == nil || *mixed[0].Value != rawTestValue ||
		mixed[1].Value != nil || mixed[1].Error == nil || mixed[1].Error.Code != errcode.StoredMissing {
		t.Fatalf("mixed allow_missing = %+v", mixed)
	}
}

func TestTokenizeRetainedAllocationExactSize(t *testing.T) {
	m, c := reloadTestCore(t, storedConfig())
	p, _ := enrollTestPeer(t, m)

	escapedVal := strings.Repeat("\x01", secretpolicy.MaxStoredValueBytes)
	encEscaped, _ := json.Marshal(map[string]string{"value": escapedVal})
	if len(encEscaped) < 5*len(escapedVal) {
		t.Fatalf("expected multi-x JSON expansion for escaped value, got %d bytes", len(encEscaped))
	}
	idEsc, _ := storeSecret(t, m, p, escapedVal, "")
	idPlain, _ := storeSecret(t, m, p, strings.Repeat("a", secretpolicy.MaxStoredValueBytes), "")

	c.mu.Lock()
	escSlice, plainSlice, charged := c.stored[idEsc].value, c.stored[idPlain].value, c.storedBytes
	c.mu.Unlock()
	for name, sl := range map[string][]byte{"escaped": escSlice, "plain": plainSlice} {
		if len(sl) != secretpolicy.MaxStoredValueBytes || cap(sl) != secretpolicy.MaxStoredValueBytes {
			t.Fatalf("%s slice len=%d cap=%d, want exact %d", name, len(sl), cap(sl), secretpolicy.MaxStoredValueBytes)
		}
	}
	if charged != 2*secretpolicy.MaxStoredValueBytes {
		t.Fatalf("storedBytes = %d, want %d", charged, 2*secretpolicy.MaxStoredValueBytes)
	}
}

func TestTokenizeGlobalByteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
		c.mu.Lock()
		c.maxStoredBytes = 100
		c.mu.Unlock()

		pA, ownerA := enrollTestPeer(t, m)
		pB, _ := enrollTestPeer(t, m)

		id1, _ := storeSecret(t, m, pA, strings.Repeat("a", 60), "")
		id2, _ := storeSecret(t, m, pA, strings.Repeat("b", 40), "")

		// Budget full: another identity is refused without evicting A's values.
		if prob := controlProblem(t, control(m, t.Context(), pB, http.MethodPost, routeTokenize, `{"value":"x"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeCapacity {
			t.Fatalf("global budget problem = %+v", prob)
		}
		if redeemStored(t, m, pA, id1) != strings.Repeat("a", 60) {
			t.Fatal("global budget rejection evicted a stored secret")
		}

		// Deleting A's 40-byte secret frees capacity for B.
		if del := deleteStored(m, t.Context(), pA, id2); del.Code != http.StatusNoContent {
			t.Fatalf("delete status = %d", del.Code)
		}
		storeSecret(t, m, pB, strings.Repeat("c", 40), "")

		// Revoking A keeps A's secret, so the budget stays full; the owner
		// deleting it frees the 60 bytes.
		if err := m.RevokeIdentity(t.Context(), ownerA.ID(), concApprover, nil); err != nil {
			t.Fatal(err)
		}
		controlProblem(t, control(m, t.Context(), pB, http.MethodPost, routeTokenize, `{"value":"x"}`), http.StatusTooManyRequests)
		if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), "", concApprover, nil); err != nil || n != 1 {
			t.Fatalf("DeleteStoredSecrets = %d, %v", n, err)
		}
		storeSecret(t, m, pB, strings.Repeat("d", 60), "")

		if del := control(m, t.Context(), pB, http.MethodDelete, routeTokenize, ""); del.Code != http.StatusNoContent {
			t.Fatalf("delete all status = %d", del.Code)
		}
		c.mu.Lock()
		remaining, clients, creators := c.storedBytes, len(c.storedBytesByClient), len(c.storedByCreator)
		c.mu.Unlock()
		if remaining != 0 || clients != 0 || creators != 0 {
			t.Fatalf("after full cleanup: bytes=%d clients=%d creators=%d", remaining, clients, creators)
		}
	})
}

// The creator's grants take their terms from tokenize.lifetimes: each
// redemption restarts the idle timeout, the maximum ends them however they
// are used, and the secret outlives them.
func TestStoredCreatorGrantTerms(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := enrolled.Config(t, storedConfig(), time.Now())
		cfg.Tokenize.Lifetimes = config.LifetimeBounds{
			Idle: new(config.Lifetime(10 * time.Minute)),
			Max:  new(config.Lifetime(25 * time.Minute)),
		}
		m := newConcManager(t, cfg)
		p, _ := enrollTestPeer(t, m)
		id, out := storeSecret(t, m, p, "creator-terms", "")
		start := time.Now()

		terms := storedGrantTerms(t, m, p)
		redeem := terms["token:redeem bxref:stored/"+id]
		if redeem.Lifetime != "default" || redeem.AccessDuration != "10m" || redeem.MaxLifetime != "25m" || !redeem.Refresh ||
			redeem.ExpiresAt == nil || !redeem.ExpiresAt.Equal(start.Add(10*time.Minute)) || !out.GrantsExpireAt.Equal(start.Add(10*time.Minute)) ||
			redeem.Deadline == nil || !redeem.Deadline.Equal(start.Add(25*time.Minute)) {
			t.Fatalf("creator redeem grant = %+v (output %+v)", redeem, out)
		}

		// Each redemption restarts the idle timeout.
		for range 2 {
			time.Sleep(8 * time.Minute)
			redeemStored(t, m, p, id)
		}
		if got := storedGrantTerms(t, m, p)["token:redeem bxref:stored/"+id]; got.ExpiresAt == nil || !got.ExpiresAt.Equal(start.Add(25*time.Minute)) {
			t.Fatalf("after redemptions at 8m and 16m the grant = %+v, want expiry at 25m (capped by the maximum)", got)
		}
		// The unused token:delete grant ended after 10 idle minutes.
		if _, ok := storedGrantTerms(t, m, p)["token:delete bxref:stored/"+id]; ok {
			t.Fatal("the unused token:delete grant outlived its idle timeout")
		}

		// The maximum ends the redeem grant however it is used.
		time.Sleep(8 * time.Minute)
		redeemStored(t, m, p, id)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		requireStoredNeed(t, redeemStoredProblem(t, m, p, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)

		// The secret outlives both grants; getting access back needs a
		// human's approval.
		if views, err := m.StoredSecrets(t.Context()); err != nil || len(views) != 1 || len(views[0].Grants) != 0 {
			t.Fatalf("StoredSecrets = %+v, %v", views, err)
		}
		sub := rawRequest(t, m, p, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK)
		if sub.Status != RequestPending {
			t.Fatalf("creator re-request = %+v, want pending", sub)
		}
	})
}

// A grant on another agent's stored secret is an ordinary grant: asked
// for with the reference, approved by a human who sees who stored it and
// its description, with the usual lifetimes and revocation; the owner
// deleting the secret ends it.
func TestStoredShareRequestApproveRedeemRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		log := auditlog.New(&logs, 200)
		cfg := enrolled.Config(t, storedConfig(), time.Now())
		cfg.Access["stored"].Lifetimes = config.LifetimeBounds{Idle: new(config.Lifetime(10 * time.Minute)), Max: new(config.Lifetime(time.Hour))}
		m, err := newTestManager(t, cfg, log)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		pA, ownerA := enrollTestPeer(t, m)
		pB, ownerB := enrollTestPeer(t, m)
		id, _ := storeSecret(t, m, pA, storedCanary, "ShareDescription for the db")

		// A reference that names no stored secret is refused without a
		// request; so is anything but a full reference.
		missing := strings.Repeat("0", 32)
		r := control(m, t.Context(), pB, http.MethodPost, routeRequests,
			fmt.Sprintf(`{"pairs":[{"permission":"token:redeem","target":"bxref:stored/%s"}]}`, missing))
		if prob := controlProblem(t, r, http.StatusBadRequest); len(prob.Pairs) != 1 || prob.Pairs[0].Code != errcode.StoredMissing {
			t.Fatalf("request for a missing ref = %+v", prob)
		}
		for _, target := range []string{id, "bxref:own/" + id} {
			r := control(m, t.Context(), pB, http.MethodPost, routeRequests, fmt.Sprintf(`{"pairs":[{"permission":"token:redeem","target":%q}]}`, target))
			if prob := controlProblem(t, r, http.StatusBadRequest); len(prob.Pairs) != 1 || prob.Pairs[0].Code != errcode.InvalidPair {
				t.Fatalf("request for %q = %+v", target, prob)
			}
		}

		sub := rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK)
		if sub.Status != RequestPending || sub.Pairs[0].AccessDuration != "10m" || sub.Pairs[0].MaxLifetime != "1h" {
			t.Fatalf("share request = %+v", sub)
		}
		view, err := m.ApprovePageView(t.Context(), sub.PendingID)
		if err != nil || len(view.PairViews) != 1 || view.PairViews[0].StoredBy != ownerA.principal().Name() ||
			view.PairViews[0].StoredDescription != "ShareDescription for the db" || view.PairViews[0].StoredGone {
			t.Fatalf("approval view = %+v, %v", view, err)
		}
		approveRequest(t, m, sub.PendingID)
		if redeemStored(t, m, pB, id) != storedCanary {
			t.Fatal("approved share did not redeem")
		}
		// The share grant is redeem only.
		requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), pB, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)

		// Each redemption restarts its idle timeout.
		for range 2 {
			time.Sleep(8 * time.Minute)
			redeemStored(t, m, pB, id)
		}
		time.Sleep(11 * time.Minute)
		synctest.Wait()
		requireStoredNeed(t, redeemStoredProblem(t, m, pB, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)

		// An explicit lifetime within the maximum, then revocation.
		sub = rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s","lifetime":"45m","refresh":false}`, id), http.StatusOK)
		if sub.Pairs[0].AccessDuration != "45m" || sub.Pairs[0].Refresh {
			t.Fatalf("explicit lifetime request = %+v", sub)
		}
		rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s","lifetime":"2h"}`, id), http.StatusBadRequest)
		approveRequest(t, m, sub.PendingID)
		time.Sleep(30 * time.Minute)
		redeemStored(t, m, pB, id)
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var sessionB, grantB string
		for _, s := range snap.Sessions {
			if s.PrincipalID == ownerB.ID() && len(s.Grants) == 1 {
				sessionB, grantB = s.ID, s.Grants[0].ID
			}
		}
		if err := m.RevokeGrant(t.Context(), sessionB, grantB, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		requireStoredNeed(t, redeemStoredProblem(t, m, pB, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)

		// Shared again; the owner deleting the secret ends every grant on it.
		sub = rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK)
		approveRequest(t, m, sub.PendingID)
		redeemStored(t, m, pB, id)
		if del := deleteStored(m, t.Context(), pA, id); del.Code != http.StatusNoContent {
			t.Fatalf("owner delete = %d", del.Code)
		}
		if terms := storedGrantTerms(t, m, pB); len(terms) != 0 {
			t.Fatalf("B's grants after the owner deleted the secret = %+v", terms)
		}
		if prob := redeemStoredProblem(t, m, pB, id, http.StatusNotFound); prob.Code != errcode.StoredMissing {
			t.Fatalf("redeem after delete = %+v", prob)
		}

		// A pending request whose secret is deleted cannot be approved.
		id2, _ := storeSecret(t, m, pA, "second", "")
		sub = rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id2), http.StatusOK)
		ctx := approveCtxWithTerms(context.Background(), m, sub.PendingID)
		if del := deleteStored(m, t.Context(), pA, id2); del.Code != http.StatusNoContent {
			t.Fatalf("delete = %d", del.Code)
		}
		if view, err := m.ApprovePageView(t.Context(), sub.PendingID); err != nil || !view.PairViews[0].StoredGone {
			t.Fatalf("approval view after delete = %+v, %v", view, err)
		}
		if _, err := m.ApproveRequest(ctx, sub.PendingID, concApprover, nil); !errors.Is(err, ErrStoredSecretGone) {
			t.Fatalf("approving a deleted secret: %v", err)
		}

		// The audit log names the reference, owner, requester and approver
		// of each share, and never the description or the value.
		var shared, deleted int
		for _, e := range log.Tail() {
			attrs := map[string]string{}
			for _, a := range e.Attrs {
				attrs[a.Key] = a.Value
			}
			raw, _ := json.Marshal(e)
			if bytes.Contains(raw, []byte("ShareDescription")) || bytes.Contains(raw, []byte("StoredSecretCanary")) {
				t.Fatalf("audit entry holds the description or value: %s", raw)
			}
			switch e.Message {
			case "stored_secret_shared":
				if attrs["ref"] == id && attrs["owner"] == ownerA.ID() && attrs["principal_id"] == ownerB.ID() && attrs["actor"] == concApprover && attrs["permission"] == "token:redeem" {
					shared++
				}
			case "stored_secret_deleted":
				if attrs["ref"] == id && attrs["owner"] == ownerA.ID() && attrs["principal_id"] == ownerA.ID() && strings.HasPrefix(attrs["grant"], "gr_") {
					deleted++
				}
			}
		}
		if shared != 3 || deleted != 1 {
			t.Fatalf("audit: %d stored_secret_shared and %d stored_secret_deleted entries for the secret, want 3 and 1:\n%s", shared, deleted, logs.String())
		}
	})
}

// Revoking an agent or Revoke All ends grants, including grants on stored
// secrets, but keeps the secrets; the creator needs a human's approval to
// use them again. A secret also outlives its creator's enrollment.
func TestStoredSecretsSurviveRevokeAndEnrollmentEnd(t *testing.T) {
	for _, mode := range []string{"revoke identity", "revoke all", "release all", "leaf expiry"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
				pA, ownerA := enrollTestPeer(t, m)
				id, _ := storeSecret(t, m, pA, "survivor", "")
				// Another agent holds an approved grant on it.
				pB, _ := enrollTestPeer(t, m)
				approveRequest(t, m, rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK).PendingID)

				switch mode {
				case "revoke identity":
					if err := m.RevokeIdentity(t.Context(), ownerA.ID(), concApprover, nil); err != nil {
						t.Fatal(err)
					}
				case "revoke all":
					if _, err := m.RevokeAll(t.Context(), concApprover, nil); err != nil {
						t.Fatal(err)
					}
				case "release all":
					controlResult[releaseResult](t, control(m, t.Context(), pA, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
				case "leaf expiry":
					time.Sleep(time.Until(ownerA.principal().NotAfter()) + time.Second)
					synctest.Wait()
				}

				views, err := m.StoredSecrets(t.Context())
				if err != nil || len(views) != 1 || views[0].Ref != "bxref:stored/"+id {
					t.Fatalf("StoredSecrets after %s = %+v, %v", mode, views, err)
				}
				c.mu.Lock()
				value := string(c.stored[id].value)
				c.mu.Unlock()
				if value != "survivor" {
					t.Fatalf("value after %s = %q", mode, value)
				}
				if mode == "leaf expiry" {
					// Every certificate of that time has expired; an agent
					// enrolled now can still be granted the secret.
					pC, _ := enrollTestPeer(t, m)
					approveRequest(t, m, rawRequest(t, m, pC, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK).PendingID)
					if redeemStored(t, m, pC, id) != "survivor" {
						t.Fatal("a secret that outlived its creator's enrollment did not redeem")
					}
					return
				}
				requireStoredNeed(t, redeemStoredProblem(t, m, pA, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
				requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), pA, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
				if sub := rawRequest(t, m, pA, fmt.Sprintf(`{"permission":"token:delete","target":"bxref:stored/%s"}`, id), http.StatusOK); sub.Status != RequestPending {
					t.Fatalf("creator re-request after %s = %+v, want pending", mode, sub)
				}
				if mode == "revoke all" {
					requireStoredNeed(t, redeemStoredProblem(t, m, pB, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
				} else {
					redeemStored(t, m, pB, id)
				}
			})
		})
	}
}

func TestStoredSecretsRestoredWithoutAutomaticGrants(t *testing.T) {
	for _, mode := range []string{"lock", "restart", "expired", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := storedConfig()
				cfg.Access["stored"].Lifetimes = config.LifetimeBounds{Idle: new(config.Lifetime(10 * time.Minute))}
				m, c := reloadTestCore(t, cfg)
				creator, owner := enrollTestPeer(t, m)
				reader, _ := enrollTestPeer(t, m)
				id, ref := storeSecret(t, m, creator, storedCanary, "fixture description")
				sub := rawRequest(t, m, reader, fmt.Sprintf(`{"permission":"token:redeem","target":%q}`, ref.Ref), http.StatusOK)
				human := approveRequest(t, m, sub.PendingID)
				c.mu.Lock()
				raw, key := c.stored[id].value, &c.tokenized.key
				c.mu.Unlock()

				if mode == "revoked" {
					if _, err := m.RevokeAll(t.Context(), concApprover, nil); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "lock" {
					m.enrollment.Lock()
					redeemStoredProblem(t, m, creator, id, http.StatusServiceUnavailable)
				}
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(raw, make([]byte, len(raw))) || *key != [32]byte{} || c.storedBytes != 0 || len(c.stored) != 0 {
					t.Fatal("retained decrypted values or working key")
				}
				if mode == "expired" {
					time.Sleep(11 * time.Minute)
				}
				restarted, err := NewUnlocked(cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer restarted.Close()
				view := listStored(t, restarted, creator)
				if len(view) != 1 || view[0].Ref != ref.Ref || view[0].Description != "fixture description" || view[0].StoredBy != owner.principal().Name() {
					t.Fatal("lost the stored reference or its metadata")
				}
				rc := restarted.core
				rc.mu.Lock()
				usage, total, client := rc.storedByCreator[owner.ID()], rc.storedBytes, rc.storedBytesByClient[enrolled.Client]
				rc.mu.Unlock()
				if usage != (storedUsage{1, len(storedCanary)}) || total != usage.bytes || client != total {
					t.Fatal("did not rebuild the per-identity, client and total budgets")
				}
				requireStoredNeed(t, redeemStoredProblem(t, restarted, creator, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
				requireStoredNeed(t, controlProblem(t, deleteStored(restarted, t.Context(), creator, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
				if mode == "revoked" || mode == "expired" {
					redeemStoredProblem(t, restarted, reader, id, http.StatusForbidden)
					return
				}
				grants := storedGrantTerms(t, restarted, reader)
				if len(grants) != 1 || grants["token:redeem "+ref.Ref].GrantID != human.GrantID || redeemStored(t, restarted, reader, id) != storedCanary {
					t.Fatal("did not restore exactly the live human approval")
				}
			})
		})
	}
}

// A reload keeps the creator's grants (no access rule covers them) and
// revokes share grants the new policy no longer allows.
func TestStoredGrantsOnReload(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	pA, _ := enrollTestPeer(t, m)
	pB, _ := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, pA, "reload-survivor", "")
	approveRequest(t, m, rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK).PendingID)

	next := *m.Config()
	next.CredentialGroups = maps.Clone(next.CredentialGroups)
	next.Access = maps.Clone(next.Access)
	delete(next.CredentialGroups, "stored")
	delete(next.Access, "stored")
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	redeemStored(t, m, pA, id)
	if len(storedGrantTerms(t, m, pA)) != 2 {
		t.Fatal("reload ended the creator's grants")
	}
	redeemStoredProblem(t, m, pB, id, http.StatusForbidden)
}

// GET /gw/v1/tokenize lists what the caller stored or holds a grant on,
// with every live grant and when it ends, never values; other agents'
// grant IDs are left out.
func TestTokenizeList(t *testing.T) {
	m := newConcManager(t, storedConfig())
	pA, ownerA := enrollTestPeer(t, m)
	pB, ownerB := enrollTestPeer(t, m)
	pC, _ := enrollTestPeer(t, m)
	idA, outA := storeSecret(t, m, pA, "list-a", "Shared one")
	idOther, _ := storeSecret(t, m, pC, "list-c", "not shared")
	approveRequest(t, m, rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, idA), http.StatusOK).PendingID)
	redeemStored(t, m, pB, idA)

	listA := listStored(t, m, pA)
	if len(listA) != 1 || listA[0].Ref != "bxref:stored/"+idA || listA[0].StoredBy != ownerA.principal().Name() ||
		listA[0].Description != "Shared one" || listA[0].Size != len("list-a") || listA[0].LastUsedAt.IsZero() || len(listA[0].Grants) != 3 {
		t.Fatalf("A's list = %+v", listA)
	}
	for _, g := range listA[0].Grants {
		mine := g.Agent == ownerA.principal().Name()
		if mine != g.Creator || mine != (g.GrantID != "") || g.ExpiresAt.IsZero() || !g.Refresh ||
			(!mine && (g.Agent != ownerB.principal().Name() || g.Permission != secretpolicy.PermTokenRedeem)) {
			t.Fatalf("A's view of grant %+v", g)
		}
		if mine && g.GrantID != outA.RedeemGrant && g.GrantID != outA.DeleteGrant {
			t.Fatalf("A's grant id %q", g.GrantID)
		}
	}
	listB := listStored(t, m, pB)
	if len(listB) != 1 || listB[0].Ref != "bxref:stored/"+idA || len(listB[0].Grants) != 3 {
		t.Fatalf("B's list = %+v", listB)
	}
	raw := control(m, t.Context(), pB, http.MethodGet, routeTokenize, "").Body.String()
	for _, forbidden := range []string{"list-a", "list-c", idOther, outA.RedeemGrant, outA.DeleteGrant} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("B's list holds %q: %s", forbidden, raw)
		}
	}
	if controlProblem(t, control(m, t.Context(), pA, http.MethodGet, routeTokenize+"?all=1", ""), http.StatusBadRequest).Code != errcode.InvalidQuery {
		t.Fatal("list accepted a query")
	}
}

// The owner UI lists every stored secret with its grants and deletes one
// or all of an agent's secrets with gateway:revoke; values never leave.
func TestStoredSecretsOwnerView(t *testing.T) {
	// Owner actions are logged asynchronously: the writer must be safe to
	// read while the drainer writes.
	logs := &lockedBuffer{}
	log := auditlog.New(logs, 100)
	m, err := newTestManager(t, enrolled.Config(t, storedConfig(), time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	pA, ownerA := enrollTestPeer(t, m)
	pB, ownerB := enrollTestPeer(t, m)
	idA1, _ := storeSecret(t, m, pA, "OwnerViewValue-a1", "first")
	idA2, _ := storeSecret(t, m, pA, "OwnerViewValue-a2", "")
	idB, _ := storeSecret(t, m, pB, "OwnerViewValue-b", "")
	approveRequest(t, m, rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, idA1), http.StatusOK).PendingID)

	views, err := m.StoredSecrets(t.Context())
	if err != nil || len(views) != 3 {
		t.Fatalf("StoredSecrets = %+v, %v", views, err)
	}
	raw, _ := json.Marshal(views)
	if bytes.Contains(raw, []byte("OwnerViewValue")) {
		t.Fatal("the owner view holds a value")
	}
	first := views[slices.IndexFunc(views, func(v StoredSecretView) bool { return v.Ref == "bxref:stored/"+idA1 })]
	if first.CreatorID != ownerA.ID() || first.Description != "first" || len(first.Grants) != 3 ||
		!slices.ContainsFunc(first.Grants, func(g StoredGrantView) bool { return g.PrincipalID == ownerB.ID() && !g.Creator }) {
		t.Fatalf("owner view of the shared secret = %+v", first)
	}

	if _, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), idA1, "mallory", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("delete without gateway:revoke: %v", err)
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), idA1, concApprover, nil); err != nil || n != 1 {
		t.Fatalf("delete one = %d, %v", n, err)
	}
	if terms := storedGrantTerms(t, m, pB); len(terms) != 2 {
		t.Fatalf("B's grants after the owner deleted A's secret = %+v", terms)
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), "", concApprover, nil); err != nil || n != 1 {
		t.Fatalf("delete all of A = %d, %v", n, err)
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), idA2, concApprover, nil); err != nil || n != 0 {
		t.Fatalf("deleting a deleted secret = %d, %v", n, err)
	}
	views, _ = m.StoredSecrets(t.Context())
	if len(views) != 1 || views[0].Ref != "bxref:stored/"+idB {
		t.Fatalf("after deletes = %+v", views)
	}
	// Owner actions are logged asynchronously.
	var byOwner int
	for deadline := time.Now().Add(5 * time.Second); byOwner != 2 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		byOwner = 0
		for _, e := range log.Tail() {
			if e.Message == "stored_secret_deleted_by_owner" {
				byOwner++
			}
		}
	}
	if byOwner != 2 || strings.Contains(logs.String(), "OwnerViewValue") || strings.Contains(logs.String(), `"first"`) {
		t.Fatalf("audit: %d owner deletes\n%s", byOwner, logs.String())
	}
}

func TestTokenizeCapPerIdentity(t *testing.T) {
	m := newConcManager(t, storedConfig())
	p, _ := enrollTestPeer(t, m)
	ids := make([]string, 0, maxStoredPerIdentity)
	for i := range maxStoredPerIdentity {
		id, _ := storeSecret(t, m, p, fmt.Sprintf("val-%d", i), "")
		ids = append(ids, id)
	}
	if prob := controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeTokenize, `{"value":"overflow"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeLimit {
		t.Fatalf("65th tokenize problem = %+v", prob)
	}
	if res := deleteStored(m, t.Context(), p, ids[0]); res.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", res.Code)
	}
	storeSecret(t, m, p, "val-new", "")
}

type blockingBodyReader struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	r       *strings.Reader
}

func (b *blockingBodyReader) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.r.Read(p)
}

// A tokenize admitted before the owner revokes the identity is fenced: it
// stores nothing and gives no grant.
func TestTokenizeFencedByRevoke(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	p, owner := enrollTestPeer(t, m)
	body := &blockingBodyReader{entered: make(chan struct{}), release: make(chan struct{}), r: strings.NewReader(`{"value":"must-not-install"}`)}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeTokenize, body)
		req.TLS = p.TLS
		m.AgentHandler().ServeHTTP(rec, req)
	}()
	<-body.entered
	storeSecret(t, m, p, "before-revoke", "")
	if err := m.RevokeIdentity(t.Context(), owner.ID(), concApprover, nil); err != nil {
		t.Fatal(err)
	}
	close(body.release)
	<-done
	if rec.Code != http.StatusConflict {
		t.Fatalf("pre-admitted tokenize = %d %s, want 409", rec.Code, rec.Body)
	}
	c.mu.Lock()
	n := len(c.stored)
	c.mu.Unlock()
	if n != 1 || len(storedGrantTerms(t, m, p)) != 0 {
		t.Fatalf("fenced tokenize installed something: %d secrets", n)
	}
}

func TestTokenizeGWVersionCheck(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	p, _ := enrollTestPeer(t, m)
	h := m.AgentHandler()

	send := func(method, path, body string, authed bool, ua string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+path, strings.NewReader(body))
		if authed {
			req.TLS = p.TLS
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	want426 := func(rec *httptest.ResponseRecorder, label string) {
		t.Helper()
		want := "Upgrade bx to " + gwcompat.Minimum + " or later.\n"
		if rec.Code != http.StatusUpgradeRequired || rec.Body.String() != want || rec.Header().Get(gwcompat.MinimumHeader) != gwcompat.Minimum {
			t.Fatalf("%s: got HTTP %d hdr=%v body=%q, want 426 %q", label, rec.Code, rec.Header(), rec.Body.String(), want)
		}
	}
	wantDenial := func(rec *httptest.ResponseRecorder, wantStatus int, label string) {
		t.Helper()
		if rec.Code != wantStatus || rec.Header().Get(gwcompat.MinimumHeader) != "" {
			t.Fatalf("%s: got HTTP %d hdr=%v body=%q, want %d without %s", label, rec.Code, rec.Header(), rec.Body.String(), wantStatus, gwcompat.MinimumHeader)
		}
	}

	// Unauthenticated and invalid requests keep their normal denials.
	wantDenial(send(http.MethodPost, routeTokenize, `{"value":"x"}`, false, "gw/v0.1.0"), http.StatusUnauthorized, "unauth POST")
	wantDenial(send(http.MethodDelete, routeTokenize, "", false, "gw/v0.1.0"), http.StatusUnauthorized, "unauth DELETE all")
	wantDenial(send(http.MethodPost, routeTokenize, `{"value":""}`, true, "gw/v0.1.0"), http.StatusBadRequest, "invalid POST")
	wantDenial(send(http.MethodDelete, routeTokenize+"/not-an-id", "", true, "gw/v0.1.0"), http.StatusNotFound, "malformed DELETE ref")

	// Outdated authenticated POST /gw/v1/tokenize returns 426 and stores nothing.
	want426(send(http.MethodPost, routeTokenize, `{"value":"must-not-store"}`, true, "gw/v0.1.0"), "outdated POST")
	c.mu.Lock()
	storedBytes := c.storedBytes
	c.mu.Unlock()
	if storedBytes != 0 {
		t.Fatalf("outdated POST stored %d bytes, want 0", storedBytes)
	}

	id, _ := storeSecret(t, m, p, "still-here", "")
	want426(send(http.MethodDelete, routeTokenize+"/"+id, "", true, "gw/v0.1.0"), "outdated DELETE ref")
	want426(send(http.MethodDelete, routeTokenize, "", true, "gw/v0.1.0"), "outdated DELETE all")
	want426(send(http.MethodGet, routeTokenize, "", true, "gw/v0.1.0"), "outdated list")
	want426(send(http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, storedItem(id)), true, "gw/v0.1.0"), "outdated redeem")
	if redeemStored(t, m, p, id) != "still-here" {
		t.Fatal("secret damaged by rejected outdated client")
	}
}

func TestTokenizePerClientShareAndPerIdentityByteCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := enrolled.Config(t, storedConfig(), time.Now())
		tokB := "gwc_tokenize_client_b_000000000000000000000000A"
		cfg.Clients["client-b"] = config.ClientConfig{TokenHash: config.HashClientToken(tokB)}
		cfg.AgentIdentity.EnrollRateLimit = 100
		m, err := NewUnlocked(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		c := m.core
		// 4 MiB global across 2 clients -> 2 MiB fair share per client, 1 MiB max per identity.
		c.mu.Lock()
		c.maxStoredBytes = 4 << 20
		c.mu.Unlock()

		enrollFor := func(tok, slug string) (*http.Request, Identity) {
			t.Helper()
			time.Sleep(time.Second)
			req, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, tok)
			id, err := m.Admit(req)
			if err != nil {
				t.Fatalf("Admit(%s): %v", slug, err)
			}
			return req, id
		}
		maxValue := strings.Repeat("s", secretpolicy.MaxStoredValueBytes)
		perIdentity := maxStoredBytesPerIdentity / secretpolicy.MaxStoredValueBytes

		pA1, idA1 := enrollFor(enrolled.Token, "a1")
		for range perIdentity {
			storeSecret(t, m, pA1, maxValue, "")
		}
		if prob := controlProblem(t, control(m, t.Context(), pA1, http.MethodPost, routeTokenize, `{"value":"x"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeCapacity {
			t.Fatalf("per-identity byte cap problem = %+v", prob)
		}
		pA2, idA2 := enrollFor(enrolled.Token, "a2")
		for range perIdentity {
			storeSecret(t, m, pA2, maxValue, "")
		}
		pA3, _ := enrollFor(enrolled.Token, "a3")
		if prob := controlProblem(t, control(m, t.Context(), pA3, http.MethodPost, routeTokenize, `{"value":"x"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeCapacity {
			t.Fatalf("per-client share problem = %+v", prob)
		}

		// client-b still has its full share.
		pB1, _ := enrollFor(tokB, "b1")
		var lastB string
		for range perIdentity {
			lastB, _ = storeSecret(t, m, pB1, maxValue, "")
		}
		if len(redeemStored(t, m, pB1, lastB)) != secretpolicy.MaxStoredValueBytes {
			t.Fatal("client-b redeem failed under client-a exhaustion")
		}

		// Revoking A1 and A2 keeps their secrets; deleting them on the
		// owner page frees client-a's share.
		for _, id := range []Identity{idA1, idA2} {
			if err := m.RevokeIdentity(t.Context(), id.ID(), concApprover, nil); err != nil {
				t.Fatal(err)
			}
		}
		controlProblem(t, control(m, t.Context(), pA3, http.MethodPost, routeTokenize, `{"value":"x"}`), http.StatusTooManyRequests)
		for _, id := range []Identity{idA1, idA2} {
			if _, err := m.DeleteStoredSecrets(t.Context(), id.ID(), "", concApprover, nil); err != nil {
				t.Fatal(err)
			}
		}
		c.mu.Lock()
		aBytes := c.storedBytesByClient[enrolled.Client]
		c.mu.Unlock()
		if aBytes != 0 {
			t.Fatalf("client-a tracked bytes after delete = %d, want 0", aBytes)
		}
		storeSecret(t, m, pA3, "recovered", "")
	})
}

// bx tokenize --list never shows the grants of a session past its
// deadline as live, even before that session's expiry timer has run.
func TestTokenizeListSkipsEndedSessions(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	pA, ownerA := enrollTestPeer(t, m)
	pB, ownerB := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, pA, "list-liveness", "")
	approveRequest(t, m, rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK).PendingID)

	// A's session has reached its deadline; its timer has not fired yet.
	c.mu.Lock()
	c.active[ownerA.ID()].deadline = c.now().UTC().Add(-time.Second)
	c.mu.Unlock()

	list := listStored(t, m, pB)
	if len(list) != 1 {
		t.Fatalf("B's list = %+v", list)
	}
	for _, g := range list[0].Grants {
		if g.Agent != ownerB.principal().Name() {
			t.Fatalf("B's list shows a grant of an ended session: %+v", g)
		}
	}
	if len(list[0].Grants) != 1 {
		t.Fatalf("B's list = %+v, want only B's grant", list[0].Grants)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// An approval-free token:redeem or token:delete rule is the operator's
// choice (rule 54): bx add with a valid reference grants the pair at once,
// a reference that names nothing is refused, and nothing is ever standing
// access, since only a request can name the reference.
func TestStoredApprovalFreeRuleGrantsInstantly(t *testing.T) {
	// The operator's YAML, validated as Baxter loads it.
	const manual = `  stored-secrets: ["user:alice"]` + "\n"
	raw := string(examplegateway.Filled(t, filepath.Join("..", "..")))
	if !strings.Contains(raw, manual) {
		t.Fatal("examples/baxter.yaml lacks the stored-secrets access entry")
	}
	cfg, err := config.ParseStrict([]byte(strings.Replace(raw, manual, "  stored-secrets: none\n", 1)))
	if err != nil {
		t.Fatalf("an approval-free stored secret rule is refused: %v", err)
	}
	cfg.Agent.HTTPSOrigin = enrolled.Origin
	cfg.Cloudflare = nil // no upstream in this test
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	log := auditlog.New(io.Discard, 200)
	m, err := newTestManager(t, enrolled.Config(t, cfg, time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	c := m.core
	pA, ownerA := enrollTestPeer(t, m)
	pB, ownerB := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, pA, storedCanary, "")

	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), pB, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	for _, perm := range []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete} {
		if !slices.Contains(caps.Instant, config.RuleSummary{Permission: perm}) ||
			slices.ContainsFunc(caps.Standing, func(r config.RuleSummary) bool { return r.Permission == perm }) {
			t.Fatalf("caps standing %v instant %v, want %s instant", caps.Standing, caps.Instant, perm)
		}
	}

	// Without bx add there is no access, standing or otherwise.
	prob := redeemStoredProblem(t, m, pB, id, http.StatusForbidden)
	requireStoredNeed(t, prob, secretpolicy.PermTokenRedeem, id)
	if prob.Need[0].Standing {
		t.Fatal("the missing grant is described as standing access")
	}

	// bx add with a valid reference is granted at once, with normal terms.
	sub := rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK)
	if sub.Status != RequestApproved || len(sub.Pairs) != 1 || sub.Pairs[0].GrantID == "" || sub.Pairs[0].Disposition == "standing" {
		t.Fatalf("approval-free share request = %+v, want an instant grant", sub)
	}
	if redeemStored(t, m, pB, id) != storedCanary {
		t.Fatal("the instant grant did not redeem")
	}
	// The share is audited like an approved one, with policy:none as the
	// actor and the client attached (the agent's own log ring).
	var shared int
	for _, e := range log.Tail() {
		attrs := map[string]string{}
		for _, a := range e.Attrs {
			attrs[a.Key] = a.Value
		}
		if e.Message == "stored_secret_auto_shared" && attrs["ref"] == id && attrs["owner"] == ownerA.ID() &&
			attrs["principal_id"] == ownerB.ID() && attrs["permission"] == secretpolicy.PermTokenRedeem &&
			attrs["actor"] == "policy:none" && attrs["grant"] == sub.Pairs[0].GrantID && attrs["client"] == enrolled.Client {
			shared++
		}
	}
	if shared != 1 {
		t.Fatalf("%d stored_secret_auto_shared entries, want 1: %+v", shared, log.Tail())
	}
	// It is a grant: bx rm ends it.
	rel := controlResult[releaseResult](t, control(m, t.Context(), pB, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
	if len(rel.ReleasedGrantIDs) != 1 || rel.ReleasedGrantIDs[0] != sub.Pairs[0].GrantID {
		t.Fatalf("release = %+v", rel)
	}
	redeemStoredProblem(t, m, pB, id, http.StatusForbidden)

	// A reference that names nothing is refused.
	r := control(m, t.Context(), pB, http.MethodPost, routeRequests,
		fmt.Sprintf(`{"pairs":[{"permission":"token:redeem","target":"bxref:stored/%s"}]}`, strings.Repeat("0", 32)))
	if prob := controlProblem(t, r, http.StatusBadRequest); len(prob.Pairs) != 1 || prob.Pairs[0].Code != errcode.StoredMissing {
		t.Fatalf("request for a missing ref = %+v", prob)
	}

	// No standing record exists for any identity.
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.sessionsByID {
		for _, g := range s.grants {
			if g.isStanding() {
				t.Fatalf("standing record %+v", g.standing)
			}
		}
	}
}
