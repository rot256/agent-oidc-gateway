package credservice

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func tokenizePost(t *testing.T, m *Manager, p *http.Request, body string, status int) tokenizeOutput {
	t.Helper()
	r := control(m, t.Context(), p, http.MethodPost, routeTokenize, body)
	if status != http.StatusOK {
		controlProblem(t, r, status)
		return tokenizeOutput{}
	}
	return controlResult[tokenizeOutput](t, r, status)
}

func TestTokenizeRoundTripCrossIdentityAndDelete(t *testing.T) {
	const canary = "OwnSecretCanary-98765\nline2 'quotes' λ\n"
	m := newConcManager(t, rawConfig())
	pA, _ := enrollTestPeer(t, m)
	pB, _ := enrollTestPeer(t, m)

	// Unauthenticated requests are rejected.
	tokenizePost(t, m, nil, `{"value":"abc"}`, http.StatusUnauthorized)

	// Two tokenized secrets get distinct id-only references.
	defOut := tokenizePost(t, m, pA, `{"value":"first-secret"}`, http.StatusOK)
	defID, ok := strings.CutPrefix(defOut.Ref, "gwref:own/")
	if !ok || secretpolicy.ValidateOwnTokenRef(defID) != nil {
		t.Fatalf("unexpected ref: %q", defOut.Ref)
	}

	payload, _ := json.Marshal(map[string]string{"value": canary})
	out := tokenizePost(t, m, pA, string(payload), http.StatusOK)
	ownID, ok := strings.CutPrefix(out.Ref, "gwref:own/")
	if !ok || secretpolicy.ValidateOwnTokenRef(ownID) != nil {
		t.Fatalf("unexpected ref: %q", out.Ref)
	}

	// Owner redeems repeatedly with no approval and no budget consumption.
	ownItem := fmt.Sprintf(`{"own":%q,"max_value_bytes":65536}`, ownID)
	for range 3 {
		res := redeemItems(t, m, pA, ownItem, false, 65536, http.StatusOK)
		if len(res) != 1 || res[0].Value == nil || *res[0].Value != canary || res[0].Error != nil {
			t.Fatalf("unexpected redeem result: %+v", res)
		}
	}

	// Another identity cannot redeem or delete it.
	rB := control(m, t.Context(), pB, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, ownItem))
	probB := controlProblem(t, rB, http.StatusNotFound)
	if probB.Code != "own_missing" || strings.Contains(rB.Body.String(), canary) {
		t.Fatalf("other identity redeem = %+v", probB)
	}
	resBAllow := redeemItems(t, m, pB, ownItem, true, 65536, http.StatusOK)
	if len(resBAllow) != 1 || resBAllow[0].Value != nil || resBAllow[0].Error == nil || resBAllow[0].Error.Code != "own_missing" {
		t.Fatalf("other identity allow_missing = %+v", resBAllow)
	}
	controlProblem(t, control(m, t.Context(), pB, http.MethodDelete, routeTokenize+"/"+ownID, ""), http.StatusNotFound)

	// Owner can still redeem after B's failed delete attempt.
	res := redeemItems(t, m, pA, ownItem, false, 65536, http.StatusOK)
	if len(res) != 1 || res[0].Value == nil || *res[0].Value != canary {
		t.Fatalf("owner redeem after B delete failed: %+v", res)
	}

	// Owner deletes the single secret; second delete and redeem both return 404.
	delRes := control(m, t.Context(), pA, http.MethodDelete, routeTokenize+"/"+ownID, "")
	if delRes.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 204", delRes.Code)
	}
	controlProblem(t, control(m, t.Context(), pA, http.MethodDelete, routeTokenize+"/"+ownID, ""), http.StatusNotFound)
	controlProblem(t, control(m, t.Context(), pA, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, ownItem)), http.StatusNotFound)

	// First secret is still alive until DELETE /gw/v1/tokenize removes all.
	defItem := fmt.Sprintf(`{"own":%q,"max_value_bytes":65536}`, defID)
	redeemItems(t, m, pA, defItem, false, 65536, http.StatusOK)
	delAll := control(m, t.Context(), pA, http.MethodDelete, routeTokenize, "")
	if delAll.Code != http.StatusNoContent {
		t.Fatalf("delete all status = %d, want 204", delAll.Code)
	}
	controlProblem(t, control(m, t.Context(), pA, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, defItem)), http.StatusNotFound)

	// Method checks advertise allowed methods.
	getRoot := control(m, t.Context(), pA, http.MethodGet, routeTokenize, "")
	if getRoot.Code != http.StatusMethodNotAllowed || getRoot.Header().Get("Allow") != "POST, DELETE" {
		t.Fatalf("GET /tokenize = %d Allow=%q", getRoot.Code, getRoot.Header().Get("Allow"))
	}
	getItem := control(m, t.Context(), pA, http.MethodGet, routeTokenize+"/"+ownID, "")
	if getItem.Code != http.StatusMethodNotAllowed || getItem.Header().Get("Allow") != "DELETE" {
		t.Fatalf("GET /tokenize/{ref} = %d Allow=%q", getItem.Code, getItem.Header().Get("Allow"))
	}
}

func TestTokenizeSizeLimitsValidationAndMixedRawBatch(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)

	// Exact 64 KiB succeeds, including worst-case JSON-escaped control bytes.
	exact64K := strings.Repeat("\x01", secretpolicy.MaxOwnTokenValueBytes)
	encodedExact, _ := json.Marshal(map[string]string{"value": exact64K})
	out := tokenizePost(t, m, p, string(encodedExact), http.StatusOK)
	ownID := strings.TrimPrefix(out.Ref, "gwref:own/")
	res := redeemItems(t, m, p, fmt.Sprintf(`{"own":%q,"max_value_bytes":65536}`, ownID), false, 65536, http.StatusOK)
	if len(res) != 1 || res[0].Value == nil || *res[0].Value != exact64K {
		t.Fatal("64 KiB escaped secret did not round trip")
	}

	// 64 KiB + 1 byte is rejected with 413.
	over64K, _ := json.Marshal(map[string]string{"value": strings.Repeat("a", secretpolicy.MaxOwnTokenValueBytes+1)})
	tokenizePost(t, m, p, string(over64K), http.StatusRequestEntityTooLarge)
	// Exceeding the HTTP body limit is also 413.
	tokenizePost(t, m, p, strings.Repeat(" ", maxTokenizeRequestBytes+1), http.StatusRequestEntityTooLarge)

	// Validation errors, including legacy "name" field.
	for _, bad := range []string{
		`{}`,
		`{"value":""}`,
		`{"value":null}`,
		`{"value":123}`,
		`{"name":"","value":"x"}`,
		`{"name":"db-pass","value":"x"}`,
		`{"name":null,"value":"x"}`,
		`{"value":"has\u0000nul"}`,
		`{"value":"ok","extra":"nope"}`,
	} {
		tokenizePost(t, m, p, bad, http.StatusBadRequest)
	}

	// Redeem selector validation: cannot combine secret+own, own+grant, or use legacy <name>-<id> refs.
	for _, bad := range []string{
		`{"items":[{"max_value_bytes":16}],"available_value_bytes":16}`,
		fmt.Sprintf(`{"items":[{"secret":"deploy","own":%q,"max_value_bytes":16}],"available_value_bytes":16}`, ownID),
		fmt.Sprintf(`{"items":[{"own":%q,"grant":"gr_%s","max_value_bytes":16}],"available_value_bytes":16}`, ownID, strings.Repeat("a", 64)),
		`{"items":[{"own":"not-a-valid-ref","max_value_bytes":16}],"available_value_bytes":16}`,
		fmt.Sprintf(`{"items":[{"own":"secret-%s","max_value_bytes":16}],"available_value_bytes":16}`, ownID),
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, bad), http.StatusBadRequest)
	}
	// DELETE rejects legacy <name>-<id> refs without matching the stored id.
	controlProblem(t, control(m, t.Context(), p, http.MethodDelete, routeTokenize+"/secret-"+ownID, ""), http.StatusNotFound)

	// Mixed raw + own batch: a missing own ref aborts before spending raw budget.
	rawGrant := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":1}`, http.StatusOK).Pairs[0]
	rawItem := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1024}`, rawGrant.GrantID)
	missingOwn := fmt.Sprintf(`{"own":%q,"max_value_bytes":1024}`, strings.Repeat("0", 32))
	controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[%s,%s],"available_value_bytes":2048}`, rawItem, missingOwn)), http.StatusNotFound)

	// Raw grant must still have its 1 redemption remaining.
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 1 || caps.LiveGrantTerms[0].RemainingRedemptions == nil || *caps.LiveGrantTerms[0].RemainingRedemptions != 1 {
		t.Fatalf("missing own item spent raw grant: %+v", caps.LiveGrantTerms)
	}

	// With allow_missing=true, raw succeeds and missing own returns own_missing.
	mixed := redeemItems(t, m, p, rawItem+","+missingOwn, true, 2048, http.StatusOK)
	if len(mixed) != 2 || mixed[0].Value == nil || *mixed[0].Value != rawTestValue ||
		mixed[1].Value != nil || mixed[1].Error == nil || mixed[1].Error.Code != "own_missing" {
		t.Fatalf("mixed allow_missing = %+v", mixed)
	}
}

func TestTokenizeRetainedAllocationExactSize(t *testing.T) {
	m, c := reloadTestCore(t, rawConfig())
	p, owner := enrollTestPeer(t, m)

	escapedVal := strings.Repeat("\x01", secretpolicy.MaxOwnTokenValueBytes)
	unescapedVal := strings.Repeat("a", secretpolicy.MaxOwnTokenValueBytes)

	encEscaped, _ := json.Marshal(map[string]string{"value": escapedVal})
	encUnescaped, _ := json.Marshal(map[string]string{"value": unescapedVal})
	if len(encEscaped) < 5*len(escapedVal) {
		t.Fatalf("expected multi-x JSON expansion for escaped value, got %d bytes", len(encEscaped))
	}

	outEsc := tokenizePost(t, m, p, string(encEscaped), http.StatusOK)
	outPlain := tokenizePost(t, m, p, string(encUnescaped), http.StatusOK)
	idEsc := strings.TrimPrefix(outEsc.Ref, "gwref:own/")
	idPlain := strings.TrimPrefix(outPlain.Ref, "gwref:own/")

	c.mu.Lock()
	b := c.ownTokens[owner.ID()]
	escSlice := b.tokens[idEsc]
	plainSlice := b.tokens[idPlain]
	charged := c.ownTokenBytes
	c.mu.Unlock()

	for name, sl := range map[string][]byte{"escaped": escSlice, "plain": plainSlice} {
		if len(sl) != secretpolicy.MaxOwnTokenValueBytes || cap(sl) != secretpolicy.MaxOwnTokenValueBytes {
			t.Fatalf("%s slice len=%d cap=%d, want exact %d", name, len(sl), cap(sl), secretpolicy.MaxOwnTokenValueBytes)
		}
	}
	if charged != 2*secretpolicy.MaxOwnTokenValueBytes {
		t.Fatalf("ownTokenBytes = %d, want %d", charged, 2*secretpolicy.MaxOwnTokenValueBytes)
	}
}

func TestTokenizeGlobalByteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := enrolled.Config(t, rawConfig(), time.Now())
		m, c := reloadTestCore(t, cfg)
		c.mu.Lock()
		c.maxOwnTokenBytes = 100
		c.mu.Unlock()

		pA, ownerA := enrollTestPeer(t, m)
		pB, _ := enrollTestPeer(t, m)

		out1 := tokenizePost(t, m, pA, fmt.Sprintf(`{"value":%q}`, strings.Repeat("a", 60)), http.StatusOK)
		out2 := tokenizePost(t, m, pA, fmt.Sprintf(`{"value":%q}`, strings.Repeat("b", 40)), http.StatusOK)
		id1 := strings.TrimPrefix(out1.Ref, "gwref:own/")
		id2 := strings.TrimPrefix(out2.Ref, "gwref:own/")

		// Budget full: another identity is rejected without evicting A's live values.
		rFull := control(m, t.Context(), pB, http.MethodPost, routeTokenize, `{"value":"x"}`)
		if prob := controlProblem(t, rFull, http.StatusTooManyRequests); prob.Code != "tokenize_capacity" {
			t.Fatalf("global budget problem = %+v", prob)
		}
		resA := redeemItems(t, m, pA, fmt.Sprintf(`{"own":%q,"max_value_bytes":100}`, id1), false, 100, http.StatusOK)
		if len(resA) != 1 || resA[0].Value == nil || *resA[0].Value != strings.Repeat("a", 60) {
			t.Fatal("global budget rejection evicted live secret")
		}

		// Freeing A's 40-byte entry releases capacity for B.
		if del := control(m, t.Context(), pA, http.MethodDelete, routeTokenize+"/"+id2, ""); del.Code != http.StatusNoContent {
			t.Fatalf("delete status = %d", del.Code)
		}
		outB := tokenizePost(t, m, pB, fmt.Sprintf(`{"value":%q}`, strings.Repeat("c", 40)), http.StatusOK)
		idB := strings.TrimPrefix(outB.Ref, "gwref:own/")

		// Revoking A releases A's remaining 60 bytes so B can store 60 more.
		if err := m.RevokeIdentity(t.Context(), ownerA.ID(), concApprover, nil); err != nil {
			t.Fatal(err)
		}
		outB2 := tokenizePost(t, m, pB, fmt.Sprintf(`{"value":%q}`, strings.Repeat("d", 60)), http.StatusOK)
		idB2 := strings.TrimPrefix(outB2.Ref, "gwref:own/")

		// Delete all for B brings global byte count back to 0.
		if del := control(m, t.Context(), pB, http.MethodDelete, routeTokenize, ""); del.Code != http.StatusNoContent {
			t.Fatalf("delete all status = %d", del.Code)
		}
		c.mu.Lock()
		remaining := c.ownTokenBytes
		c.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("ownTokenBytes = %d after full cleanup, want 0 (refs %s, %s)", remaining, idB, idB2)
		}
	})
}

func TestTokenizePreservedAcrossReleaseAllAndSessionLimitReduction(t *testing.T) {
	cfg := enrolled.Config(t, rawConfig(), time.Now())
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	client := cfg.Clients[enrolled.Client]
	client.MaxSessions = 2
	cfg.Clients[enrolled.Client] = client

	m, c := reloadTestCore(t, cfg)
	pA, ownerA := enrollTestPeer(t, m)
	pB, _ := enrollTestPeer(t, m)

	// Both identities hold live grants; A also has a pending request and a tokenized secret.
	out := tokenizePost(t, m, pA, `{"value":"survives-release-all"}`, http.StatusOK)
	ownID := strings.TrimPrefix(out.Ref, "gwref:own/")
	rawGrantA := rawRequest(t, m, pA, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK).Pairs[0]
	pendingA := rawRequest(t, m, pA, `{"permission":"token:raw","target":"deploy","max_redemptions":10}`, http.StatusOK)
	if pendingA.Status != RequestPending {
		t.Fatalf("expected pending request, got %+v", pendingA)
	}
	rawRequest(t, m, pB, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK)

	// Reduce max_sessions to 1 via config reload while both A and B are live.
	next := *m.Config()
	next.Clients = maps.Clone(next.Clients)
	reduced := next.Clients[enrolled.Client]
	reduced.MaxSessions = 1
	next.Clients[enrolled.Client] = reduced
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	oldSID := c.active[ownerA.ID()].id
	rawBuf := c.ownTokens[ownerA.ID()].tokens[ownID]
	c.mu.Unlock()

	// A runs gw rm --all while B still occupies the sole max_sessions slot.
	// Grants end without touching the pending request; gw clear cancels the pending
	// request and ends the old session generation while A's tokenized secret survives.
	rel := controlResult[releaseResult](t, control(m, t.Context(), pA, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
	if len(rel.ReleasedGrantIDs) != 1 || rel.ReleasedGrantIDs[0] != rawGrantA.GrantID {
		t.Fatalf("unexpected release --all result: %+v", rel)
	}
	cleared := controlResult[clearPendingResult](t, control(m, t.Context(), pA, http.MethodDelete, routeRequests, ""), http.StatusOK)
	if len(cleared.CanceledRequestIDs) != 1 || cleared.CanceledRequestIDs[0] != pendingA.RequestID {
		t.Fatalf("unexpected clear result: %+v", cleared)
	}
	if _, live := m.SessionLive(oldSID); live {
		t.Fatal("release --all + clear did not end the old session generation")
	}
	controlProblem(t, control(m, t.Context(), pA, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[{"secret":"deploy","grant":%q,"max_value_bytes":64}],"available_value_bytes":64}`, rawGrantA.GrantID)), http.StatusForbidden)

	res := redeemItems(t, m, pA, fmt.Sprintf(`{"own":%q,"max_value_bytes":64}`, ownID), false, 64, http.StatusOK)
	if len(res) != 1 || res[0].Value == nil || *res[0].Value != "survives-release-all" {
		t.Fatalf("release --all after max_sessions reduction lost tokenized secret: %+v", res)
	}

	// StatusSnapshot lists both B (active grant) and A (token-only with count 1).
	snap, err := m.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var viewA *SessionView
	for i := range snap.Sessions {
		if snap.Sessions[i].Identity.Name == ownerA.principal().Name() {
			viewA = &snap.Sessions[i]
		}
	}
	if viewA == nil || len(viewA.Grants) != 0 || viewA.PendingRequests != 0 || viewA.TokenizedSecrets != 1 {
		t.Fatalf("unexpected snapshot for A after release --all: %+v", snap.Sessions)
	}

	// Owner revoking A via the Sessions UI clears A's remaining tokenized secret and zeroes it.
	if err := m.RevokeIdentity(t.Context(), viewA.PrincipalID, concApprover, nil); err != nil {
		t.Fatalf("RevokeIdentity(token-only A): %v", err)
	}
	for _, b := range rawBuf {
		if b != 0 {
			t.Fatal("RevokeIdentity did not zero token-only secret bytes")
		}
	}
	controlProblem(t, control(m, t.Context(), pA, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, ownID)), http.StatusNotFound)
	c.mu.Lock()
	leftover := c.ownTokenBytes
	c.mu.Unlock()
	if leftover != 0 {
		t.Fatalf("ownTokenBytes = %d after owner revoke, want 0", leftover)
	}
}

func TestTokenizeCapExpiryRevokeRestartAndZeroing(t *testing.T) {
	t.Run("per-identity cap of 64", func(t *testing.T) {
		m := newConcManager(t, rawConfig())
		p, _ := enrollTestPeer(t, m)

		refs := make([]string, 0, maxOwnTokensPerIdentity)
		for i := range maxOwnTokensPerIdentity {
			out := tokenizePost(t, m, p, fmt.Sprintf(`{"value":"val-%d"}`, i), http.StatusOK)
			refs = append(refs, strings.TrimPrefix(out.Ref, "gwref:own/"))
		}
		// 65th fails with 429 tokenize_limit.
		r65 := control(m, t.Context(), p, http.MethodPost, routeTokenize, `{"value":"overflow"}`)
		if prob := controlProblem(t, r65, http.StatusTooManyRequests); prob.Code != "tokenize_limit" {
			t.Fatalf("65th tokenize problem = %+v", prob)
		}
		// Deleting one frees a slot.
		if res := control(m, t.Context(), p, http.MethodDelete, routeTokenize+"/"+refs[0], ""); res.Code != http.StatusNoContent {
			t.Fatalf("delete status = %d", res.Code)
		}
		tokenizePost(t, m, p, `{"value":"val-new"}`, http.StatusOK)
	})

	t.Run("expiry cutoff revoke lock and restart", func(t *testing.T) {
		for _, mode := range []string{"leaf expiry", "revoke identity", "revoke all", "cutoff", "lock", "restart"} {
			t.Run(mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cfg := enrolled.Config(t, rawConfig(), time.Now())
					m, c := reloadTestCore(t, cfg)
					p, owner := enrollTestPeer(t, m)

					out := tokenizePost(t, m, p, `{"value":"ephemeral-secret-canary"}`, http.StatusOK)
					ownID := strings.TrimPrefix(out.Ref, "gwref:own/")
					c.mu.Lock()
					b := c.ownTokens[owner.ID()]
					rawBuf := b.tokens[ownID]
					c.mu.Unlock()

					wantStatus := http.StatusNotFound
					var err error
					switch mode {
					case "leaf expiry":
						time.Sleep(time.Until(owner.principal().NotAfter()) + time.Second)
						synctest.Wait()
						wantStatus = http.StatusUnauthorized
					case "revoke identity":
						err = m.RevokeIdentity(t.Context(), owner.ID(), concApprover, nil)
					case "revoke all":
						_, err = m.RevokeAll(t.Context(), concApprover, nil)
					case "cutoff":
						next := *m.Config()
						next.Clients = maps.Clone(next.Clients)
						client := next.Clients[enrolled.Client]
						client.IdentitiesNotBefore = config.NewUTCTimestamp(owner.principal().EnrolledAt())
						next.Clients[enrolled.Client] = client
						err = m.applyConfig(c, &next, nil)
						wantStatus = http.StatusForbidden
					case "lock":
						m.enrollment.Lock()
						wantStatus = http.StatusServiceUnavailable
					case "restart":
						if err := m.Close(); err != nil {
							t.Fatal(err)
						}
						restarted, err := NewUnlocked(cfg, nil)
						if err != nil {
							t.Fatal(err)
						}
						defer restarted.Close()
						m = restarted
					}
					if err != nil {
						t.Fatal(err)
					}

					// Backing slice must be zeroed and byte budget released.
					for _, b := range rawBuf {
						if b != 0 {
							t.Fatalf("mode %s did not zero stored secret bytes", mode)
						}
					}
					c.mu.Lock()
					used := c.ownTokenBytes
					c.mu.Unlock()
					if used != 0 {
						t.Fatalf("mode %s left ownTokenBytes = %d, want 0", mode, used)
					}

					r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
						fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, ownID))
					controlProblem(t, r, wantStatus)
				})
			})
		}
	})
}

func TestTokenizeNeverLoggedAuditedOrShownAndDoesNotMutateResponses(t *testing.T) {
	const secret = "NeverLogOrShowCanary-7f3a91"
	cfg := enrolled.Config(t, rawConfig(), time.Now())

	var logs bytes.Buffer
	log := auditlog.New(&logs, 64)
	m, err := NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	p, _ := enrollTestPeer(t, m)
	out := tokenizePost(t, m, p, fmt.Sprintf(`{"value":%q}`, secret), http.StatusOK)
	ownID := strings.TrimPrefix(out.Ref, "gwref:own/")
	// Store a short common word ("gw") to verify docs and provider outputs stay untouched.
	tokenizePost(t, m, p, `{"value":"gw"}`, http.StatusOK)

	// Redeem via raw/redeem.
	redeemItems(t, m, p, fmt.Sprintf(`{"own":%q,"max_value_bytes":1024}`, ownID), false, 1024, http.StatusOK)

	// Capabilities never expose stored values or refs.
	capsResp := control(m, t.Context(), p, http.MethodGet, routeCapabilities, "")
	if capsResp.Code != http.StatusOK {
		t.Fatalf("capabilities status = %d", capsResp.Code)
	}
	for _, forbidden := range []string{secret, ownID} {
		if strings.Contains(capsResp.Body.String(), forbidden) {
			t.Fatalf("capabilities leaked %q", forbidden)
		}
	}

	// StatusSnapshot reports only the count (2), never refs/values.
	snap, err := m.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Sessions) != 1 || snap.Sessions[0].TokenizedSecrets != 2 {
		t.Fatalf("StatusSnapshot sessions = %+v, want 1 session with TokenizedSecrets=2", snap.Sessions)
	}
	snapJSON, _ := json.Marshal(snap)
	for _, forbidden := range []string{secret, ownID} {
		if bytes.Contains(snapJSON, []byte(forbidden)) {
			t.Fatalf("StatusSnapshot leaked %q", forbidden)
		}
	}

	// Static docs and provider responses are not mutated by stored tokens.
	docsResp := control(m, t.Context(), p, http.MethodGet, routeDocs+"tokenize", "")
	if docsResp.Code != http.StatusOK || !strings.Contains(docsResp.Body.String(), "gw tokenize") || strings.Contains(docsResp.Body.String(), "[REDACTED]") {
		t.Fatalf("docs response was unexpectedly altered: %s", docsResp.Body.String())
	}
	const providerRoute = "/gw/v1/github/test-echo"
	handler := m.AgentHandler(map[string]AgentOperation{
		providerRoute: func(w http.ResponseWriter, r *http.Request, _ Identity) int {
			return jsonResponse(w, http.StatusOK, map[string]any{"body": "gw pr view"})
		},
	})
	req := httptest.NewRequest(http.MethodPost, enrolled.Origin+providerRoute, strings.NewReader(`{}`))
	req.TLS = p.TLS
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"gw pr view"`) {
		t.Fatalf("provider response was unexpectedly altered: %s", rec.Body.String())
	}

	// Delete the secret and verify audit logs and tail never recorded secret or ref.
	if del := control(m, t.Context(), p, http.MethodDelete, routeTokenize+"/"+ownID, ""); del.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", del.Code)
	}
	allLogs := logs.String()
	for _, forbidden := range []string{secret, ownID} {
		if strings.Contains(allLogs, forbidden) {
			t.Fatalf("audit log stream leaked %q:\n%s", forbidden, allLogs)
		}
	}
	for _, entry := range log.Tail() {
		rawEntry, _ := json.Marshal(entry)
		for _, forbidden := range []string{secret, ownID} {
			if bytes.Contains(rawEntry, []byte(forbidden)) {
				t.Fatalf("audit tail leaked %q: %s", forbidden, rawEntry)
			}
		}
	}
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

func TestTokenizeRevokeIdentityRacesAndTransitions(t *testing.T) {
	t.Run("session removed between snapshot and revoke", func(t *testing.T) {
		cfg := rawConfig()
		cfg.SSH = concConfig(t).SSH
		m, c := reloadTestCore(t, enrolled.Config(t, cfg, time.Now()))
		p, owner := enrollTestPeer(t, m)

		out := tokenizePost(t, m, p, `{"value":"survives-release"}`, http.StatusOK)
		ownID := strings.TrimPrefix(out.Ref, "gwref:own/")
		rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK)

		snap, err := m.StatusSnapshot(t.Context())
		if err != nil || len(snap.Sessions) != 1 || snap.Sessions[0].PrincipalID != owner.ID() {
			t.Fatalf("initial snapshot = %+v, err=%v", snap, err)
		}
		targetPrincipal := snap.Sessions[0].PrincipalID

		c.mu.Lock()
		rawBuf := c.ownTokens[owner.ID()].tokens[ownID]
		c.mu.Unlock()

		// Release ends the session before owner clicks "End current access".
		controlResult[releaseResult](t, control(m, t.Context(), p, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
		if err := m.RevokeIdentity(t.Context(), targetPrincipal, concApprover, nil); err != nil {
			t.Fatalf("RevokeIdentity after session removal: %v", err)
		}
		for _, b := range rawBuf {
			if b != 0 {
				t.Fatal("RevokeIdentity did not zero surviving token after session removal")
			}
		}
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
			fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, ownID)), http.StatusNotFound)
	})

	t.Run("session added between snapshot and revoke", func(t *testing.T) {
		cfg := rawConfig()
		cfg.SSH = concConfig(t).SSH
		cfg.CredentialGroups["raw-review"] = []string{"token:raw deploy"}
		cfg.Access["raw-review"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
		m, c := reloadTestCore(t, enrolled.Config(t, cfg, time.Now()))
		p, owner := enrollTestPeer(t, m)

		out := tokenizePost(t, m, p, `{"value":"token-only-at-render"}`, http.StatusOK)
		ownID := strings.TrimPrefix(out.Ref, "gwref:own/")

		// Snapshot rendered when identity only has own tokens (no session ID).
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil || len(snap.Sessions) != 1 || snap.Sessions[0].ID != "" || snap.Sessions[0].PrincipalID != owner.ID() {
			t.Fatalf("token-only snapshot = %+v, err=%v", snap, err)
		}
		targetPrincipal := snap.Sessions[0].PrincipalID

		// Before owner clicks, identity acquires grant, pending request, and SSH cert.
		grantRes := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK)
		pendingRes := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":10}`, http.StatusOK)
		if pendingRes.Status != RequestPending {
			t.Fatalf("expected pending request, got %+v", pendingRes)
		}
		controlResult[sshCertResponse](t, control(m, t.Context(), p, http.MethodPost, routeSSHCert,
			fmt.Sprintf(`{"public_key":%q}`, concUserPubKey(t))), http.StatusOK)

		c.mu.Lock()
		sid := c.active[owner.ID()].id
		rawBuf := c.ownTokens[owner.ID()].tokens[ownID]
		c.mu.Unlock()
		liveCh, live := m.SessionLive(sid)
		if !live {
			t.Fatal("expected live session before RevokeIdentity")
		}

		// Owner clicks "End current access" using the PrincipalID from the token-only render.
		if err := m.RevokeIdentity(t.Context(), targetPrincipal, concApprover, nil); err != nil {
			t.Fatalf("RevokeIdentity after session addition: %v", err)
		}
		if _, stillLive := m.SessionLive(sid); stillLive || !isClosed(liveCh) {
			t.Fatal("RevokeIdentity left session/SSH authority live")
		}
		for _, b := range rawBuf {
			if b != 0 {
				t.Fatal("RevokeIdentity did not zero own token")
			}
		}
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
			fmt.Sprintf(`{"items":[{"secret":"deploy","grant":%q,"max_value_bytes":64}],"available_value_bytes":64}`, grantRes.Pairs[0].GrantID)), http.StatusForbidden)
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
			fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, ownID)), http.StatusNotFound)
		assertPendingRetired(t, m, pendingRes.RequestID)
	})

	t.Run("token-only identity with in-flight requests racing revoke", func(t *testing.T) {
		repoEntered := make(chan struct{})
		repoRelease := make(chan struct{})
		var repoOnce sync.Once
		resolver := func(ctx context.Context, slug string) (int64, error) {
			repoOnce.Do(func() { close(repoEntered) })
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-repoRelease:
				return 42, nil
			}
		}
		cfg := enrolled.Config(t, concConfig(t), time.Now())
		m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(resolver))
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		p, owner := enrollTestPeer(t, m)

		// Identity has only a tokenized secret (no active session).
		initial := tokenizePost(t, m, p, `{"value":"existing-secret"}`, http.StatusOK)
		initialID := strings.TrimPrefix(initial.Ref, "gwref:own/")

		// Start an in-flight POST /gw/v1/tokenize that blocks after admission while reading its body.
		tokBody := &blockingBodyReader{
			entered: make(chan struct{}),
			release: make(chan struct{}),
			r:       strings.NewReader(`{"value":"must-not-install"}`),
		}
		tokRec := httptest.NewRecorder()
		tokDone := make(chan struct{})
		go func() {
			defer close(tokDone)
			req := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeTokenize, tokBody)
			req.TLS = p.TLS
			m.AgentHandler().ServeHTTP(tokRec, req)
		}()

		// Start an in-flight POST /gw/v1/requests that blocks after admission in the repo resolver.
		reqRec := httptest.NewRecorder()
		reqDone := make(chan struct{})
		go func() {
			defer close(reqDone)
			req := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeRequests,
				strings.NewReader(`{"pairs":[{"permission":"github:read","target":"acme/widgets"}]}`))
			req.TLS = p.TLS
			m.AgentHandler().ServeHTTP(reqRec, req)
		}()

		<-tokBody.entered
		<-repoEntered

		// Owner revokes the token-only identity while both requests are in flight.
		if err := m.RevokeIdentity(t.Context(), owner.ID(), concApprover, nil); err != nil {
			t.Fatalf("RevokeIdentity(token-only): %v", err)
		}
		close(tokBody.release)
		close(repoRelease)
		<-tokDone
		<-reqDone

		if tokRec.Code != http.StatusConflict {
			t.Fatalf("pre-admitted POST /gw/v1/tokenize = %d %s, want 409 config_changed", tokRec.Code, tokRec.Body.String())
		}
		if reqRec.Code != http.StatusConflict {
			t.Fatalf("pre-admitted POST /gw/v1/requests = %d %s, want 409 config_changed", reqRec.Code, reqRec.Body.String())
		}

		// Neither the original token nor any raced authority may survive.
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
			fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, initialID)), http.StatusNotFound)
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Sessions) != 0 {
			t.Fatalf("expected zero active sessions/buckets after fenced revoke, got %+v", snap.Sessions)
		}

		// A newly admitted request after the revoke still works with the valid enrollment.
		after := tokenizePost(t, m, p, `{"value":"fresh-secret"}`, http.StatusOK)
		afterID := strings.TrimPrefix(after.Ref, "gwref:own/")
		res := redeemItems(t, m, p, fmt.Sprintf(`{"own":%q,"max_value_bytes":64}`, afterID), false, 64, http.StatusOK)
		if len(res) != 1 || res[0].Value == nil || *res[0].Value != "fresh-secret" {
			t.Fatalf("post-revoke tokenize failed: %+v", res)
		}
	})

	for _, trigger := range []string{"selective release of final grant", "revoke of final grant"} {
		t.Run("fenced first tokenize after "+trigger+" and owner revoke", func(t *testing.T) {
			m, c := reloadTestCore(t, enrolled.Config(t, rawConfig(), time.Now()))
			p, owner := enrollTestPeer(t, m)

			// Identity holds a single live grant and no own-token bucket yet.
			grantRes := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK)
			grantID := grantRes.Pairs[0].GrantID
			c.mu.Lock()
			sid := c.active[owner.ID()].id
			c.mu.Unlock()

			// Start first POST /gw/v1/tokenize; pause after admission while reading body.
			tokBody := &blockingBodyReader{
				entered: make(chan struct{}),
				release: make(chan struct{}),
				r:       strings.NewReader(`{"value":"must-not-commit"}`),
			}
			tokRec := httptest.NewRecorder()
			tokDone := make(chan struct{})
			go func() {
				defer close(tokDone)
				req := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeTokenize, tokBody)
				req.TLS = p.TLS
				m.AgentHandler().ServeHTTP(tokRec, req)
			}()
			<-tokBody.entered

			if trigger == "selective release of final grant" {
				rel := controlResult[releaseResult](t, control(m, t.Context(), p, http.MethodPost, routeRelease,
					fmt.Sprintf(`{"grant_ids":[%q]}`, grantID)), http.StatusOK)
				if len(rel.ReleasedGrantIDs) != 1 || rel.ReleasedGrantIDs[0] != grantID {
					t.Fatalf("unexpected selective release result: %+v", rel)
				}
				// Selective release does not fence the unrelated in-flight tokenize;
				// RevokeIdentity finds the live operation fence and revokes it.
				if err := m.RevokeIdentity(t.Context(), owner.ID(), concApprover, nil); err != nil {
					t.Fatalf("RevokeIdentity after selective release = %v, want nil", err)
				}
			} else {
				if err := m.RevokeGrant(t.Context(), sid, grantID, concApprover, nil); err != nil {
					t.Fatalf("RevokeGrant(final grant): %v", err)
				}
				// Owner clicks "End current access": principal now has no slot, bucket,
				// or registered fence, so RevokeIdentity returns ErrGrantNotFound (UI success).
				if err := m.RevokeIdentity(t.Context(), owner.ID(), concApprover, nil); !errors.Is(err, ErrGrantNotFound) {
					t.Fatalf("RevokeIdentity after final grant ended = %v, want ErrGrantNotFound", err)
				}
			}

			// Release the earlier tokenize POST: its closed fence must reject the store.
			close(tokBody.release)
			<-tokDone
			if prob := controlProblem(t, tokRec, http.StatusConflict); prob.Code != "access_changed" {
				t.Fatalf("fenced tokenize POST problem = %+v, want 409 access_changed", prob)
			}

			c.mu.Lock()
			storedBytes := c.ownTokenBytes
			bucketExists := c.ownTokens[owner.ID()] != nil
			c.mu.Unlock()
			if storedBytes != 0 || bucketExists {
				t.Fatalf("fenced tokenize POST installed state: bytes=%d bucket=%v", storedBytes, bucketExists)
			}
			snap, err := m.StatusSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(snap.Sessions) != 0 {
				t.Fatalf("expected empty snapshot after fenced store rejection, got %+v", snap.Sessions)
			}

			// A newly admitted POST /gw/v1/tokenize still succeeds with the enrollment.
			fresh := tokenizePost(t, m, p, `{"value":"allowed-after-fence"}`, http.StatusOK)
			freshID := strings.TrimPrefix(fresh.Ref, "gwref:own/")
			res := redeemItems(t, m, p, fmt.Sprintf(`{"own":%q,"max_value_bytes":64}`, freshID), false, 64, http.StatusOK)
			if len(res) != 1 || res[0].Value == nil || *res[0].Value != "allowed-after-fence" {
				t.Fatalf("fresh tokenize after fenced rejection failed: %+v", res)
			}
		})
	}
}

func TestTokenizeRenewalThenOlderLeafRequest(t *testing.T) {
	renewPeer := func(t *testing.T, m *Manager, oldPeer *http.Request) (*http.Request, *x509.Certificate) {
		t.Helper()
		renewReq := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteRenew, nil)
		renewReq.TLS = oldPeer.TLS
		rec := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(rec, renewReq)
		var resp enrollproto.RenewResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK || !resp.Renewed {
			t.Fatalf("POST /gw/v1/renew = %d %s (err=%v)", rec.Code, rec.Body.String(), err)
		}
		leaf := enrolled.Certificate(t, resp.Certificate)
		pNew := httptest.NewRequest(http.MethodGet, enrolled.Origin, nil)
		pNew.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains:   [][]*x509.Certificate{{leaf, oldPeer.TLS.VerifiedChains[0][1]}},
		}
		return pNew, leaf
	}

	t.Run("renewal before first bucket then older-leaf tokenize", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := enrolled.Config(t, rawConfig(), time.Now())
			cfg.AgentIdentity.CertLifetime = config.Duration(48 * time.Hour)
			m, c := reloadTestCore(t, cfg)
			pOld, owner := enrollTestPeer(t, m)
			oldExpiry := owner.principal().NotAfter()

			// Advance +25h and renew BEFORE any token bucket exists.
			time.Sleep(25 * time.Hour)
			synctest.Wait()
			pNew, newLeaf := renewPeer(t, m, pOld)
			if !newLeaf.NotAfter.After(oldExpiry) {
				t.Fatalf("renewed leaf %v did not extend %v", newLeaf.NotAfter, oldExpiry)
			}

			// Create the first token bucket presenting the OLDER still-valid leaf.
			out := tokenizePost(t, m, pOld, `{"value":"survives-old-leaf"}`, http.StatusOK)
			ownID := strings.TrimPrefix(out.Ref, "gwref:own/")
			if !out.ExpiresAt.Equal(newLeaf.NotAfter) {
				t.Fatalf("first bucket expires_at = %v, want renewed leaf expiry %v (old was %v)", out.ExpiresAt, newLeaf.NotAfter, oldExpiry)
			}

			// Advance past the older leaf's expiry (still before renewed leaf's expiry).
			time.Sleep(time.Until(oldExpiry) + time.Minute)
			synctest.Wait()

			// Older leaf is expired, but the renewed leaf must still redeem the token!
			controlProblem(t, control(m, t.Context(), pOld, http.MethodPost, routeRawRedeem,
				fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, ownID)), http.StatusUnauthorized)
			res := redeemItems(t, m, pNew, fmt.Sprintf(`{"own":%q,"max_value_bytes":64}`, ownID), false, 64, http.StatusOK)
			if len(res) != 1 || res[0].Value == nil || *res[0].Value != "survives-old-leaf" {
				t.Fatalf("renewed leaf redeem after old leaf expiry failed: %+v", res)
			}

			// Advance past renewed leaf expiry -> bucket timer wipes and zeroes the token.
			c.mu.Lock()
			rawBuf := c.ownTokens[owner.ID()].tokens[ownID]
			c.mu.Unlock()
			time.Sleep(time.Until(newLeaf.NotAfter) + time.Second)
			synctest.Wait()
			for _, b := range rawBuf {
				if b != 0 {
					t.Fatal("bucket was not zeroed at renewed leaf expiry")
				}
			}
			c.mu.Lock()
			leftover := c.ownTokenBytes
			c.mu.Unlock()
			if leftover != 0 {
				t.Fatalf("ownTokenBytes = %d after renewed expiry, want 0", leftover)
			}
		})
	})

	t.Run("existing bucket extended on renewal and not shortened by older-leaf request", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := enrolled.Config(t, rawConfig(), time.Now())
			cfg.AgentIdentity.CertLifetime = config.Duration(48 * time.Hour)
			m, _ := reloadTestCore(t, cfg)
			pOld, owner := enrollTestPeer(t, m)
			oldExpiry := owner.principal().NotAfter()

			first := tokenizePost(t, m, pOld, `{"value":"secret-one"}`, http.StatusOK)
			firstID := strings.TrimPrefix(first.Ref, "gwref:own/")
			if !first.ExpiresAt.Equal(oldExpiry) {
				t.Fatalf("initial expires_at = %v, want %v", first.ExpiresAt, oldExpiry)
			}

			// Renew at +25h, extending the existing bucket.
			time.Sleep(25 * time.Hour)
			synctest.Wait()
			pNew, newLeaf := renewPeer(t, m, pOld)

			// Subsequent tokenize and redeem with the older still-valid leaf must NOT shorten expiry.
			second := tokenizePost(t, m, pOld, `{"value":"secret-two"}`, http.StatusOK)
			secondID := strings.TrimPrefix(second.Ref, "gwref:own/")
			if !second.ExpiresAt.Equal(newLeaf.NotAfter) {
				t.Fatalf("second expires_at after older-leaf request = %v, want %v", second.ExpiresAt, newLeaf.NotAfter)
			}
			resOld := redeemItems(t, m, pOld, fmt.Sprintf(`{"own":%q,"max_value_bytes":64}`, firstID), false, 64, http.StatusOK)
			if len(resOld) != 1 || resOld[0].Value == nil || *resOld[0].Value != "secret-one" {
				t.Fatalf("older still-valid leaf redeem failed: %+v", resOld)
			}

			// Advance past older leaf's expiry -> both tokens remain redeemable with the renewed leaf.
			time.Sleep(time.Until(oldExpiry) + time.Minute)
			synctest.Wait()
			resNew := redeemItems(t, m, pNew,
				fmt.Sprintf(`{"own":%q,"max_value_bytes":64},{"own":%q,"max_value_bytes":64}`, firstID, secondID), false, 128, http.StatusOK)
			if len(resNew) != 2 || *resNew[0].Value != "secret-one" || *resNew[1].Value != "secret-two" {
				t.Fatalf("renewed leaf redeem after old leaf expiry failed: %+v", resNew)
			}
		})
	})
}

func TestTokenizeGWVersionCheck(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, rawConfig(), time.Now()))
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
		want := "Upgrade gw to " + gwcompat.Minimum + " or later.\n"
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

	// Unauthenticated and invalid requests preserve normal denials without disclosing 426.
	wantDenial(send(http.MethodPost, routeTokenize, `{"value":"x"}`, false, "gw/v0.1.0"), http.StatusUnauthorized, "unauth POST")
	wantDenial(send(http.MethodDelete, routeTokenize, "", false, "gw/v0.1.0"), http.StatusUnauthorized, "unauth DELETE all")
	wantDenial(send(http.MethodPost, routeTokenize, `{"value":""}`, true, "gw/v0.1.0"), http.StatusBadRequest, "invalid POST")
	missingRef := strings.Repeat("a", 32)
	wantDenial(send(http.MethodDelete, routeTokenize+"/"+missingRef, "", true, "gw/v0.1.0"), http.StatusNotFound, "missing DELETE ref")
	wantDenial(send(http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, missingRef), true, "gw/v0.1.0"), http.StatusNotFound, "missing own redeem")

	// Outdated authenticated POST /gw/v1/tokenize returns 426 and stores nothing.
	want426(send(http.MethodPost, routeTokenize, `{"value":"must-not-store"}`, true, "gw/v0.1.0"), "outdated POST")
	c.mu.Lock()
	storedBytes := c.ownTokenBytes
	c.mu.Unlock()
	if storedBytes != 0 {
		t.Fatalf("outdated POST stored %d bytes, want 0", storedBytes)
	}

	// Store a secret with a compatible client, then verify outdated DELETE, DELETE all,
	// and raw redeem all return 426 without deleting or disclosing the secret.
	out := tokenizePost(t, m, p, `{"value":"still-here"}`, http.StatusOK)
	ownID := strings.TrimPrefix(out.Ref, "gwref:own/")

	want426(send(http.MethodDelete, routeTokenize+"/"+ownID, "", true, "gw/v0.1.0"), "outdated DELETE ref")
	want426(send(http.MethodDelete, routeTokenize, "", true, "gw/v0.1.0"), "outdated DELETE all")
	want426(send(http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":64}],"available_value_bytes":64}`, ownID), true, "gw/v0.1.0"), "outdated own redeem")

	// Token must still be intact and redeemable by a compatible client.
	res := redeemItems(t, m, p, fmt.Sprintf(`{"own":%q,"max_value_bytes":64}`, ownID), false, 64, http.StatusOK)
	if len(res) != 1 || res[0].Value == nil || *res[0].Value != "still-here" {
		t.Fatalf("token damaged by rejected outdated client: %+v", res)
	}
}

func TestTokenizePerClientShareAndPerIdentityByteCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := enrolled.Config(t, rawConfig(), time.Now())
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
		c.maxOwnTokenBytes = 4 << 20
		c.mu.Unlock()

		enrollFor := func(tok, slug string) (*http.Request, Identity) {
			t.Helper()
			time.Sleep(time.Second)
			req, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, tok, slug)
			id, err := m.Admit(req)
			if err != nil {
				t.Fatalf("Admit(%s): %v", slug, err)
			}
			return req, id
		}

		maxChunk := fmt.Sprintf(`{"value":%q}`, strings.Repeat("s", secretpolicy.MaxOwnTokenValueBytes))

		// Identity A1 fills its 1 MiB per-identity byte cap (16 x 64 KiB); 17th fails with tokenize_capacity.
		pA1, idA1 := enrollFor(enrolled.Token, "a1")
		for range maxOwnTokenBytesPerIdentity / secretpolicy.MaxOwnTokenValueBytes {
			tokenizePost(t, m, pA1, maxChunk, http.StatusOK)
		}
		rOverID := control(m, t.Context(), pA1, http.MethodPost, routeTokenize, `{"value":"x"}`)
		if prob := controlProblem(t, rOverID, http.StatusTooManyRequests); prob.Code != "tokenize_capacity" {
			t.Fatalf("per-identity byte cap problem = %+v, want tokenize_capacity", prob)
		}

		// Identity A2 fills the second 1 MiB of client-a's 2 MiB share.
		pA2, idA2 := enrollFor(enrolled.Token, "a2")
		for range maxOwnTokenBytesPerIdentity / secretpolicy.MaxOwnTokenValueBytes {
			tokenizePost(t, m, pA2, maxChunk, http.StatusOK)
		}

		// Identity A3 (same compromised bootstrap token) is now capped at client-a's 2 MiB share.
		pA3, _ := enrollFor(enrolled.Token, "a3")
		rOverClient := control(m, t.Context(), pA3, http.MethodPost, routeTokenize, `{"value":"x"}`)
		if prob := controlProblem(t, rOverClient, http.StatusTooManyRequests); prob.Code != "tokenize_capacity" {
			t.Fatalf("per-client share problem = %+v, want tokenize_capacity", prob)
		}

		// Honest client-b still has its full 2 MiB fair share untouched.
		pB1, _ := enrollFor(tokB, "b1")
		var lastBRef string
		for range maxOwnTokenBytesPerIdentity / secretpolicy.MaxOwnTokenValueBytes {
			out := tokenizePost(t, m, pB1, maxChunk, http.StatusOK)
			lastBRef = strings.TrimPrefix(out.Ref, "gwref:own/")
		}
		pB2, _ := enrollFor(tokB, "b2")
		for range maxOwnTokenBytesPerIdentity / secretpolicy.MaxOwnTokenValueBytes {
			tokenizePost(t, m, pB2, maxChunk, http.StatusOK)
		}
		resB := redeemItems(t, m, pB1, fmt.Sprintf(`{"own":%q,"max_value_bytes":%d}`, lastBRef, secretpolicy.MaxOwnTokenValueBytes), false, secretpolicy.MaxOwnTokenValueBytes, http.StatusOK)
		if len(resB) != 1 || resB[0].Value == nil || len(*resB[0].Value) != secretpolicy.MaxOwnTokenValueBytes {
			t.Fatalf("client-b redeem failed under client-a exhaustion: %+v", resB)
		}

		// Revoking A1 and A2 releases client-a's tracked bytes back to 0 so A3 can store.
		if err := m.RevokeIdentity(t.Context(), idA1.ID(), concApprover, nil); err != nil {
			t.Fatal(err)
		}
		if err := m.RevokeIdentity(t.Context(), idA2.ID(), concApprover, nil); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		aBytes := c.ownTokenBytesByClient[enrolled.Client]
		c.mu.Unlock()
		if aBytes != 0 {
			t.Fatalf("client-a tracked bytes after revoke = %d, want 0", aBytes)
		}
		tokenizePost(t, m, pA3, `{"value":"recovered"}`, http.StatusOK)
	})
}
