package credservice

import (
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestSigningRoutes(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["tags"] = []string{"sign:tag"}
	cfg.Access["tags"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
	m := newConcManager(t, cfg)
	peer, id := enrollTestPeer(t, m)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m.SigningPublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	grant := func(permission string) {
		t.Helper()
		req, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: permission}}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("request %s: %v, %v", permission, req, err)
		}
		approveRequest(t, m, req.RequestID)
	}
	verify := func(route, payload string) {
		t.Helper()
		out := control(m, ctx, peer, http.MethodPost, route, payload)
		if out.Code != http.StatusOK || out.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("POST %s = %d, want 200 and no-store", route, out.Code)
		}
		verifyRotatedCommitSignature(t, pub, []byte(payload), out.Body.String())
	}
	reject := func(route, payload string, status int, code errcode.Code) {
		t.Helper()
		p := controlProblem(t, control(m, ctx, peer, http.MethodPost, route, payload), status)
		if p.Code != code {
			t.Fatalf("POST %s: code %q, want %q", route, p.Code, code)
		}
	}
	const (
		commit  = sshpolicy.RouteSignCommit
		tag     = sshpolicy.RouteSignTag
		release = "object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n" +
			"tagger Example Owner <owner@example.com> 1700000000 +0000\n\nrelease\n"
	)
	reject(commit, concCommit, http.StatusForbidden, errcode.GrantMissing)
	grant("sign:commit")
	verify(commit, concCommit)
	reject(tag, release, http.StatusForbidden, errcode.GrantMissing)
	reject(commit, release, http.StatusBadRequest, errcode.InvalidInput)
	reject(commit, strings.ReplaceAll(concCommit, "owner@", "other@"), http.StatusForbidden, errcode.SigningIdentityMismatch)
	reject(commit, strings.Repeat("x", sshpolicy.MaxSignPayloadBytes+1), http.StatusRequestEntityTooLarge, errcode.BodyTooLarge)
	grant("sign:tag")
	reject(tag, concCommit, http.StatusBadRequest, errcode.InvalidInput)
	verify(tag, release)
}
