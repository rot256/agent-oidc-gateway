//go:build e2e

package e2e_test

import (
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func (f *integration) checkIsolation(t *testing.T, original mixedRequest, other *mcp.ClientSession) {
	t.Helper()
	req := integrationTool[mcpserver.RequestAccessOutput](t, f, other, "request_access", mcpserver.RequestAccessArgs{
		Pairs: []mcpserver.PairArg{f.proxy.pair("secondary")},
	})
	if !req.GrantedImmediately || req.SessionKey == original.key || len(req.Tokens) != 1 {
		t.Fatal("second client did not receive independent auto-approved credentials")
	}
	s := &integrationSession{client: other, key: req.SessionKey, token: req.Tokens[0].Token}
	s.ssh = f.ssh.issue(t, f, s)
	f.expectToolError(t, other, "capabilities", sessionArgs(original.integrationSession))
	f.expectToolError(t, other, "access_status", mcpserver.AccessStatusArgs{
		SessionKey: original.key, Request: original.request.RequestID,
	})
	f.expectToolError(t, other, "access_status", mcpserver.AccessStatusArgs{
		SessionKey: s.key, Request: original.request.RequestID,
	})
	f.expectToolError(t, other, "ssh_certificate", sshpolicy.SSHCertificateArgs{
		SessionKey: original.key, PublicKey: s.ssh.key.public,
	})
	f.checkRepository(t, s, false)
	f.ssh.checkBox(t, f, s, false)
	f.ssh.checkBox(t, f, &integrationSession{ssh: &agentSSH{key: s.ssh.key, cert: original.ssh.cert}}, false)

	// A proxy token is a bearer credential bound to its destination. Verify
	// that the other client's token works there and cannot be substituted here.
	resp := f.proxy.forward(t, f, "secondary", s.token, http.MethodGet, "/v1/models")
	if body := f.readResponse(t, resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, "fixture-model") {
		t.Errorf("second client's own token failed with HTTP %d", resp.StatusCode)
	}
	resp = f.proxy.forward(t, f, "inference", s.token, http.MethodGet, "/v1/models")
	f.readResponse(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("token for another destination returned HTTP %d, want 403", resp.StatusCode)
	}
	f.release(t, s)
}

func (f *integration) checkConcurrency(t *testing.T, first, second *mcp.ClientSession) {
	t.Helper()
	ctx := f.pocket.aliceCtx
	revoked := f.approvedSession(t, first)
	released := f.approvedSession(t, second)
	revokeForm := loadIntegrationForm(t, ctx, f.uiURL+"/", `form[action="/revoke/grant"]`, revoked.id, f.ssh.pair().Permission)
	var active [3]*integrationSession

	// These sessions must complete their full lifecycle while other sessions
	// are revoked and released. A barrier starts the independent mutations
	// together, without assuming which request reaches the gateway first.
	runIntegrationTogether(t,
		integrationWorker{"request and approve first", func(t *testing.T) { active[0] = f.concurrentApproval(t, first) }},
		integrationWorker{"request and approve second", func(t *testing.T) { active[1] = f.concurrentApproval(t, second) }},
		integrationWorker{"request and approve third", func(t *testing.T) { active[2] = f.concurrentApproval(t, first) }},
		integrationWorker{"revoke grant", func(t *testing.T) {
			if status := submitIntegrationForm(t, ctx, revokeForm); status != http.StatusOK {
				t.Fatalf("revoke grant: HTTP %d", status)
			}
			f.ssh.checkBox(t, f, revoked, false)
			f.proxy.check(t, f, revoked.token, true)
			f.checkRepository(t, revoked, true)
		}},
		integrationWorker{"release session", func(t *testing.T) {
			f.release(t, released)
			f.useAll(t, released, false)
		}},
	)
	if t.Failed() {
		return
	}

	grantForm := loadIntegrationForm(t, ctx, f.uiURL+"/", `form[action="/revoke/grant"]`, active[0].id, f.ssh.pair().Permission)
	allForm := loadIntegrationForm(t, ctx, f.uiURL+"/", `form[action="/revoke/all"]`, "", "")
	runIntegrationTogether(t,
		integrationWorker{"revoke alongside revoke all", func(t *testing.T) {
			if status := submitIntegrationForm(t, ctx, grantForm); status != http.StatusOK {
				t.Fatalf("revoke grant: HTTP %d", status)
			}
			f.ssh.checkBox(t, f, active[0], false)
		}},
		integrationWorker{"release alongside revoke all", func(t *testing.T) {
			f.toolDuringRevokeAll(t, active[1], "release_access")
			f.useAll(t, active[1], false)
		}},
		integrationWorker{"refresh alongside revoke all", func(t *testing.T) {
			f.toolDuringRevokeAll(t, active[2], "refresh_access")
		}},
		integrationWorker{"revoke all", func(t *testing.T) {
			if status := submitIntegrationForm(t, ctx, allForm); status != http.StatusOK {
				t.Fatalf("revoke all: HTTP %d", status)
			}
			for _, s := range active {
				f.useAll(t, s, false)
			}
			f.useAll(t, revoked, false)
		}},
	)
}

func (f *integration) concurrentApproval(t *testing.T, client *mcp.ClientSession) *integrationSession {
	t.Helper()
	req := f.requestMixed(t, client)
	ctx := f.pocket.aliceCtx
	form := loadIntegrationForm(t, ctx, req.request.ApproveURL, "form[action$='/continue']", "", "")
	if status := submitIntegrationForm(t, ctx, form); status != http.StatusOK {
		t.Fatalf("concurrent approval: HTTP %d", status)
	}
	req.token = f.approvedToken(t, req)
	f.useAll(t, req.integrationSession, true)
	automatic, approval := f.pairs()
	if refreshed := integrationTool[mcpserver.RefreshAccessOutput](t, f, client, "refresh_access", sessionArgs(req.integrationSession)); refreshed.Refreshed != len(automatic)+len(approval) {
		t.Errorf("refreshed %d grants, want %d", refreshed.Refreshed, len(automatic)+len(approval))
	}
	return req.integrationSession
}

func (f *integration) toolDuringRevokeAll(t *testing.T, s *integrationSession, tool string) {
	t.Helper()
	res := f.call(t, s.client, tool, sessionArgs(s))
	// If revoke-all won, the session itself no longer exists.
	if res.IsError && !strings.Contains(integrationResult(res), "invalid or expired session key") {
		t.Errorf("%s raced with revoke-all and returned an unexpected tool error", tool)
	}
}

type integrationWorker struct {
	name string
	run  func(*testing.T)
}

func runIntegrationTogether(t *testing.T, workers ...integrationWorker) {
	t.Helper()
	barrier := make(chan struct{})
	var running, ready sync.WaitGroup
	ready.Add(len(workers))
	for _, worker := range workers {
		running.Go(func() {
			t.Run(worker.name, func(t *testing.T) {
				ready.Done()
				<-barrier
				worker.run(t)
			})
		})
	}
	ready.Wait()
	close(barrier)
	running.Wait()
}
