package gitgw

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"golang.org/x/crypto/ssh"
)

type denialChannel struct {
	ssh.Channel
	stderr bytes.Buffer
}

func (c *denialChannel) Stderr() io.ReadWriter { return &c.stderr }
func (*denialChannel) Close() error            { return nil }
func (*denialChannel) CloseWrite() error       { return nil }
func (*denialChannel) SendRequest(string, bool, []byte) (bool, error) {
	return false, nil
}

func TestGitExecDenialsOmitUnconfirmedRepo(t *testing.T) {
	const session = "alice"
	const unknownRepo = "unconfirmed-owner/unconfirmed-repo"
	for _, tc := range []struct {
		name, session, repo, protocol, reason string
		replaced                              bool
	}{
		{name: "invalid protocol", session: session, repo: unknownRepo, protocol: "invalid protocol", reason: "invalid_git_protocol"},
		{name: "ended session", session: "ended", repo: unknownRepo, reason: "session_not_live"},
		{name: "missing grant", session: session, repo: unknownRepo, reason: "access_denied"},
		{name: "repository identity changed", session: session, repo: concOwner + "/" + concRepo, reason: "repository_identity_changed", replaced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := newConcAuth(t, session)
			auth.replacement.Store(tc.replaced)
			var out bytes.Buffer
			h := &Handler{auth: auth, log: auditlog.New(&out, 10), baseCtx: t.Context(), handlerState: &handlerState{}}
			channel := &denialChannel{}
			h.HandleExec(t.Context(), sshgw.GitExecRequest{
				SessionID:   tc.session,
				Command:     "git-upload-pack '" + tc.repo + ".git'",
				GitProtocol: tc.protocol,
				Channel:     channel,
			})
			got := out.String()
			if strings.Contains(got, tc.repo) || !strings.Contains(got, `"reason":"`+tc.reason+`"`) {
				t.Fatalf("git denial audit = %s (stderr %q)", got, channel.stderr.String())
			}
		})
	}
}

func TestGitPushAuditOmitsUnconfirmedCommands(t *testing.T) {
	e := newConcEnv(t, "alice")
	const ref = "refs/unconfirmed/caller-ref"
	const oid = "1234567890123456789012345678901234567890"
	push := testPktLine(zeroOID+" "+oid+" "+ref+"\x00report-status\n") + "0000"
	res := runRawExec(t, e.h, sshgw.GitExecRequest{
		SessionID: "alice",
		Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
	}, true, []byte(push))
	if !strings.Contains(res.stdout, "ng "+ref) {
		t.Fatalf("Baxter refusal did not identify ref to caller: %+v", res)
	}
	got := e.logBuf.String()
	if strings.Contains(got, ref) || strings.Contains(got, oid[:12]) ||
		!strings.Contains(got, `"reason":"disallowed_ref"`) {
		t.Fatalf("push refusal audit = %s", got)
	}
}

func TestGitPushAuditOmitsUnreportedRefName(t *testing.T) {
	const ref = "refs/heads/caller-unreported-ref"
	sum := reportStatusSummary{UnpackSeen: true, UnpackOK: true, Complete: true}
	got := classifyPushOutcome(false, 0, []RefUpdate{{Ref: ref}}, &sum)
	if got.Reason != auditlog.DenialIncompleteReportStatus || len(got.RefStatus) != 1 || got.RefStatus[0] != "missing" {
		t.Fatalf("missing upstream status audit = %+v", got)
	}
}

func TestGitRepoRecheckDenialOmitsUnconfirmedRepo(t *testing.T) {
	auth := newConcAuth(t, "alice")
	auth.replacement.Store(true)
	var out bytes.Buffer
	h := &Handler{auth: auth, log: auditlog.New(&out, 10)}
	channel := &denialChannel{}
	if h.verifyRepoIdentity(t.Context(), sshgw.GitExecRequest{SessionID: "alice", Channel: channel},
		ParsedCommand{Owner: concOwner, Repo: concRepo, Direction: DirectionFetch},
		&credservice.AuthorizationResult{RepoID: 1}) {
		t.Fatal("repo recheck unexpectedly succeeded")
	}
	if got := out.String(); strings.Contains(got, `"repo"`) ||
		!strings.Contains(got, `"reason":"repository_identity_changed"`) {
		t.Fatalf("repository recheck audit = %s", got)
	}
}

func TestGitPushRepoReplacedAfterAdvertisementOmitsRepo(t *testing.T) {
	const session = "alice"
	const reason = "repository_identity_changed"
	const refCount = 2*maxLoggedRefs + 1
	e := newConcEnv(t, session)

	var push strings.Builder
	for i := range refCount {
		cmd := zeroOID + " " + e.mainOID + " " + concRef(session, fmt.Sprintf("topic-%d", i))
		if i == 0 {
			cmd += "\x00report-status"
		}
		push.WriteString(testPktLine(cmd + "\n"))
	}
	push.WriteString("0000")
	res := runRawExecWithAdvertisementHook(t, e.h, sshgw.GitExecRequest{
		SessionID: session,
		Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
	}, true, []byte(push.String()), func() {
		e.auth.replacement.Store(true)
	})
	if !strings.Contains(res.stdout, "ng "+concRef(session, "topic-0")+" Baxter: GitHub repository "+concOwner+"/"+concRepo+" is no longer the repository the grant was approved for") {
		t.Fatalf("push did not report the repository identity refusal: %+v", res)
	}

	logs := e.logBuf.String()
	group := collectPushAuditGroup(t, logs)
	if group.Main.Reason != reason || group.Main.RefCount != refCount || len(group.Continuations) != 2 ||
		!slices.Equal(group.AllRefusalReasons, slices.Repeat([]string{reason}, refCount)) {
		t.Fatalf("unexpected push audit group: %+v", group)
	}
	if strings.Contains(logs, `"repo":`) {
		t.Errorf("unconfirmed repo present in push audit:\n%s", logs)
	}
}

// A repository whose name leads to a different repository partway through
// an operation, while access not pinned by a grant still holds, is
// refused without advice to remove a grant that does not exist.
func TestGitRepoChangedDuringOperationAdvice(t *testing.T) {
	const notGrant = "bx rm"
	auth := newConcAuth(t, "alice")
	h := &Handler{auth: auth, log: auditlog.New(&bytes.Buffer{}, 10)}
	channel := &denialChannel{}
	if h.verifyRepoIdentity(t.Context(), sshgw.GitExecRequest{SessionID: "alice", Channel: channel},
		ParsedCommand{Owner: concOwner, Repo: concRepo, Direction: DirectionFetch},
		&credservice.AuthorizationResult{RepoID: 1}) {
		t.Fatal("repo recheck unexpectedly succeeded")
	}
	if got := channel.stderr.String(); !strings.Contains(got, "changed during this operation") || strings.Contains(got, notGrant) {
		t.Fatalf("fetch recheck stderr = %q, want the change named without grant advice", got)
	}
	reason, _, msg := gitPushAuthFailure(nil, concOwner, concRepo, false, []RefUpdate{{Ref: "refs/heads/main"}})
	if reason != auditlog.DenialRepositoryIdentityChanged || !strings.Contains(msg, "changed during this operation") || strings.Contains(msg, notGrant) {
		t.Fatalf("push recheck = %s %q, want the change named without grant advice", reason, msg)
	}
}
