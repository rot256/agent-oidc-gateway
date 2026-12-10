package gitgw

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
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
		{name: "repository identity changed", session: session, repo: concOwner + "/" + concRepo, reason: "repo_identity_unverified", replaced: true},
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
