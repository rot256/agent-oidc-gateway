package sshgw_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type echoGit struct{ starts chan sshgw.GitExecRequest }

func (g echoGit) HandleExec(ctx context.Context, r sshgw.GitExecRequest) {
	g.starts <- r
	_, _ = io.Copy(r.Channel, r.Channel)
	_ = r.Channel.CloseWrite()
	_, _ = sshwire.SendExitStatus(r.Channel, sshwire.ExitOK)
}

func TestQUICRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	env := newConcEnv(t)
	svc := env.svc
	peer, _, cert := enrolled.ClientCertificate(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := svc.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grant := func(mode string) string {
		t.Helper()
		input := credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{{Permission: "ssh:" + concBox + ":" + concAccount + ":" + mode, Target: concBox}}}
		req, err := svc.RequestAccess(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		v, err := svc.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		approval := credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, v.RequestNonce), v.Terms)
		if _, err = svc.ApproveRequest(approval, req.RequestID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		return req.SessionID
	}
	sessionID := grant("exec")
	git := echoGit{make(chan sshgw.GitExecRequest, 4)}
	relay, err := sshgw.NewRelay(sshgw.Config{GitHandler: git}, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	pair, serverCert := quictest.Certificate(t)
	pins, err := tlsutil.ParsePinnedServerCerts(serverCert)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tlsutil.AgentServerConfig(pair, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	server := quictest.Serve(t, quictest.Listen(t), cfg, svc.AgentHandler(), relay.ServeQUIC)
	origin, err := tlsutil.CanonicalizeOrigin("https://" + server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dial := func(open sshwire.Open, key *tls.Certificate) *sshwire.Client {
		t.Helper()
		client, err := tlsutil.PinnedGatewayTLSConfig(origin, pins, tlsutil.PinnedTLSOptions{ClientCert: key})
		if err != nil {
			t.Fatal(err)
		}
		client.NextProtos = []string{tlsutil.SSHProtocol}
		conn, err := quic.DialAddr(ctx, origin.DialAddr(), client, nil)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := sshwire.Start(ctx, conn, open)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ch.Close() })
		return ch
	}
	exec := sshwire.Open{Operation: "exec", Box: concBox, Account: concAccount, Command: "cat"}
	sftp := sshwire.Open{Operation: "sftp", Box: concBox, Account: concAccount}
	fetch := sshwire.Open{Operation: "git", Command: "git-upload-pack 'acme/repo.git'", GitProtocol: "version=2"}
	denied := func(open sshwire.Open, key *tls.Certificate, why string) {
		t.Helper()
		ch := dial(open, key)
		defer ch.Close()
		var stderr bytes.Buffer
		result, err := ch.Receive(nil, &stderr, nil)
		if err != nil || !bytes.Equal(result.Payload, sshwire.ExitStatusPayload(sshwire.ExitError)) || !strings.Contains(stderr.String(), why) {
			t.Fatalf("denied %s: %v, %q, %v", open.Operation, result, stderr.String(), err)
		}
	}
	_, _, other := enrolled.ClientCertificate(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	denied(exec, &other, "ssh:"+concBox+":"+concAccount+":exec")
	denied(sftp, &cert, ":sftp")
	mixed := fetch
	mixed.Box = concBox
	denied(mixed, &cert, "invalid SSH session")
	for _, open := range []sshwire.Open{exec, fetch} {
		ch := dial(open, &cert)
		payload := bytes.Repeat([]byte{0, 255, 'a', 'b'}, 64000)
		go func() { _, _ = ch.Data.Write(payload); _ = ch.Data.Close() }()
		var out, diagnostic bytes.Buffer
		started := false
		res, err := ch.Receive(&out, &diagnostic, func() error { started = true; return nil })
		_ = ch.Close()
		if err != nil || !bytes.Equal(res.Payload, sshwire.ExitStatusPayload(0)) || !bytes.Equal(out.Bytes(), payload) || started != (open.Operation == "exec") {
			t.Fatalf("%s: started=%v, got %d bytes, %v, %s, %v", open.Operation, started, out.Len(), res, diagnostic.String(), err)
		}
	}
	if len(git.starts) != 1 {
		t.Fatal("unexpected Git dispatch count")
	}
	if req := <-git.starts; req.SessionID != sessionID || req.Command != fetch.Command || req.GitProtocol != fetch.GitProtocol {
		t.Fatal("lost Git authority or command")
	}
	grant("sftp")
	exec.Command = "block"
	for _, open := range []sshwire.Open{exec, sftp} {
		ch := dial(open, &cert)
		started, ended := make(chan struct{}), make(chan error, 1)
		go func() {
			_, err := ch.Receive(nil, nil, func() error { close(started); return nil })
			ended <- err
		}()
		select {
		case <-started:
		case err := <-ended:
			t.Fatalf("%s ended before acknowledgement: %v", open.Operation, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		env.target.waitBlockStarts(t, 1)
		pair := sshPairForTest()
		pair.Permission = "ssh:" + concBox + ":" + concAccount + ":" + open.Operation
		auth, err := svc.AuthorizeSession(ctx, sessionID, pair)
		if err != nil {
			t.Fatal(err)
		}
		if err = svc.RevokeGrant(ctx, sessionID, auth.GrantID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-ended:
			if err == nil {
				t.Fatalf("%s grant revocation reported success", open.Operation)
			}
		case <-time.After(concBoundary):
			t.Fatalf("revoking %s did not interrupt the stream", open.Operation)
		}
		_ = ch.Close()
	}
}
