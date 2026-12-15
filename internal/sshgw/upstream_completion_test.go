package sshgw

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/relaygrid"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// TestConfirmUpstreamAlive covers the keepalive barrier's outcomes on a
// connection that stays up: answered (accepted or refused) confirms,
// unanswered times out after UpstreamKeepaliveTimeout, and the caller's
// context ending stops the wait at once.
func TestConfirmUpstreamAlive(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  func(*ssh.Request)
		cancel  bool
		wantErr error
		wantDur time.Duration
	}{
		{name: "refused", answer: func(r *ssh.Request) { _ = r.Reply(false, nil) }},
		{name: "accepted", answer: func(r *ssh.Request) { _ = r.Reply(true, nil) }},
		{name: "unanswered", answer: func(*ssh.Request) {}, wantErr: errKeepaliveTimeout, wantDur: UpstreamKeepaliveTimeout},
		{name: "cancelled", answer: func(*ssh.Request) {}, cancel: true, wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				keys := relaygrid.NewKeys(t)
				cli, srv := sshtest.NewMemPipes("box.test:22")
				done := make(chan struct{})
				go func() {
					defer close(done)
					sc, chans, reqs, err := ssh.NewServerConn(srv, keys.Server)
					if err != nil {
						return
					}
					defer sc.Close()
					go func() {
						for nc := range chans {
							_ = nc.Reject(ssh.Prohibited, "none")
						}
					}()
					for r := range reqs {
						tc.answer(r)
					}
				}()
				signer, err := ssh.ParsePrivateKey([]byte(keys.ClientPEM))
				if err != nil {
					t.Fatal(err)
				}
				host, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keys.HostKey))
				if err != nil {
					t.Fatal(err)
				}
				conn, chans, reqs, err := ssh.NewClientConn(cli, "box.test:22", &ssh.ClientConfig{
					User:            "deploy",
					Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
					HostKeyCallback: ssh.FixedHostKey(host),
				})
				if err != nil {
					t.Fatal(err)
				}
				client := ssh.NewClient(conn, chans, reqs)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancel {
					cancel()
				}
				start := time.Now()
				replyCtx, cancelReply := context.WithTimeoutCause(ctx, UpstreamKeepaliveTimeout, errKeepaliveTimeout)
				defer cancelReply()
				err = confirmUpstreamAlive(replyCtx, client)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ConfirmUpstreamAlive: %v, want %v", err, tc.wantErr)
				}
				if got := time.Since(start); got != tc.wantDur {
					t.Fatalf("waited %v, want %v", got, tc.wantDur)
				}
				_ = client.Close()
				<-done
			})
		})
	}
}
