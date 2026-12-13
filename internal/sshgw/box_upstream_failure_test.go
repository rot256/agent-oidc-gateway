package sshgw_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// TestBoxUpstreamFailureReported checks what the agent sees when the gateway
// cannot reach or log in to the box: the exec is accepted, stderr says why
// (classified, naming only the box and account, with the log id) and the
// exit status is 255, as ssh's own connection errors. The gateway log line
// with that log id keeps the underlying error.
func TestBoxUpstreamFailureReported(t *testing.T) {
	const boxAddr = "192.0.2.7:2222"
	for _, tc := range []struct {
		name string
		// wrongHostKey pins a host key the box does not have; wrongAcctKey
		// gives the gateway an account key the box does not accept.
		wrongHostKey, wrongAcctKey bool
		dial                       func(box *pipeListener) (net.Conn, error)
		want                       string
		stage                      string
	}{
		{
			name:  "dial",
			dial:  func(*pipeListener) (net.Conn, error) { return nil, errors.New("connect: connection refused") },
			want:  "gateway: could not connect to box " + concBox + ": the box is unreachable",
			stage: "dial",
		},
		{
			name:         "host key mismatch",
			wrongHostKey: true,
			want:         "gateway: could not connect to box " + concBox + ": its host key does not match the gateway's configuration",
			stage:        "hostkey_mismatch",
		},
		{
			name:         "authentication",
			wrongAcctKey: true,
			want:         "gateway: could not connect to box " + concBox + ": the box refused the login as " + concAccount,
			stage:        "auth",
		},
		{
			name: "other",
			dial: func(*pipeListener) (net.Conn, error) {
				// A connection that closes before the SSH handshake.
				srv, client := net.Pipe()
				_ = srv.Close()
				return client, nil
			},
			want:  "gateway: could not run the command on box " + concBox,
			stage: "handshake",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			boxHostPEM, boxHostKey := sshtest.GenerateEd25519KeyPair(t)
			acctPEM, acctPubAuth := sshtest.GenerateEd25519KeyPair(t)
			signPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			pinned, gwAcctPEM := boxHostKey, acctPEM
			if tc.wrongHostKey {
				_, pinned = sshtest.GenerateEd25519KeyPair(t)
			}
			if tc.wrongAcctKey {
				gwAcctPEM, _ = sshtest.GenerateEd25519KeyPair(t)
			}
			cfg := concConfig(hostPEM, caPEM, signPEM, boxAddr, pinned, gwAcctPEM, time.Hour)
			var logBuf sshtest.SyncBuffer
			log := auditlog.New(&logBuf, 100)
			svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: hostPEM, CAKeyPEM: caPEM}, svc, log)
			if err != nil {
				t.Fatal(err)
			}
			boxLn, execStarted, _, closeBox := startPipeBox(t, boxHostPEM, acctPubAuth)
			defer closeBox()
			srv.SetDialContextForTest(func(context.Context, string, string) (net.Conn, error) {
				if tc.dial != nil {
					return tc.dial(boxLn)
				}
				return boxLn.dial()
			})
			ln := newPipeListener()
			serveDone := make(chan error, 1)
			go func() { serveDone <- srv.Serve(ln) }()
			defer func() {
				_ = srv.Close()
				<-serveDone
			}()

			sess, _ := newConcSession(t, svc)
			raw, err := ln.dial()
			if err != nil {
				t.Fatal(err)
			}
			c, chans, reqs, err := ssh.NewClientConn(raw, "pipe", &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				User:            concBox + "+" + concAccount,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(sess.signer)},
				HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
			})
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			client := ssh.NewClient(c, chans, reqs)
			defer client.Close()
			s, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var stdout, stderr bytes.Buffer
			s.Stdout, s.Stderr = &stdout, &stderr
			err = s.Run("touch ran")
			var exitErr *ssh.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 255 {
				t.Fatalf("exec: %v (stderr %q), want exit status 255", err, stderr.String())
			}
			m := regexp.MustCompile(`^(.*) \(log ([0-9a-f]{8})\)\n$`).FindStringSubmatch(stderr.String())
			if m == nil || m[1] != tc.want || stdout.Len() != 0 {
				t.Fatalf("stdout %q, stderr %q; want stderr %q (log <id>)", stdout.String(), stderr.String(), tc.want)
			}
			select {
			case <-execStarted:
				t.Fatal("the command ran on the box")
			default:
			}

			var line string
			for _, l := range strings.Split(logBuf.String(), "\n") {
				if strings.Contains(l, `"log_id":"`+m[2]+`"`) {
					line = l
				}
			}
			if !strings.Contains(line, `"msg":"ssh_upstream_failed"`) || !strings.Contains(line, `"stage":"`+tc.stage+`"`) ||
				!strings.Contains(line, `"error":"`) {
				t.Fatalf("log line for log id %s: %q\nlog:\n%s", m[2], line, logBuf.String())
			}
		})
	}
}
