package sshgw_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// TestBoxUpstreamFailureReported checks what the agent sees when Baxter
// cannot reach or log in to the box: the exec is accepted, stderr says why
// (classified, naming only the box and account, with the log id) and the
// exit status is 255, as ssh's own connection errors. Baxter log line
// with that log id keeps the underlying error.
func TestBoxUpstreamFailureReported(t *testing.T) {
	for _, tc := range []struct {
		name string
		// wrongHostKey pins a host key the box does not have; wrongAcctKey
		// gives Baxter an account key the box does not accept.
		wrongHostKey, wrongAcctKey bool
		// ecdsaPin pins an ECDSA host key, while the box has only an
		// Ed25519 one: a host key of another type.
		ecdsaPin bool
		// slowLogin makes the box answer the login only after the
		// Baxter's dial timeout.
		slowLogin bool
		dial      func() (net.Conn, error)
		want      string
		stage     string
	}{
		{
			name:  "dial",
			dial:  func() (net.Conn, error) { return nil, errors.New("connect: connection refused") },
			want:  "Baxter: could not connect to box " + concBox + ": the box is unreachable",
			stage: "dial",
		},
		{
			name:         "host key mismatch",
			wrongHostKey: true,
			want:         "Baxter: could not connect to box " + concBox + ": its host key does not match Baxter's configuration",
			stage:        "hostkey_mismatch",
		},
		{
			name:         "authentication",
			wrongAcctKey: true,
			want:         "Baxter: could not connect to box " + concBox + ": the box refused the login as " + concAccount,
			stage:        "auth",
		},
		{
			name:     "host key of another type",
			ecdsaPin: true,
			want:     "Baxter: could not connect to box " + concBox + ": its host key does not match Baxter's configuration",
			stage:    "hostkey_mismatch",
		},
		{
			name:      "login answered too late",
			slowLogin: true,
			want:      "Baxter: could not run the command on box " + concBox,
			stage:     "handshake",
		},
		{
			name: "other",
			dial: func() (net.Conn, error) {
				// A connection that closes before the SSH handshake.
				srv, client := net.Pipe()
				_ = srv.Close()
				return client, nil
			},
			want:  "Baxter: could not run the command on box " + concBox,
			stage: "handshake",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := startFakeTarget(t)
			pinned, gwAcctPEM := target.hostKeyAuth, target.acctPrivPEM
			addr := target.addr()
			if tc.slowLogin {
				var host string
				host, pinned = sshtest.GenerateEd25519KeyPair(t)
				addr = startSlowLoginBox(t, host)
			}
			if tc.wrongHostKey {
				_, pinned = sshtest.GenerateEd25519KeyPair(t)
			}
			if tc.wrongAcctKey {
				gwAcctPEM, _ = sshtest.GenerateEd25519KeyPair(t)
			}
			if tc.ecdsaPin {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				pub, err := ssh.NewPublicKey(&priv.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				pinned = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
			}
			cfg := concConfig(addr, pinned, gwAcctPEM, time.Hour)
			var logBuf sshtest.SyncBuffer
			log := auditlog.New(&logBuf, 100)
			svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			dialTimeout := 5 * time.Second
			if tc.slowLogin {
				dialTimeout = 500 * time.Millisecond
			}
			srv, err := sshgw.NewRelay(sshgw.Config{DialTimeout: dialTimeout}, svc, log)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			if tc.dial != nil {
				srv.SetDialContextForTest(func(context.Context, string, string) (net.Conn, error) { return tc.dial() })
			}
			start := quictest.SSH(t, svc.AgentTLSOptions(), srv.ServeQUIC)
			key, _ := allowBox(t, svc, "exec")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			ch, err := start(ctx, key, sshwire.Open{Operation: "exec", Box: concBox, Account: concAccount, Command: "touch ran"})
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			var stdout, stderr bytes.Buffer
			res, err := ch.Receive(&stdout, &stderr, nil)
			if err != nil || !bytes.Equal(res.Payload, sshwire.ExitStatusPayload(255)) {
				t.Fatalf("exec: %v, %v (stderr %q), want exit status 255", res, err, stderr.String())
			}
			m := regexp.MustCompile(`^(.*) \(log ([0-9a-f]{8})\)\n$`).FindStringSubmatch(stderr.String())
			if m == nil || m[1] != tc.want || stdout.Len() != 0 {
				t.Fatalf("stdout %q, stderr %q; want stderr %q (log <id>)", stdout.String(), stderr.String(), tc.want)
			}
			if target.commands.Load() != 0 {
				t.Fatal("the command ran on the box")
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

// startSlowLoginBox runs a box over TCP that answers a login only after 3 s,
// past Baxter's dial timeout in the test. It reads everything the
// Baxter sends meanwhile, so Baxter's writes go through and only the
// missing answer times out.
func startSlowLoginBox(t *testing.T, hostPEM string) string {
	t.Helper()
	hostKey, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			time.Sleep(3 * time.Second)
			return nil, errors.New("too late")
		},
	}
	cfg.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _, _, _ = ssh.NewServerConn(c, cfg)
			}()
		}
	}()
	return ln.Addr().String()
}
