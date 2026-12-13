package sshgw_test

import (
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// TestCertificateExpiryCancelsAtOnce lets the agent's certificate expire
// during a git exec and a box exec while the agent is slow to close its
// side after the gateway's end of file. The operation must be cancelled
// when the certificate expires; only the socket's drain may wait for the
// agent.
func TestCertificateExpiryCancelsAtOnce(t *testing.T) {
	for _, git := range []bool{true, false} {
		name := "box exec"
		if git {
			name = "git exec"
		}
		t.Run(name, func(t *testing.T) {
			e := newConcEnv(t)
			e.serve()
			session := e.newSession(t)
			ca, err := ssh.ParsePrivateKey([]byte(e.caKeyPEM))
			if err != nil {
				t.Fatal(err)
			}
			pem, _ := sshtest.GenerateEd25519KeyPair(t)
			key, err := ssh.ParsePrivateKey([]byte(pem))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			expiry := now.Truncate(time.Second).Add(3 * time.Second)
			cert := &ssh.Certificate{
				Key:             key.PublicKey(),
				CertType:        ssh.UserCert,
				KeyId:           session.id,
				ValidPrincipals: []string{session.id},
				ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
				ValidBefore:     uint64(expiry.Unix()),
			}
			if err := cert.SignCert(rand.Reader, ca); err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewCertSigner(cert, key)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := net.Dial("tcp", e.ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			stall := &stallAtEOF{Conn: raw, eof: make(chan struct{}), release: make(chan struct{})}
			defer close(stall.release)
			user, command := concBox+"+"+concAccount, "block"
			if git {
				user, command = "git", "git-upload-pack 'o/r.git'"
			}
			c, chans, reqs, err := ssh.NewClientConn(stall, e.ln.Addr().String(), &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				User:            user,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
				HostKeyCallback: ssh.FixedHostKey(e.srv.HostPublicKey()),
			})
			if err != nil {
				t.Fatal(err)
			}
			client := ssh.NewClient(c, chans, reqs)
			s, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(command); err != nil {
				t.Fatal(err)
			}
			active := func() int64 { return e.target.activeExecs.Load() }
			if git {
				<-e.git.started
				active = e.git.active.Load
			} else {
				e.target.waitBlockStarts(t, 1)
			}
			select {
			case <-stall.eof:
			case <-time.After(10 * time.Second):
				t.Fatal("the gateway did not close the connection when the certificate expired")
			}
			// The agent still has not closed its side.
			waitFor(t, "the operation to be cancelled", func() bool { return active() == 0 })
			if late := time.Since(expiry); late > time.Second {
				t.Fatalf("the operation ran %s after the certificate expired", late)
			}
		})
	}
}
