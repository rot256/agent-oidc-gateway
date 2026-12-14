package gitgw

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/relaygrid"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// TestRelayCompletionGrid runs every relaygrid case through the git
// relay's upstream session (relay-completion design, rule 93) and compares
// the exit status it reports, and the bytes the agent received, with the
// oracle computed from the script.
func TestRelayCompletionGrid(t *testing.T) {
	for _, c := range relaygrid.Cases() {
		t.Run(c.Name(), func(t *testing.T) {
			var got uint32
			var stdout, stderr []byte
			synctest.Test(t, func(t *testing.T) {
				got, stdout, stderr = runGitGridCase(t, c)
			})
			known, isKnown := knownGridFailures(c)
			relaygrid.Judge(t, c, got, stdout, stderr, known, isKnown)
		})
	}
}

// runGitGridCase plays one case and returns the status the relay reports
// and the bytes the agent received.
func runGitGridCase(t *testing.T, c relaygrid.Case) (uint32, []byte, []byte) {
	keys := relaygrid.NewKeys(t)
	var logBuf sshtest.SyncBuffer
	h, err := New(Config{
		SSHKeyPEM:    keys.ClientPEM,
		UpstreamAddr: "upstream.test:22",
		UpstreamUser: "git",
		HostKeys:     []string{keys.HostKey},
	}, newConcAuth(t), auditlog.New(&logBuf, 10))
	if err != nil {
		t.Fatal(err)
	}
	var server sync.WaitGroup
	defer server.Wait()
	h.dialContext = func(context.Context, string, string) (net.Conn, error) {
		cli, srv := sshtest.NewMemPipes("upstream.test:22")
		server.Add(1)
		go func() {
			defer server.Done()
			relaygrid.Play(c, srv, keys.Server)
		}()
		return cli, nil
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	up, err := h.openUpstreamExec(ctx, "git-upload-pack 'acme/widgets.git'", "")
	if err != nil {
		t.Fatalf("open upstream exec: %v", err)
	}
	defer up.Close()
	_ = up.ch.CloseWrite()

	release := make(chan struct{})
	stdout, stderr := relaygrid.NewSinks(c, release)
	status := make(chan uint32, 1)
	go func() { status <- relayForGrid(ctx, up, stdout, stderr) }()
	if c.Sink == relaygrid.Slow {
		// Everything the upstream and the transport do happens first.
		synctest.Wait()
		close(release)
	}
	select {
	case s := <-status:
		return s, stdout.Bytes(), stderr.Bytes()
	case <-time.After(time.Hour):
		// Still waiting after an hour of fake time: report it, then
		// unblock the relay.
		up.Abort()
		<-status
		return relaygrid.Hung, nil, nil
	}
}
