package gitgw

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

const (
	// DefaultUpstreamAddr is the default GitHub SSH endpoint (§6.1).
	DefaultUpstreamAddr = "github.com:22"
	// DefaultUpstreamUser is the SSH username used when connecting to GitHub.
	DefaultUpstreamUser = "git"
)

// DefaultGitHubHostKeys are GitHub's published SSH host keys (api.github.com/meta).
var DefaultGitHubHostKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

var errUpstreamHostKeyMismatch = errors.New("upstream ssh host key mismatch")

// githubConnectMessage is the agent's message for a failure to connect to
// GitHub: fixed text and the log id of the line that records the error.
func githubConnectMessage(e *sshgw.UpstreamConnectError) string {
	return "Baxter: could not connect to GitHub (log " + e.LogID + ")"
}

func parsePinnedHostKeys(raw []string) ([]ssh.PublicKey, []string, error) {
	if len(raw) == 0 {
		raw = DefaultGitHubHostKeys
	}
	keys := make([]ssh.PublicKey, 0, len(raw))
	algoSeen := make(map[string]struct{})
	var algos []string
	addAlgo := func(a string) {
		if _, ok := algoSeen[a]; !ok {
			algoSeen[a] = struct{}{}
			algos = append(algos, a)
		}
	}
	for _, entry := range raw {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(entry))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid pinned upstream host key: %w", err)
		}
		keys = append(keys, pub)
		if pub.Type() == ssh.KeyAlgoRSA {
			addAlgo(ssh.KeyAlgoRSASHA512)
			addAlgo(ssh.KeyAlgoRSASHA256)
		} else {
			addAlgo(pub.Type())
		}
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("at least one pinned upstream host key is required")
	}
	return keys, algos, nil
}

func (h *Handler) verifyUpstreamHostKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	got := key.Marshal()
	for _, pinned := range h.hostKeys {
		if subtle.ConstantTimeCompare(got, pinned.Marshal()) == 1 {
			return nil
		}
	}
	return errUpstreamHostKeyMismatch
}

func (h *Handler) dialUpstreamSSH(ctx context.Context) (*ssh.Client, net.Conn, sshgw.UpstreamConnectStage, error) {
	dialer := &net.Dialer{Timeout: h.dialTimeout}
	dial := dialer.DialContext
	if h.dialContext != nil {
		dial = h.dialContext
	}
	tcpConn, err := dial(ctx, "tcp", h.upstreamAddr)
	if err != nil {
		return nil, nil, sshgw.ConnectStageDial, fmt.Errorf("dial upstream ssh: %w", err)
	}

	var (
		hostKeyMismatch atomic.Bool
		authAttempted   atomic.Bool
	)
	// Prefer hybrid post-quantum key exchange when offered, without requiring it
	// (GitHub and some stand-in servers may only offer classical KEX, §3).
	clientCfg := &ssh.ClientConfig{
		User: h.upstreamUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(h.ownerSigner)},
		AuthCallback: func(_ *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			authAttempted.Store(true)
			return nil, nil
		},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			err := h.verifyUpstreamHostKey(hostname, remote, key)
			if errors.Is(err, errUpstreamHostKeyMismatch) {
				hostKeyMismatch.Store(true)
			}
			return err
		},
		HostKeyAlgorithms: h.hostKeyAlgos,
		Timeout:           h.dialTimeout,
	}

	stopCancel := context.AfterFunc(ctx, func() { _ = tcpConn.Close() })
	_ = tcpConn.SetDeadline(time.Now().Add(h.dialTimeout))
	c, chans, reqs, err := ssh.NewClientConn(tcpConn, h.upstreamAddr, clientCfg)
	stopCancel()
	if err != nil {
		stage := sshgw.HandshakeStage(sshgw.HandshakeFailure{
			Err:               err,
			HostKeyAlgorithms: h.hostKeyAlgos,
			HostKeyRejected:   hostKeyMismatch.Load() || errors.Is(err, errUpstreamHostKeyMismatch),
			AuthAttempted:     authAttempted.Load(),
		})
		_ = tcpConn.Close()
		return nil, nil, stage, fmt.Errorf("upstream ssh handshake: %w", err)
	}
	_ = tcpConn.SetDeadline(time.Time{})

	if recorder, ok := h.auth.(interface{ RecordCredentialUse(string) }); ok {
		recorder.RecordCredentialUse("github_ssh_key")
	}
	return ssh.NewClient(c, chans, reqs), tcpConn, "", nil
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// upstreamSession is one upstream exec. Its exit status is trusted only
// under the completion rule (rule 93, design.md "Git exit status"): the
// exec reported it, both output streams ended, and a keepalive@openssh.com
// sent after that was answered. x/crypto/ssh synthesizes a channel's EOF
// and close when the connection ends, and a server may send the exit
// status before its last output (OpenSSH, session.c session_exit_message);
// the reply proves the connection's packet loop was still running after
// the EOF the relay saw, so that EOF, and everything before it, came from
// the upstream.
type upstreamSession struct {
	client     *ssh.Client
	conn       net.Conn
	ch         ssh.Channel
	out        io.Reader // ch's stdout, read through window-adjust errors
	errOut     io.Reader // ch's stderr, likewise
	stopCancel func() bool
	exit       *sshgw.ExitRequests

	closeOnce    sync.Once
	windowFailed atomic.Bool
}

func (h *Handler) openUpstreamExec(ctx context.Context, cmd, gitProtocol string) (*upstreamSession, error) {
	client, conn, stage, err := h.dialUpstreamSSH(ctx)
	if err != nil {
		return nil, sshgw.NewUpstreamConnectError(stage, err)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	fail := func(connectErr *sshgw.UpstreamConnectError) (*upstreamSession, error) {
		stopCancel()
		_ = conn.Close()
		return nil, connectErr
	}

	ch, upReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		return fail(sshgw.NewUpstreamConnectError(sshgw.ConnectStageOpenChannel, fmt.Errorf("open upstream ssh session: %w", err)))
	}

	if gitProtocol != "" {
		envPayload := ssh.Marshal(struct {
			Name  string
			Value string
		}{Name: "GIT_PROTOCOL", Value: gitProtocol})
		// Match OpenSSH SendEnv: send before exec and continue if declined.
		if _, err := ch.SendRequest("env", true, envPayload); err != nil {
			return fail(sshgw.NewUpstreamConnectError(sshgw.ConnectStageEnv, fmt.Errorf("send upstream GIT_PROTOCOL: %w", err)))
		}
	}

	execPayload := ssh.Marshal(struct{ Command string }{Command: cmd})
	ok, err := ch.SendRequest("exec", true, execPayload)
	if err != nil {
		return fail(sshgw.NewUpstreamConnectError(sshgw.ConnectStageOther, fmt.Errorf("upstream ssh exec: %w", err)))
	}
	if !ok {
		return fail(sshgw.NewUpstreamConnectError(sshgw.ConnectStageExecRejected, errors.New("upstream ssh server rejected exec request")))
	}

	s := &upstreamSession{
		client:     client,
		conn:       conn,
		ch:         ch,
		stopCancel: stopCancel,
		exit:       sshgw.NewExitRequests(upReqs),
	}
	onWindowFailure := sync.OnceFunc(func() {
		s.windowFailed.Store(true)
		s.Abort()
	})
	s.out = sshgw.UpstreamOutput(ch, onWindowFailure)
	s.errOut = sshgw.UpstreamOutput(ch.Stderr(), onWindowFailure)
	return s, nil
}

type relayResult struct {
	status sshwire.ExitStatus
	reason sshgw.RelayFailure
}

func failedRelay(reason sshgw.RelayFailure) relayResult {
	return relayResult{status: sshwire.ExitTransportError, reason: reason}
}

// WaitExit confirms the upstream result once both output streams have been
// read. A push checks delivery separately, after its buffered writes finish.
func (s *upstreamSession) WaitExit(ctx context.Context, cleanOutputs bool) relayResult {
	res := s.confirmExit(ctx, cleanOutputs)
	if res.reason != "" {
		s.Abort()
	}
	return res
}

func (s *upstreamSession) confirmExit(ctx context.Context, cleanOutputs bool) relayResult {
	if ctx.Err() != nil {
		return failedRelay(sshgw.RelayFailureCancelled)
	}
	if !cleanOutputs {
		return failedRelay(sshgw.RelayFailureOutputIncomplete)
	}
	if s.windowFailed.Load() {
		return failedRelay(sshgw.RelayFailureWindowFailed)
	}
	select {
	case <-s.exit.Known():
	case <-ctx.Done():
		return failedRelay(sshgw.RelayFailureCancelled)
	}
	if s.exit.Result().Type != sshwire.ReqExitStatus {
		return failedRelay(sshgw.RelayFailureNoExitStatus)
	}
	res, err := s.exit.ConfirmAndResult(ctx, s.client, sshgw.UpstreamKeepaliveTimeout)
	switch {
	case ctx.Err() != nil:
		return failedRelay(sshgw.RelayFailureCancelled)
	case err != nil:
		return failedRelay(sshgw.RelayFailureUnconfirmed)
	case res.Type != sshwire.ReqExitStatus:
		return failedRelay(sshgw.RelayFailureNoExitStatus)
	default:
		return relayResult{status: min(res.Status, sshwire.ExitStatusMax)}
	}
}

// Abort closes the dedicated raw connection. An SSH channel close would
// need the transport lock, which a blocked keepalive write can hold.
func (s *upstreamSession) Abort() { _ = s.conn.Close() }

func (s *upstreamSession) Close() {
	s.closeOnce.Do(func() {
		s.stopCancel()
		s.Abort()
		<-s.exit.Done()
	})
}

// relayUpstreamOutput copies the upstream's stdout and stderr to the
// agent's and reports whether both reached their end with every byte
// delivered. It reads through window-adjust errors (sshgw.UpstreamOutput),
// delivering what the upstream already sent. When a write to the agent
// fails it aborts the upstream, so the other copy, and the upstream
// command, do not wait on an agent that will never read.
func relayUpstreamOutput(up *upstreamSession, stdout, stderr io.Writer) bool {
	var (
		wg                 sync.WaitGroup
		outClean, errClean atomic.Bool
	)
	copyStream := func(dst io.Writer, src io.Reader, clean *atomic.Bool) {
		defer wg.Done()
		readErr, writeErr := copyUpstream(dst, src)
		if writeErr != nil {
			up.Abort()
			return
		}
		clean.Store(readErr == nil)
	}
	wg.Add(2)
	go copyStream(stdout, up.out, &outClean)
	go copyStream(stderr, up.errOut, &errClean)
	wg.Wait()
	return outClean.Load() && errClean.Load()
}

// copyUpstream copies src to dst until src's EOF, returning the upstream
// read error (nil at EOF) and the agent write error apart.
func copyUpstream(dst io.Writer, src io.Reader) (readErr, writeErr error) {
	buf := make([]byte, 32<<10)
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if werr == nil && nw != nr {
				werr = io.ErrShortWrite
			}
			if werr != nil {
				return nil, werr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil, nil
			}
			return rerr, nil
		}
	}
}
