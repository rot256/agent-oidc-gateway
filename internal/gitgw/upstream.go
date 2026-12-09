package gitgw

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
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

// UpstreamConnectStage classifies which phase of connecting to upstream Git SSH
// failed so audit logs record a fixed enum instead of raw x/crypto/ssh text.
type UpstreamConnectStage string

const (
	ConnectStageDial            UpstreamConnectStage = "dial"
	ConnectStageHandshake       UpstreamConnectStage = "handshake"
	ConnectStageHostKeyMismatch UpstreamConnectStage = "hostkey_mismatch"
	ConnectStageAuth            UpstreamConnectStage = "auth"
	ConnectStageOpenChannel     UpstreamConnectStage = "open_channel"
	ConnectStageEnv             UpstreamConnectStage = "env"
	ConnectStageExecRejected    UpstreamConnectStage = "exec_rejected"
	ConnectStageOther           UpstreamConnectStage = "other"
)

func (s UpstreamConnectStage) auditValue() string {
	switch s {
	case ConnectStageDial,
		ConnectStageHandshake,
		ConnectStageHostKeyMismatch,
		ConnectStageAuth,
		ConnectStageOpenChannel,
		ConnectStageEnv,
		ConnectStageExecRejected,
		ConnectStageOther:
		return string(s)
	default:
		return string(ConnectStageOther)
	}
}

var errUpstreamHostKeyMismatch = errors.New("upstream ssh host key mismatch")

// UpstreamConnectError reports a failure dialing, authenticating to, or
// starting an exec session on the upstream Git SSH server. Stage classifies the
// failure phase and LogID correlates the short client-facing message with the
// gateway audit log entry.
type UpstreamConnectError struct {
	Stage UpstreamConnectStage
	LogID string
	Err   error
}

func (e *UpstreamConnectError) Error() string {
	return fmt.Sprintf("gateway: could not connect to GitHub (log %s)", e.LogID)
}

func (e *UpstreamConnectError) Unwrap() error {
	return e.Err
}

func newLogID() string {
	id, err := randomHex(4)
	if err != nil {
		return "00000000"
	}
	return id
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

const rawTCPEOFHold = 100 * time.Millisecond

type trackedSSHConn struct {
	net.Conn
	ctxDone     <-chan struct{}
	releaseOnce sync.Once
	releaseEOF  chan struct{}

	mu           sync.Mutex
	closing      bool
	eofDelivered bool
	transportErr error
}

func newTrackedSSHConn(ctx context.Context, conn net.Conn) *trackedSSHConn {
	return &trackedSSHConn{
		Conn:       conn,
		ctxDone:    ctx.Done(),
		releaseEOF: make(chan struct{}),
	}
}

func (c *trackedSSHConn) releaseHeldEOF() {
	c.releaseOnce.Do(func() {
		close(c.releaseEOF)
	})
}

func (c *trackedSSHConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		if n > 0 {
			return n, nil
		}
		c.mu.Lock()
		closing := c.closing
		c.mu.Unlock()
		if !closing {
			// Hold raw TCP EOF briefly (until the channel request stream closes
			// via an already-queued SSH_MSG_CHANNEL_CLOSE or shutdown begins) so
			// x/crypto/ssh's mux loop processes any buffered channel close
			// packet before handshakeTransport closes incoming packets and
			// dropAll synthesizes channel EOF on active channels.
			timer := time.NewTimer(rawTCPEOFHold)
			select {
			case <-c.releaseEOF:
			case <-c.ctxDone:
			case <-timer.C:
			}
			timer.Stop()
			c.mu.Lock()
			if !c.closing {
				c.eofDelivered = true
			}
			c.mu.Unlock()
		}
		return 0, io.EOF
	}
	c.mu.Lock()
	if !c.closing && c.transportErr == nil {
		c.transportErr = err
	}
	c.mu.Unlock()
	return n, err
}

func (c *trackedSSHConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.mu.Lock()
		if !c.closing && c.transportErr == nil {
			c.transportErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *trackedSSHConn) markClosing() {
	c.mu.Lock()
	c.closing = true
	c.mu.Unlock()
	c.releaseHeldEOF()
}

func (c *trackedSSHConn) abortedBeforeChannelClose() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.transportErr != nil || c.eofDelivered
}

func (c *trackedSSHConn) hasTransportErr() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.transportErr != nil
}

func (h *Handler) dialUpstreamSSH(ctx context.Context) (*ssh.Client, *trackedSSHConn, UpstreamConnectStage, error) {
	dialer := &net.Dialer{Timeout: h.dialTimeout}
	tcpConn, err := dialer.DialContext(ctx, "tcp", h.upstreamAddr)
	if err != nil {
		return nil, nil, ConnectStageDial, fmt.Errorf("dial upstream ssh: %w", err)
	}
	tracked := newTrackedSSHConn(ctx, tcpConn)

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

	stopCancel := context.AfterFunc(ctx, func() {
		tracked.markClosing()
		_ = tracked.Close()
	})
	_ = tracked.SetDeadline(time.Now().Add(h.dialTimeout))
	c, chans, reqs, err := ssh.NewClientConn(tracked, h.upstreamAddr, clientCfg)
	stopCancel()
	if err != nil {
		tracked.markClosing()
		_ = tracked.Close()
		stage := ConnectStageHandshake
		if hostKeyMismatch.Load() || errors.Is(err, errUpstreamHostKeyMismatch) {
			stage = ConnectStageHostKeyMismatch
		} else if authAttempted.Load() {
			stage = ConnectStageAuth
		}
		return nil, nil, stage, fmt.Errorf("upstream ssh handshake: %w", err)
	}
	_ = tracked.SetDeadline(time.Time{})

	return ssh.NewClient(c, chans, reqs), tracked, "", nil
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type upstreamSession struct {
	client     *ssh.Client
	tracked    *trackedSSHConn
	ch         ssh.Channel
	stopCancel func() bool

	reqsDone             chan struct{}
	exitMu               sync.Mutex
	exitStatus           uint32
	gotExitStatus        bool
	gotExitSignal        bool
	badExitReq           bool
	channelClosedCleanly bool

	closeOnce sync.Once
}

func (h *Handler) openUpstreamExec(ctx context.Context, cmd, gitProtocol string) (*upstreamSession, error) {
	client, tracked, stage, err := h.dialUpstreamSSH(ctx)
	if err != nil {
		return nil, &UpstreamConnectError{Stage: stage, LogID: newLogID(), Err: err}
	}

	stopCancel := context.AfterFunc(ctx, func() {
		tracked.markClosing()
		_ = tracked.Close()
		_ = client.Close()
	})

	ch, upReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		stopCancel()
		tracked.markClosing()
		_ = tracked.Close()
		_ = client.Close()
		return nil, &UpstreamConnectError{Stage: ConnectStageOpenChannel, LogID: newLogID(), Err: fmt.Errorf("open upstream ssh session: %w", err)}
	}

	if gitProtocol != "" {
		envPayload := ssh.Marshal(struct {
			Name  string
			Value string
		}{Name: "GIT_PROTOCOL", Value: gitProtocol})
		// Match OpenSSH SendEnv: send before exec and continue if declined.
		if _, err := ch.SendRequest("env", true, envPayload); err != nil {
			stopCancel()
			tracked.markClosing()
			_ = ch.Close()
			_ = tracked.Close()
			_ = client.Close()
			return nil, &UpstreamConnectError{Stage: ConnectStageEnv, LogID: newLogID(), Err: fmt.Errorf("send upstream GIT_PROTOCOL: %w", err)}
		}
	}

	execPayload := ssh.Marshal(struct{ Command string }{Command: cmd})
	ok, err := ch.SendRequest("exec", true, execPayload)
	if err != nil {
		stopCancel()
		tracked.markClosing()
		_ = ch.Close()
		_ = tracked.Close()
		_ = client.Close()
		return nil, &UpstreamConnectError{Stage: ConnectStageOther, LogID: newLogID(), Err: fmt.Errorf("upstream ssh exec: %w", err)}
	}
	if !ok {
		stopCancel()
		tracked.markClosing()
		_ = ch.Close()
		_ = tracked.Close()
		_ = client.Close()
		return nil, &UpstreamConnectError{Stage: ConnectStageExecRejected, LogID: newLogID(), Err: errors.New("upstream ssh server rejected exec request")}
	}

	s := &upstreamSession{
		client:     client,
		tracked:    tracked,
		ch:         ch,
		stopCancel: stopCancel,
		reqsDone:   make(chan struct{}),
		exitStatus: 255,
	}

	go func() {
		defer func() {
			tracked.releaseHeldEOF()
			close(s.reqsDone)
		}()
		for r := range upReqs {
			switch r.Type {
			case "exit-status":
				s.exitMu.Lock()
				if len(r.Payload) == 4 && !s.gotExitStatus && !s.gotExitSignal {
					rawCode := binary.BigEndian.Uint32(r.Payload)
					if rawCode > 255 {
						rawCode = 255
					}
					s.exitStatus = rawCode
					s.gotExitStatus = true
				} else {
					s.badExitReq = true
				}
				s.exitMu.Unlock()
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			case "exit-signal":
				s.exitMu.Lock()
				s.gotExitSignal = true
				s.exitStatus = 255
				s.exitMu.Unlock()
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			default:
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
			}
		}
		if !tracked.abortedBeforeChannelClose() {
			s.exitMu.Lock()
			s.channelClosedCleanly = true
			s.exitMu.Unlock()
			tracked.markClosing()
		}
	}()

	return s, nil
}

func (s *upstreamSession) WaitExit(ctx context.Context, cleanOutputs bool) uint32 {
	<-s.reqsDone
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	if !s.gotExitStatus || s.gotExitSignal || s.badExitReq || !cleanOutputs ||
		!s.channelClosedCleanly || s.tracked.hasTransportErr() || ctx.Err() != nil {
		return 255
	}
	return s.exitStatus
}

func (s *upstreamSession) Abort() {
	s.tracked.markClosing()
	_ = s.ch.Close()
	_ = s.tracked.Close()
	_ = s.client.Close()
}

func (s *upstreamSession) Close() {
	s.closeOnce.Do(func() {
		s.stopCancel()
		s.tracked.markClosing()
		_ = s.ch.Close()
		_ = s.tracked.Close()
		_ = s.client.Close()
		<-s.reqsDone
	})
}
