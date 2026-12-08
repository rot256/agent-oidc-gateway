package gitgw

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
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

	envGitHelper = "GW_GIT_HELPER"
	envSSHSock   = "GW_SSH_SOCK"
	envSSHToken  = "GW_SSH_TOKEN"

	helperSSHShim    = "ssh-shim"
	helperPreReceive = "pre-receive"

	frameInit     byte = 1
	frameStdin    byte = 2
	frameStdinEOF byte = 3
	frameStdout   byte = 4
	frameStderr   byte = 5
	frameExit     byte = 6

	maxFrameBytes = 4 << 20 // 4 MiB
)

// DefaultGitHubHostKeys are GitHub's published SSH host keys (api.github.com/meta).
var DefaultGitHubHostKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

type shimInitPayload struct {
	Token       string `json:"token"`
	Command     string `json:"command"`
	GitProtocol string `json:"git_protocol,omitempty"`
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
	return errors.New("upstream ssh host key mismatch")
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

func (h *Handler) dialUpstreamSSH(ctx context.Context) (*ssh.Client, *trackedSSHConn, error) {
	dialer := &net.Dialer{Timeout: h.dialTimeout}
	tcpConn, err := dialer.DialContext(ctx, "tcp", h.upstreamAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("dial upstream ssh: %w", err)
	}
	tracked := newTrackedSSHConn(ctx, tcpConn)

	// Prefer hybrid post-quantum key exchange when offered, without requiring it
	// (GitHub and some stand-in servers may only offer classical KEX, §3).
	clientCfg := &ssh.ClientConfig{
		User:              h.upstreamUser,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(h.ownerSigner)},
		HostKeyCallback:   h.verifyUpstreamHostKey,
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
		return nil, nil, fmt.Errorf("upstream ssh handshake: %w", err)
	}
	_ = tracked.SetDeadline(time.Time{})

	return ssh.NewClient(c, chans, reqs), tracked, nil
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// withUpstreamSSH opens a single-use private Unix socket that authorizes
// exactly one upstream SSH exec of expectedCmd using the gateway's in-memory
// owner SSH key. The key never leaves the gateway process (§6.4).
func (h *Handler) withUpstreamSSH(ctx context.Context, expectedCmd string, fn func(sockPath, token string) error) error {
	return h.withUpstreamSSHLimited(ctx, expectedCmd, 0, fn)
}

func (h *Handler) withUpstreamSSHLimited(ctx context.Context, expectedCmd string, maxStdoutBytes int64, fn func(sockPath, token string) error) error {
	token, err := randomHex(32)
	if err != nil {
		return fmt.Errorf("generate upstream op token: %w", err)
	}
	sockID, err := randomHex(8)
	if err != nil {
		return fmt.Errorf("generate upstream socket name: %w", err)
	}
	sockPath := filepath.Join(h.sockDir, "u-"+sockID+".sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen upstream shim socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return fmt.Errorf("chmod upstream shim socket: %w", err)
	}

	opCtx, cancelOp := context.WithCancel(ctx)
	defer func() {
		cancelOp()
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	var (
		wg            sync.WaitGroup
		exceededMu    sync.Mutex
		limitExceeded bool
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		stopAccept := context.AfterFunc(opCtx, func() { _ = ln.Close() })
		conn, err := ln.Accept()
		stopAccept()
		// Single-use: close listener immediately after accepting one connection.
		_ = ln.Close()
		if err != nil {
			return
		}
		defer conn.Close()
		if h.serveUpstreamShimConn(opCtx, conn, token, expectedCmd, maxStdoutBytes) {
			exceededMu.Lock()
			limitExceeded = true
			exceededMu.Unlock()
		}
	}()

	fnErr := fn(sockPath, token)
	cancelOp()
	_ = ln.Close()
	wg.Wait()
	exceededMu.Lock()
	exceeded := limitExceeded
	exceededMu.Unlock()
	if exceeded {
		return fmt.Errorf("%w: upstream stream exceeded %d bytes", errOutputLimitExceeded, maxStdoutBytes)
	}
	return fnErr
}

func (h *Handler) serveUpstreamShimConn(ctx context.Context, conn net.Conn, expectedToken, expectedCmd string, maxStdoutBytes int64) (stdoutExceeded bool) {
	stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopConn()

	var writeMu sync.Mutex
	sendFrame := func(typ byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeFrame(conn, typ, payload)
	}
	sendExit := func(code uint32, errMsg string) {
		if errMsg != "" {
			_ = sendFrame(frameStderr, []byte(errMsg))
		}
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], code)
		_ = sendFrame(frameExit, buf[:])
	}

	_ = conn.SetReadDeadline(time.Now().Add(h.dialTimeout))
	typ, payload, err := readFrame(conn)
	if err != nil || typ != frameInit {
		sendExit(255, "gateway: invalid upstream shim handshake\n")
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var initMsg shimInitPayload
	if err := json.Unmarshal(payload, &initMsg); err != nil {
		sendExit(255, "gateway: malformed upstream shim request\n")
		return
	}
	if subtle.ConstantTimeCompare([]byte(initMsg.Token), []byte(expectedToken)) != 1 {
		h.log.Warn("git_upstream_op_rejected", "reason", "invalid_token")
		sendExit(255, "gateway: unauthorized upstream operation\n")
		return
	}
	if initMsg.Command != expectedCmd {
		h.log.Warn("git_upstream_op_rejected", "reason", "command_mismatch")
		sendExit(255, "gateway: upstream command mismatch\n")
		return
	}
	if initMsg.GitProtocol != "" && !ValidGitProtocol(initMsg.GitProtocol) {
		h.log.Warn("git_upstream_op_rejected", "reason", "invalid_git_protocol")
		sendExit(255, "gateway: invalid GIT_PROTOCOL\n")
		return
	}

	auditClient := gitAuditClientFromContext(ctx)
	client, rawConn, err := h.dialUpstreamSSH(ctx)
	if err != nil {
		h.logWarn(auditClient, "git_upstream_dial_failed", "error", err.Error())
		sendExit(255, "gateway: upstream ssh connection failed\n")
		return
	}
	var (
		muxWaitDone = make(chan struct{})
		muxWaitErr  error
	)
	go func() {
		muxWaitErr = client.Wait()
		close(muxWaitDone)
	}()
	defer func() {
		rawConn.markClosing()
		_ = client.Close()
		<-muxWaitDone
	}()

	stopClient := context.AfterFunc(ctx, func() {
		rawConn.markClosing()
		_ = client.Close()
	})
	defer stopClient()

	upCh, upReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		h.logWarn(auditClient, "git_upstream_channel_failed", "error", err.Error())
		sendExit(255, "gateway: upstream ssh session failed\n")
		return
	}
	defer upCh.Close()

	if initMsg.GitProtocol != "" {
		// Best effort: some upstream servers ignore/refuse AcceptEnv GIT_PROTOCOL.
		_, _ = upCh.SendRequest("env", true, ssh.Marshal(struct {
			Name  string
			Value string
		}{Name: "GIT_PROTOCOL", Value: initMsg.GitProtocol}))
	}

	ok, err := upCh.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{Command: expectedCmd}))
	if err != nil || !ok {
		go ssh.DiscardRequests(upReqs)
		h.logWarn(auditClient, "git_upstream_exec_rejected")
		sendExit(255, "gateway: upstream git command rejected\n")
		return
	}

	// Only propagate upstream's exit-status when it was validly received, both
	// upstream output streams reached clean EOF and were fully forwarded to the
	// shim, and no stream or underlying transport error occurred before shutdown.
	var (
		streamMu       sync.Mutex
		streamFail     bool
		stdoutCleanEOF bool
		stderrCleanEOF bool
		limitExceeded  bool
		stoppingStdin  atomic.Bool
	)
	noteStreamFailure := func() {
		streamMu.Lock()
		streamFail = true
		streamMu.Unlock()
	}

	// Pump stdin frames from shim -> upstream channel.
	var stdinWG sync.WaitGroup
	stdinWG.Add(1)
	go func() {
		defer stdinWG.Done()
		for {
			ft, fp, err := readFrame(conn)
			if err != nil {
				if stoppingStdin.Load() {
					return
				}
				if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					noteStreamFailure()
				}
				if cerr := upCh.CloseWrite(); cerr != nil && !errors.Is(cerr, io.EOF) {
					noteStreamFailure()
				}
				return
			}
			switch ft {
			case frameStdin:
				if len(fp) > 0 {
					if _, err := upCh.Write(fp); err != nil {
						if !errors.Is(err, io.EOF) {
							noteStreamFailure()
						}
						return
					}
				}
			case frameStdinEOF:
				if cerr := upCh.CloseWrite(); cerr != nil && !errors.Is(cerr, io.EOF) {
					noteStreamFailure()
				}
				return
			default:
				noteStreamFailure()
				_ = upCh.CloseWrite()
				return
			}
		}
	}()

	// Pump stdout, stderr, and exit-status from upstream -> shim.
	var outWG sync.WaitGroup
	outWG.Add(3)

	go func() {
		defer outWG.Done()
		buf := make([]byte, 32*1024)
		var total int64
		for {
			n, err := upCh.Read(buf)
			if n > 0 {
				total += int64(n)
				if maxStdoutBytes > 0 && total > maxStdoutBytes {
					streamMu.Lock()
					streamFail = true
					limitExceeded = true
					streamMu.Unlock()
					rawConn.markClosing()
					_ = upCh.Close()
					_ = client.Close()
					return
				}
				if werr := sendFrame(frameStdout, buf[:n]); werr != nil {
					noteStreamFailure()
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					streamMu.Lock()
					stdoutCleanEOF = true
					streamMu.Unlock()
				} else {
					noteStreamFailure()
				}
				return
			}
		}
	}()

	go func() {
		defer outWG.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := upCh.Stderr().Read(buf)
			if n > 0 {
				if werr := sendFrame(frameStderr, buf[:n]); werr != nil {
					noteStreamFailure()
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					streamMu.Lock()
					stderrCleanEOF = true
					streamMu.Unlock()
				} else {
					noteStreamFailure()
				}
				return
			}
		}
	}()

	var (
		exitMu               sync.Mutex
		exitStatus           uint32 = 255
		gotExitStatus        bool
		gotExitSignal        bool
		badExitReq           bool
		channelClosedCleanly bool
	)
	go func() {
		defer func() {
			rawConn.releaseHeldEOF()
			outWG.Done()
		}()
		for r := range upReqs {
			switch r.Type {
			case "exit-status":
				exitMu.Lock()
				if len(r.Payload) == 4 && !gotExitStatus && !gotExitSignal {
					rawCode := binary.BigEndian.Uint32(r.Payload)
					if rawCode > 255 {
						rawCode = 255
					}
					exitStatus = rawCode
					gotExitStatus = true
				} else {
					badExitReq = true
				}
				exitMu.Unlock()
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			case "exit-signal":
				exitMu.Lock()
				gotExitSignal = true
				exitStatus = 255
				exitMu.Unlock()
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			default:
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
			}
		}
		if !rawConn.abortedBeforeChannelClose() {
			exitMu.Lock()
			channelClosedCleanly = true
			exitMu.Unlock()
			rawConn.markClosing()
		}
	}()

	outWG.Wait()

	// Unblock and join the stdin pump before inspecting transport/stream state
	// (using SetReadDeadline so conn's write side remains open for sendExit).
	stoppingStdin.Store(true)
	_ = conn.SetReadDeadline(time.Now())
	stdinWG.Wait()

	select {
	case <-muxWaitDone:
		if muxWaitErr != nil && !errors.Is(muxWaitErr, io.EOF) {
			noteStreamFailure()
		}
	default:
	}
	if rawConn.hasTransportErr() {
		noteStreamFailure()
	}

	streamMu.Lock()
	cleanOutputs := stdoutCleanEOF && stderrCleanEOF
	failed := streamFail
	exceeded := limitExceeded
	streamMu.Unlock()
	exitMu.Lock()
	code := exitStatus
	if !gotExitStatus || gotExitSignal || badExitReq || !cleanOutputs || !channelClosedCleanly || failed || ctx.Err() != nil {
		code = 255
	}
	exitMu.Unlock()

	errMsg := ""
	if exceeded {
		errMsg = "gateway: upstream response exceeded size limit\n"
	}
	sendExit(code, errMsg)
	rawConn.markClosing()
	_ = upCh.Close()
	_ = client.Close()
	_ = conn.Close()
	return exceeded
}

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > maxFrameBytes {
		return errors.New("frame exceeds maximum size")
	}
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > maxFrameBytes {
		return 0, nil, errors.New("frame exceeds maximum size")
	}
	if n == 0 {
		return hdr[0], nil, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return hdr[0], buf, nil
}

func runSSHShim(args []string) int {
	sockPath := os.Getenv(envSSHSock)
	token := os.Getenv(envSSHToken)
	if sockPath == "" || token == "" {
		fmt.Fprintln(os.Stderr, "gateway-ssh-shim: missing socket or token")
		return 255
	}
	if len(args) < 3 {
		fmt.Fprintln(os.Stderr, "gateway-ssh-shim: expected host and command arguments")
		return 255
	}
	remoteCmd := args[len(args)-1]

	conn, err := net.DialTimeout("unix", sockPath, 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway-ssh-shim: connect: %v\n", err)
		return 255
	}
	defer conn.Close()

	initBytes, err := json.Marshal(shimInitPayload{
		Token:       token,
		Command:     remoteCmd,
		GitProtocol: os.Getenv("GIT_PROTOCOL"),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway-ssh-shim: encode init: %v\n", err)
		return 255
	}
	if err := writeFrame(conn, frameInit, initBytes); err != nil {
		fmt.Fprintf(os.Stderr, "gateway-ssh-shim: write init: %v\n", err)
		return 255
	}

	var writeMu sync.Mutex
	sendFrame := func(typ byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeFrame(conn, typ, payload)
	}

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if werr := sendFrame(frameStdin, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				_ = sendFrame(frameStdinEOF, nil)
				return
			}
		}
	}()

	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			return 255
		}
		switch typ {
		case frameStdout:
			if len(payload) > 0 {
				if _, err := os.Stdout.Write(payload); err != nil {
					return 255
				}
			}
		case frameStderr:
			if len(payload) > 0 {
				_, _ = os.Stderr.Write(payload)
			}
		case frameExit:
			if len(payload) == 4 {
				code := binary.BigEndian.Uint32(payload)
				if code <= 255 {
					return int(code)
				}
			}
			return 255
		default:
			return 255
		}
	}
}
