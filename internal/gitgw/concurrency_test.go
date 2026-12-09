package gitgw

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// The tests in this file drive the real push/fetch path of Handler in
// process: real git binaries on both ends, an in-process test SSH bridge
// (dispatched by TestMain), an in-process SSH server standing in for GitHub,
// and an in-process bridge that hands client connections to HandleExec. No
// sshd is needed.

const (
	concOwner = "test-owner"
	concRepo  = "test-repo"

	testEnvBridgeHelper      = "GW_TEST_BRIDGE_HELPER"
	testEnvBridgeAddr        = "GW_TEST_BRIDGE_ADDR"
	testEnvBridgeToken       = "GW_TEST_BRIDGE_TOKEN"
	testEnvBridgeDelayPackMS = "GW_TEST_BRIDGE_DELAY_PACK_MS"

	frameInit     byte = 1
	frameStdin    byte = 2
	frameStdinEOF byte = 3
	frameStdout   byte = 4
	frameStderr   byte = 5
	frameExit     byte = 6

	maxTestFrameBytes = 4 << 20
)

type testBridgeInit struct {
	Token       string `json:"token"`
	Command     string `json:"command"`
	GitProtocol string `json:"git_protocol,omitempty"`
}

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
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
	length := binary.BigEndian.Uint32(hdr[1:])
	if length > maxTestFrameBytes {
		return 0, nil, errors.New("test frame too large")
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

// maybeRunTestBridgeClient runs when git invokes the test binary via GIT_SSH.
func maybeRunTestBridgeClient(args []string) (int, bool) {
	if os.Getenv(testEnvBridgeHelper) != "1" {
		return 0, false
	}
	addr := os.Getenv(testEnvBridgeAddr)
	token := os.Getenv(testEnvBridgeToken)
	if addr == "" || len(args) < 3 {
		return 255, true
	}
	cmdStr := args[len(args)-1]
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "test bridge dial: %v\n", err)
		return 255, true
	}
	defer conn.Close()

	var wmu sync.Mutex
	send := func(typ byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(conn, typ, p)
	}
	initBytes, _ := json.Marshal(testBridgeInit{
		Token:       token,
		Command:     cmdStr,
		GitProtocol: os.Getenv("GIT_PROTOCOL"),
	})
	if err := send(frameInit, initBytes); err != nil {
		return 255, true
	}

	var delayPack time.Duration
	if ms, err := strconv.Atoi(os.Getenv(testEnvBridgeDelayPackMS)); err == nil && ms > 0 {
		delayPack = time.Duration(ms) * time.Millisecond
	}

	go func() {
		if delayPack > 0 {
			for {
				var hdr [4]byte
				if _, err := io.ReadFull(os.Stdin, hdr[:]); err != nil {
					_ = send(frameStdinEOF, nil)
					return
				}
				pktLen, ok := parsePktLineLen(hdr[:])
				if !ok || pktLen == 0 {
					if send(frameStdin, hdr[:]) != nil {
						return
					}
					break
				}
				if pktLen < 4 {
					if send(frameStdin, hdr[:]) != nil {
						return
					}
					break
				}
				pkt := make([]byte, pktLen)
				copy(pkt[:4], hdr[:])
				if _, err := io.ReadFull(os.Stdin, pkt[4:]); err != nil {
					_ = send(frameStdinEOF, nil)
					return
				}
				if send(frameStdin, pkt) != nil {
					return
				}
			}
			time.Sleep(delayPack)
		}
		buf := make([]byte, 32*1024)
		for {
			n, rerr := os.Stdin.Read(buf)
			if n > 0 {
				if send(frameStdin, buf[:n]) != nil {
					return
				}
			}
			if rerr != nil {
				_ = send(frameStdinEOF, nil)
				return
			}
		}
	}()

	exitCode := 255
	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			break
		}
		switch typ {
		case frameStdout:
			_, _ = os.Stdout.Write(payload)
		case frameStderr:
			_, _ = os.Stderr.Write(payload)
		case frameExit:
			if len(payload) == 4 {
				exitCode = int(binary.BigEndian.Uint32(payload))
			}
			if delayPack == 0 {
				return exitCode, true
			}
		}
	}
	return exitCode, true
}

// concSize returns full outside -short and short under it.
func concSize(full, short int) int {
	if testing.Short() {
		return short
	}
	return full
}

// ---------------------------------------------------------------------------
// Fake authorizer

type concSession struct {
	prefix    agentpki.BranchPrefix
	done      chan struct{}
	grantDone chan struct{}
	ended     bool
	revoked   bool
}

type concAuth struct {
	mu          sync.Mutex
	sessions    map[string]*concSession
	replacement atomic.Bool
}

func concIdentityName(id string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(id))
}

func concRef(id, suffix string) string {
	return "refs/heads/agent/" + concIdentityName(id) + "/" + suffix
}

func newConcAuth(t testing.TB, ids ...string) *concAuth {
	t.Helper()
	a := &concAuth{sessions: make(map[string]*concSession)}
	for _, id := range ids {
		a.sessions[id] = &concSession{
			prefix:    enrolled.BranchPrefix(t, concIdentityName(id)),
			done:      make(chan struct{}),
			grantDone: make(chan struct{}),
		}
	}
	return a
}

func (a *concAuth) SessionLive(id string) (<-chan struct{}, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[id]
	if !ok || s.ended {
		return nil, false
	}
	return s.done, true
}

func (a *concAuth) AuthorizeGitPush(ctx context.Context, id, owner, repo string, refs ...grants.Target) (*credservice.AuthorizationResult, error) {
	res, err := a.AuthorizeSession(ctx, id, grants.Pair{Permission: "github:contents:write", Target: grants.Target{
		Kind: grants.TargetRepo, Owner: owner, Repo: repo,
	}})
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return res, nil
	}
	var missing []grants.Pair
	for _, ref := range refs {
		ref.Owner = owner
		ref.Repo = repo
		if ref.Kind != grants.TargetRepoBranch || ref.AllowDelete || !res.BranchPrefix.OwnsBranch(ref.Branch) {
			missing = append(missing, grants.Pair{
				Permission: "github:contents:write",
				Target:     ref,
			})
		}
	}
	if len(missing) > 0 {
		return nil, &credservice.MissingGrantError{Pair: missing[0], Pairs: missing}
	}
	return res, nil
}

func (a *concAuth) AuthorizeSession(_ context.Context, id string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[id]
	if !ok || s.ended || s.revoked {
		return nil, errors.New("access denied")
	}
	// The grant covers test-owner/test-repo and test-owner/test-repo-*.
	if pair.Target.Owner != concOwner || (pair.Target.Repo != concRepo && !strings.HasPrefix(pair.Target.Repo, concRepo+"-")) {
		return nil, errors.New("access denied")
	}
	if a.replacement.Load() {
		return nil, credservice.ErrRepositoryIdentity
	}
	return &credservice.AuthorizationResult{
		BranchPrefix: s.prefix,
		SessionID:    id,
		RepoID:       githubrepo.ID(pair.Target.Owner + "/" + pair.Target.Repo),
		GrantID:      "grant-" + id,
		ExpiresAt:    time.Now().Add(time.Hour),
		Done:         s.grantDone,
	}, nil
}

// Revoke withdraws the session's grant. Once it returns, AuthorizeSession
// fails for the session and the Done channel of every result handed out
// for it is closed.
func (a *concAuth) Revoke(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[id]
	if !s.revoked {
		s.revoked = true
		close(s.grantDone)
	}
}

// EndSession ends the session: SessionLive reports false and the done
// channel it handed out is closed.
func (a *concAuth) EndSession(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[id]
	if !s.ended {
		s.ended = true
		close(s.done)
	}
}

// ---------------------------------------------------------------------------
// In-process upstream SSH git server (stand-in for GitHub)

type execGate struct {
	cmd     string
	arrived chan struct{}
	release chan struct{}
	once    sync.Once
}

// open releases the blocked exec (idempotent).
func (g *execGate) open() { g.once.Do(func() { close(g.release) }) }

type fakeUpstream struct {
	addr     string
	hostKey  string
	ownerPEM string
	reposDir string

	ln               net.Listener
	cfg              *ssh.ServerConfig
	wg               sync.WaitGroup
	mu               sync.Mutex
	conns            map[net.Conn]struct{}
	closed           bool
	gate             *execGate
	gates            []*execGate
	beforeReceiveCmd func()
	stderrBanner     string

	execRequests atomic.Int64
	receivePacks atomic.Int64
	uploadPacks  atomic.Int64
	inflight     atomic.Int64
	maxInflight  atomic.Int64
}

func genEd25519(t testing.TB) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, string(pem.EncodeToMemory(block))
}

func startFakeUpstream(t testing.TB) *fakeUpstream {
	t.Helper()
	hostSigner, _ := genEd25519(t)
	ownerSigner, ownerPEM := genEd25519(t)
	ownerPub := ownerSigner.PublicKey().Marshal()

	cfg := &ssh.ServerConfig{
		// Classical KEX only: the hybrid post-quantum exchange is pure Go
		// and very slow under -race, with both ends in this process.
		Config: ssh.Config{KeyExchanges: []string{"curve25519-sha256"}},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), ownerPub) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{
		addr:     ln.Addr().String(),
		hostKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))),
		ownerPEM: ownerPEM,
		reposDir: t.TempDir(),
		ln:       ln,
		cfg:      cfg,
		conns:    make(map[net.Conn]struct{}),
	}
	f.wg.Add(1)
	go f.acceptLoop()
	return f
}

func (f *fakeUpstream) acceptLoop() {
	defer f.wg.Done()
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			_ = c.Close()
			return
		}
		f.conns[c] = struct{}{}
		f.wg.Add(1)
		f.mu.Unlock()
		go f.serveConn(c)
	}
}

func (f *fakeUpstream) serveConn(c net.Conn) {
	defer f.wg.Done()
	defer func() {
		_ = c.Close()
		f.mu.Lock()
		delete(f.conns, c)
		f.mu.Unlock()
	}()
	sc, chans, reqs, err := ssh.NewServerConn(c, f.cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		ssh.DiscardRequests(reqs)
	}()
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.serveSession(sc, ch, chReqs)
		}()
	}
}

// setGate makes the next exec of cmd block (before the exec is
// acknowledged) until release is closed. arrived is closed when it blocks.
func (f *fakeUpstream) setGate(cmd string) *execGate {
	g := &execGate{cmd: cmd, arrived: make(chan struct{}), release: make(chan struct{})}
	f.mu.Lock()
	f.gate = g
	f.gates = append(f.gates, g)
	f.mu.Unlock()
	return g
}

func (f *fakeUpstream) takeGate(cmd string) *execGate {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.gate
	if g == nil || g.cmd != cmd {
		return nil
	}
	f.gate = nil
	return g
}

// setBeforeReceiveCommand installs a one-shot callback invoked on the next
// git-receive-pack exec after the client has sent its first command byte (and
// therefore after it received the ref advertisement), before forwarding that
// command to git-receive-pack.
func (f *fakeUpstream) setBeforeReceiveCommand(fn func()) {
	f.mu.Lock()
	f.beforeReceiveCmd = fn
	f.mu.Unlock()
}

func (f *fakeUpstream) takeBeforeReceiveCommand() func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn := f.beforeReceiveCmd
	f.beforeReceiveCmd = nil
	return fn
}

func (f *fakeUpstream) setReceiveStderrBanner(msg string) {
	f.mu.Lock()
	f.stderrBanner = msg
	f.mu.Unlock()
}

func (f *fakeUpstream) takeReceiveStderrBanner() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	msg := f.stderrBanner
	f.stderrBanner = ""
	return msg
}

func (f *fakeUpstream) serveSession(sc *ssh.ServerConn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	var runWG sync.WaitGroup
	defer runWG.Wait()
	started := false
	var gitProtocol string
	for req := range reqs {
		switch req.Type {
		case "env":
			var p struct{ Name, Value string }
			if ssh.Unmarshal(req.Payload, &p) == nil && p.Name == "GIT_PROTOCOL" {
				gitProtocol = p.Value
				_ = req.Reply(true, nil)
			} else {
				_ = req.Reply(false, nil)
			}
		case "exec":
			var p struct{ Command string }
			if started || ssh.Unmarshal(req.Payload, &p) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			cmd, rest, ok := strings.Cut(p.Command, " '")
			repo, ok2 := strings.CutSuffix(rest, "'")
			if !ok || !ok2 || (cmd != "git-upload-pack" && cmd != "git-receive-pack") || strings.Contains(repo, "..") {
				_ = req.Reply(false, nil)
				continue
			}
			// Count arrivals before the gate. A request blocked before Close
			// can still wake and attempt its SSH reply after Close returns.
			f.execRequests.Add(1)
			if g := f.takeGate(cmd); g != nil {
				close(g.arrived)
				<-g.release
			}
			if err := req.Reply(true, nil); err != nil {
				continue
			}
			started = true
			proto := gitProtocol
			runWG.Add(1)
			go func() {
				defer runWG.Done()
				f.runGit(sc, ch, strings.TrimPrefix(cmd, "git-"), filepath.Join(f.reposDir, repo), proto)
			}()
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (f *fakeUpstream) runGit(sc *ssh.ServerConn, ch ssh.Channel, sub, repoPath, gitProtocol string) {
	// leave runs as soon as git exits, before the exit status is sent: the
	// gateway may start the next receive-pack once it has seen the status.
	leave := func() {}
	if sub == "receive-pack" {
		f.receivePacks.Add(1)
		n := f.inflight.Add(1)
		leave = func() { f.inflight.Add(-1) }
		for {
			m := f.maxInflight.Load()
			if n <= m || f.maxInflight.CompareAndSwap(m, n) {
				break
			}
		}
	} else {
		f.uploadPacks.Add(1)
	}

	var beforeCmd func()
	var stderrBanner string
	if sub == "receive-pack" {
		beforeCmd = f.takeBeforeReceiveCommand()
		stderrBanner = f.takeReceiveStderrBanner()
	}

	args := []string{sub, repoPath}
	if sub == "upload-pack" {
		args = append([]string{"-c", "uploadpack.allowFilter=true"}, args...)
	}
	cmd := exec.Command("git", args...)
	env := concGitEnv()
	if gitProtocol != "" {
		env = append(env, "GIT_PROTOCOL="+gitProtocol)
	}
	cmd.Env = env
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	code := uint32(0)
	if err := cmd.Start(); err != nil {
		code = 127
	} else {
		go func() {
			defer stdin.Close()
			if beforeCmd != nil {
				var first [1]byte
				n, err := ch.Read(first[:])
				if n > 0 {
					beforeCmd()
					if _, werr := stdin.Write(first[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
			_, _ = io.Copy(stdin, ch)
		}()
		var outWG sync.WaitGroup
		outWG.Add(2)
		go func() { defer outWG.Done(); _, _ = io.Copy(ch, stdout) }()
		go func() {
			defer outWG.Done()
			if stderrBanner != "" {
				_, _ = io.WriteString(ch.Stderr(), stderrBanner)
			}
			_, _ = io.Copy(ch.Stderr(), stderr)
		}()
		outWG.Wait()
		if err := cmd.Wait(); err != nil {
			code = 1
		}
	}
	leave()
	_ = ch.CloseWrite()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], code)
	_, _ = ch.SendRequest("exit-status", false, buf[:])
	_ = ch.Close()
}

func (f *fakeUpstream) Close() {
	f.mu.Lock()
	f.closed = true
	f.gate = nil
	for _, g := range f.gates {
		g.open()
	}
	for c := range f.conns {
		_ = c.Close()
	}
	f.mu.Unlock()
	_ = f.ln.Close()
	f.wg.Wait()
}

// ---------------------------------------------------------------------------
// Client bridge: the gateway's own SSH shim (the test binary, via TestMain)
// is used as GIT_SSH for client git; the bridge turns each shim connection
// into a sshgw.GitExecRequest. The shim token carries the session ID.

type frameChannel struct {
	conn net.Conn
	wmu  sync.Mutex
	rbuf []byte
	reof bool
}

func (c *frameChannel) send(typ byte, p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeFrame(c.conn, typ, p)
}

func (c *frameChannel) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		if c.reof {
			return 0, io.EOF
		}
		typ, payload, err := readFrame(c.conn)
		if err != nil {
			return 0, err
		}
		switch typ {
		case frameStdin:
			c.rbuf = payload
		case frameStdinEOF:
			c.reof = true
		default:
			return 0, errors.New("unexpected frame")
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *frameChannel) Write(p []byte) (int, error) {
	if err := c.send(frameStdout, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

type frameStderrRW struct{ c *frameChannel }

func (s frameStderrRW) Read([]byte) (int, error) { return 0, io.EOF }
func (s frameStderrRW) Write(p []byte) (int, error) {
	if err := s.c.send(frameStderr, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *frameChannel) Stderr() io.ReadWriter { return frameStderrRW{c} }
func (c *frameChannel) CloseWrite() error     { return nil }
func (c *frameChannel) Close() error          { return c.conn.Close() }
func (c *frameChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	if name == "exit-status" {
		return true, c.send(frameExit, payload)
	}
	return false, nil
}

type gwBridge struct {
	h        *Handler
	ln       net.Listener
	addr     string
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	wrapExec func(*sshgw.GitExecRequest) // optional per-test channel wrapper, guarded by mu

	// started counts HandleExec calls; returned counts calls that returned.
	started  atomic.Int64
	returned atomic.Int64
}

func startBridge(t testing.TB, h *Handler) *gwBridge {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &gwBridge{h: h, ln: ln, addr: ln.Addr().String(), ctx: ctx, cancel: cancel, conns: make(map[net.Conn]struct{})}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.mu.Lock()
			b.conns[c] = struct{}{}
			b.wg.Add(1)
			b.mu.Unlock()
			go b.serve(c)
		}
	}()
	return b
}

func (b *gwBridge) serve(c net.Conn) {
	defer b.wg.Done()
	defer func() {
		_ = c.Close()
		b.mu.Lock()
		delete(b.conns, c)
		b.mu.Unlock()
	}()
	typ, payload, err := readFrame(c)
	if err != nil || typ != frameInit {
		return
	}
	var init testBridgeInit
	if err := json.Unmarshal(payload, &init); err != nil {
		return
	}
	b.started.Add(1)
	req := sshgw.GitExecRequest{
		SessionID:   init.Token,
		Command:     init.Command,
		GitProtocol: init.GitProtocol,
		Channel:     &frameChannel{conn: c},
		Transport:   c,
	}
	b.mu.Lock()
	h := b.h
	wrapExec := b.wrapExec
	b.mu.Unlock()
	if wrapExec != nil {
		wrapExec(&req)
	}
	h.HandleExec(b.ctx, req)
	b.returned.Add(1)
}

func (b *gwBridge) setHandler(h *Handler) {
	b.mu.Lock()
	b.h = h
	b.mu.Unlock()
}

func (b *gwBridge) Close() {
	_ = b.ln.Close()
	b.cancel()
	b.mu.Lock()
	for c := range b.conns {
		_ = c.Close()
	}
	b.mu.Unlock()
	b.wg.Wait()
}

// ---------------------------------------------------------------------------
// Environment

func concGitEnv(extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Alice",
		"GIT_AUTHOR_EMAIL=alice@example.com",
		"GIT_COMMITTER_NAME=Alice",
		"GIT_COMMITTER_EMAIL=alice@example.com",
		"LC_ALL=C",
	}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		env = append(env, "TMPDIR="+tmp)
	}
	if coverDir := os.Getenv("GOCOVERDIR"); coverDir != "" {
		env = append(env, "GOCOVERDIR="+coverDir)
	}
	return append(env, extra...)
}

func concGit(dir string, env []string, args ...string) (string, error) {
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	cmd := exec.Command("git", args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func concGitMust(t testing.TB, dir string, args ...string) string {
	t.Helper()
	out, err := concGit(dir, concGitEnv(), args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(out)
}

type concEnv struct {
	t        testing.TB
	up       *fakeUpstream
	auth     *concAuth
	h        *Handler
	logBuf   *sshtest.SyncBuffer
	bridge   *gwBridge
	upRepo   string
	local    string
	mainOID  string
	testBin  string
	shutOnce sync.Once
}

func newConcEnv(t testing.TB, sessions ...string) *concEnv {
	t.Helper()
	auth := newConcAuth(t, sessions...)
	e := newConcEnvWithAuthorizer(t, auth)
	e.auth = auth
	return e
}

func newConcEnvWithAuthorizer(t testing.TB, auth Authorizer, customize ...func(*Config)) *concEnv {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	up := startFakeUpstream(t)

	upRepo := filepath.Join(up.reposDir, concOwner, concRepo+".git")
	concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", upRepo)
	concGitMust(t, upRepo, "config", "receive.advertisePushOptions", "true")
	hook := "#!/bin/sh\ncat >> push.log\n"
	if err := os.WriteFile(filepath.Join(upRepo, "hooks", "post-receive"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(t.TempDir(), "local.git")
	concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", local)
	tree := concGitMust(t, local, "mktree")
	mainOID := concGitMust(t, local, "commit-tree", tree, "-m", "initial")
	concGitMust(t, local, "push", "--quiet", upRepo, mainOID+":refs/heads/main")
	// Seeding must not count as a gateway push.
	_ = os.Remove(filepath.Join(upRepo, "push.log"))

	cfg := Config{
		SSHKeyPEM:    up.ownerPEM,
		UpstreamAddr: up.addr,
		UpstreamUser: "git",
		HostKeys:     []string{up.hostKey},
	}
	for _, apply := range customize {
		apply(&cfg)
	}
	var logBuf sshtest.SyncBuffer
	h, err := New(cfg, auth, auditlog.New(&logBuf, 50))
	if err != nil {
		up.Close()
		t.Fatal(err)
	}
	e := &concEnv{
		t: t, up: up, h: h, logBuf: &logBuf, upRepo: upRepo, local: local,
		mainOID: mainOID, testBin: testBin,
	}
	e.bridge = startBridge(t, h)
	t.Cleanup(e.shutdown)
	return e
}

// shutdown closes the bridge, the handler and the fake upstream, waiting for
// all their goroutines.
func (e *concEnv) shutdown() {
	e.shutOnce.Do(func() {
		_ = e.h.Close()
		e.bridge.Close()
		e.up.Close()
	})
}

func (e *concEnv) url() string { return "git@gateway.invalid:" + concOwner + "/" + concRepo + ".git" }

func (e *concEnv) clientEnv(sessionID string) []string {
	return concGitEnv(
		"GIT_SSH="+e.testBin,
		"GORACE=atexit_sleep_ms=0",
		"GIT_SSH_VARIANT=simple",
		testEnvBridgeHelper+"=1",
		testEnvBridgeAddr+"="+e.bridge.addr,
		testEnvBridgeToken+"="+sessionID,
	)
}

// commit creates a distinct commit on top of parent in the client repo.
func (e *concEnv) commit(parent, msg string) string {
	e.t.Helper()
	return concGitMust(e.t, e.local, "commit-tree", parent+"^{tree}", "-p", parent, "-m", msg)
}

// push pushes oid to ref through the gateway as sessionID.
func (e *concEnv) push(sessionID, oid, ref string) (string, error) {
	return concGit(e.local, e.clientEnv(sessionID), "push", "--quiet", e.url(), oid+":"+ref)
}

// lsRemote lists refs through the gateway (a full fetch-direction op).
func (e *concEnv) lsRemote(sessionID string) (string, error) {
	return concGit("", e.clientEnv(sessionID), "ls-remote", e.url())
}

func refsOf(t testing.TB, repo string) map[string]string {
	t.Helper()
	out := concGitMust(t, repo, "for-each-ref", "--format=%(refname) %(objectname)")
	refs := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		if name, oid, ok := strings.Cut(line, " "); ok {
			refs[name] = oid
		}
	}
	return refs
}

type pushLogEntry struct{ old, new, ref string }

// upstreamPushLog returns every ref update upstream accepted, in order.
func (e *concEnv) upstreamPushLog() []pushLogEntry {
	e.t.Helper()
	raw, err := os.ReadFile(filepath.Join(e.upRepo, "push.log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	var out []pushLogEntry
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 {
			e.t.Fatalf("malformed push log line %q", sc.Text())
		}
		out = append(out, pushLogEntry{f[0], f[1], f[2]})
	}
	return out
}

// assertHandlersReturned waits until every HandleExec call the bridge
// started has returned. Call it before shutdown, which would otherwise
// block on a hung call instead of reporting it.
func (e *concEnv) assertHandlersReturned() {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		s, r := e.bridge.started.Load(), e.bridge.returned.Load()
		if s == r {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			e.t.Fatalf("HandleExec started %d, returned %d\n%s", s, r, buf)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// checkNoGoroutineLeak waits until the goroutine count drops back to
// baseline. Call it after everything the test started has been shut down.
func checkNoGoroutineLeak(t testing.TB, baseline int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	n := runtime.NumGoroutine()
	for n > baseline && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(5 * time.Millisecond)
		n = runtime.NumGoroutine()
	}
	if n > baseline {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		t.Fatalf("goroutine leak: %d goroutines, baseline %d\n%s", n, baseline, buf)
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---------------------------------------------------------------------------
// Tests

// Concurrent pushes of distinct new branches from several sessions must all
// be accepted and each must reach upstream exactly once.
func TestConcurrencyPushDistinctBranches(t *testing.T) {
	baseline := runtime.NumGoroutine()
	n := concSize(8, 2)
	sessions := make([]string, n)
	for i := range sessions {
		sessions[i] = fmt.Sprintf("alice-%d", i)
	}
	e := newConcEnv(t, sessions...)

	type job struct{ sid, oid, ref string }
	jobs := make([]job, n)
	for i := range jobs {
		jobs[i] = job{
			sid: sessions[i],
			oid: e.commit(e.mainOID, fmt.Sprintf("work %d", i)),
			ref: concRef(sessions[i], "feature"),
		}
	}

	start := make(chan struct{})
	errs := make([]error, n)
	outs := make([]string, n)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			outs[i], errs[i] = e.push(j.sid, j.oid, j.ref)
		}()
	}
	close(start)
	wg.Wait()

	for i := range jobs {
		if errs[i] != nil {
			t.Errorf("push %d (%s) failed: %v\n%s", i, jobs[i].ref, errs[i], outs[i])
		}
	}

	log := e.upstreamPushLog()
	seen := make(map[string]int)
	for _, l := range log {
		seen[l.ref+" "+l.new]++
	}
	for _, j := range jobs {
		if c := seen[j.ref+" "+j.oid]; c != 1 {
			t.Errorf("upstream saw %s -> %s %d times, want exactly once", j.ref, j.oid, c)
		}
	}
	if len(log) != n {
		t.Errorf("upstream accepted %d ref updates, want %d: %v", len(log), n, log)
	}
	if got := e.up.receivePacks.Load(); got != int64(n) {
		t.Errorf("upstream receive-pack ran %d times, want %d", got, n)
	}
	upRefs := refsOf(t, e.upRepo)
	for _, j := range jobs {
		if upRefs[j.ref] != j.oid {
			t.Errorf("upstream %s = %q, want %s", j.ref, upRefs[j.ref], j.oid)
		}
	}
	if len(upRefs) != n+1 {
		t.Errorf("upstream has refs %v, want main plus %d agent branches", sortedKeys(upRefs), n)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

type pushJob struct{ sid, oid, ref string }

type pushResult struct {
	out string
	err error
}

// pushAll runs all jobs concurrently, released together.
func (e *concEnv) pushAll(jobs []pushJob) []pushResult {
	res := make([]pushResult, len(jobs))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res[i].out, res[i].err = e.push(j.sid, j.oid, j.ref)
		}()
	}
	close(start)
	wg.Wait()
	return res
}

func waitOrFatal(t testing.TB, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// waitOrDone waits for target to close, failing immediately with worker output
// if done closes before target is reached.
func waitOrDone(t testing.TB, target, done <-chan struct{}, what string, detail func() string) {
	t.Helper()
	select {
	case <-target:
		return
	default:
	}
	select {
	case <-target:
	case <-done:
		t.Fatalf("operation exited before %s: %s", what, detail())
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

const zeroOID = "0000000000000000000000000000000000000000"

// Concurrent pushes racing to create, and then to fast-forward, the same
// ref: upstream must accept exactly one update per round, the client whose
// update landed must be told it succeeded, and every other client must be told
// its push failed.
func TestConcurrencyPushSameRefConflict(t *testing.T) {
	baseline := runtime.NumGoroutine()
	n := concSize(6, 2)
	e := newConcEnv(t, "alice")
	ref := concRef("alice", "race")

	round := func(name, parent, wantOld string) string {
		t.Helper()
		jobs := make([]pushJob, n)
		for i := range jobs {
			jobs[i] = pushJob{"alice", e.commit(parent, fmt.Sprintf("%s %d", name, i)), ref}
		}
		before := len(e.upstreamPushLog())
		res := e.pushAll(jobs)

		log := e.upstreamPushLog()[before:]
		if len(log) != 1 {
			t.Fatalf("%s: upstream accepted %d updates, want exactly 1: %v", name, len(log), log)
		}
		landed := log[0]
		if landed.ref != ref || landed.old != wantOld {
			t.Fatalf("%s: upstream update %+v, want %s from %s", name, landed, ref, wantOld)
		}
		if got := refsOf(t, e.upRepo)[ref]; got != landed.new {
			t.Fatalf("%s: upstream %s = %s, push log says %s", name, ref, got, landed.new)
		}
		for i, j := range jobs {
			switch {
			case j.oid == landed.new && res[i].err != nil:
				t.Errorf("%s: push %d landed upstream but the client was told it failed: %v\n%s",
					name, i, res[i].err, res[i].out)
			case j.oid != landed.new && res[i].err == nil:
				t.Errorf("%s: push %d reported success but upstream has %s", name, i, landed.new)
			}
		}
		return landed.new
	}

	created := round("create", e.mainOID, zeroOID)
	if !testing.Short() {
		round("update", created, created)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

// testRevokeDuringOperation revokes the grant, or ends the session, while a
// push or fetch is blocked on upstream. The operation must abort while
// upstream is still blocked, the client must be told it failed, nothing may
// reach upstream, later operations for that session must be refused, and
// other sessions must be unaffected.
func testRevokeDuringOperation(t *testing.T, push, revoke bool) {
	gate := "git-upload-pack"
	if push {
		gate = "git-receive-pack"
	}
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice", "bob")
	aliceRef := concRef("alice", "feature")
	aliceOID := e.commit(e.mainOID, "alice work")

	g := e.up.setGate(gate)
	done := make(chan struct{})
	var res pushResult
	go func() {
		defer close(done)
		if push {
			res.out, res.err = e.push("alice", aliceOID, aliceRef)
		} else {
			res.out, res.err = e.lsRemote("alice")
		}
	}()
	waitOrFatal(t, g.arrived, "upstream exec to block")
	if revoke {
		e.auth.Revoke("alice")
	} else {
		e.auth.EndSession("alice")
	}
	// The operation must end while upstream is still blocked.
	waitOrFatal(t, done, "operation to abort")
	g.open()
	if res.err == nil {
		t.Fatalf("operation succeeded after revocation:\n%s", res.out)
	}

	if out, err := e.push("alice", aliceOID, aliceRef); err == nil {
		t.Errorf("push after revocation succeeded:\n%s", out)
	}
	if out, err := e.lsRemote("alice"); err == nil {
		t.Errorf("fetch after revocation succeeded:\n%s", out)
	}

	// Other sessions are unaffected. Under -short a fetch is enough; the
	// full run also pushes.
	if out, err := e.lsRemote("bob"); err != nil {
		t.Fatalf("unrelated session's fetch failed: %v\n%s", err, out)
	}
	wantLog := []pushLogEntry(nil)
	wantRefs := 1
	bobRef := concRef("bob", "feature")
	if !testing.Short() {
		bobOID := e.commit(e.mainOID, "bob work")
		if out, err := e.push("bob", bobOID, bobRef); err != nil {
			t.Fatalf("unrelated session's push failed: %v\n%s", err, out)
		}
		wantLog = append(wantLog, pushLogEntry{zeroOID, bobOID, bobRef})
		wantRefs++
	}

	if log := e.upstreamPushLog(); fmt.Sprint(log) != fmt.Sprint(wantLog) {
		t.Errorf("upstream push log = %v, want %v", log, wantLog)
	}
	upRefs := refsOf(t, e.upRepo)
	if _, ok := upRefs[aliceRef]; ok || len(upRefs) != wantRefs {
		t.Errorf("upstream refs = %v, want main and only bob's branch", upRefs)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

func TestConcurrencyRevokeDuringPush(t *testing.T)     { testRevokeDuringOperation(t, true, true) }
func TestConcurrencySessionEndDuringPush(t *testing.T) { testRevokeDuringOperation(t, true, false) }
func TestConcurrencyRevokeDuringFetch(t *testing.T)    { testRevokeDuringOperation(t, false, true) }
func TestConcurrencySessionEndDuringFetch(t *testing.T) {
	testRevokeDuringOperation(t, false, false)
}

// Revoking one session while many pushes from it and from another session
// are in flight: every push reported successful reached upstream exactly
// once, upstream only ever saw pushes that were requested, the other
// session is unaffected, and pushes started after Revoke returned all fail
// without reaching upstream.
func TestConcurrencyRevokeWithPushesInFlight(t *testing.T) {
	baseline := runtime.NumGoroutine()
	n := concSize(4, 1)
	late := concSize(2, 1)
	e := newConcEnv(t, "alice", "bob")

	var jobs []pushJob
	for i := range n {
		for _, sid := range []string{"alice", "bob"} {
			jobs = append(jobs, pushJob{
				sid: sid,
				oid: e.commit(e.mainOID, fmt.Sprintf("%s %d", sid, i)),
				ref: concRef(sid, fmt.Sprintf("b%d", i)),
			})
		}
	}
	lateJobs := make([]pushJob, late)
	for i := range lateJobs {
		lateJobs[i] = pushJob{
			sid: "alice",
			oid: e.commit(e.mainOID, fmt.Sprintf("alice late %d", i)),
			ref: concRef("alice", fmt.Sprintf("late%d", i)),
		}
	}

	// Revoke alice as soon as the first push of any session completes, so
	// the remaining pushes are at arbitrary stages.
	firstDone := make(chan struct{})
	var once sync.Once
	res := make([]pushResult, len(jobs))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res[i].out, res[i].err = e.push(j.sid, j.oid, j.ref)
			once.Do(func() { close(firstDone) })
		}()
	}
	close(start)
	waitOrFatal(t, firstDone, "first push")
	e.auth.Revoke("alice")
	lateRes := e.pushAll(lateJobs)
	wg.Wait()

	log := e.upstreamPushLog()
	seen := make(map[pushLogEntry]int)
	for _, l := range log {
		seen[l]++
	}
	known := make(map[pushLogEntry]bool)
	for i, j := range jobs {
		entry := pushLogEntry{zeroOID, j.oid, j.ref}
		known[entry] = true
		if j.sid == "bob" && res[i].err != nil {
			t.Errorf("bob's push %s failed after alice was revoked: %v\n%s", j.ref, res[i].err, res[i].out)
		}
		if res[i].err == nil && seen[entry] != 1 {
			t.Errorf("push %s reported success but reached upstream %d times", j.ref, seen[entry])
		}
	}
	for entry, c := range seen {
		if !known[entry] {
			t.Errorf("upstream accepted unexpected update %+v", entry)
		}
		if c != 1 {
			t.Errorf("upstream accepted %+v %d times", entry, c)
		}
	}
	for i, j := range lateJobs {
		if lateRes[i].err == nil {
			t.Errorf("push %s started after revocation succeeded", j.ref)
		}
		if seen[pushLogEntry{zeroOID, j.oid, j.ref}] != 0 {
			t.Errorf("push %s started after revocation reached upstream", j.ref)
		}
	}
	upRefs := refsOf(t, e.upRepo)
	for entry := range seen {
		if upRefs[entry.ref] != entry.new {
			t.Errorf("upstream %s = %q, want %s", entry.ref, upRefs[entry.ref], entry.new)
		}
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

// ---------------------------------------------------------------------------
// watchAuthorization timing (testing/synctest, fake clock)

type timingAuth struct {
	mu    sync.Mutex
	calls []time.Duration // fake-clock offsets of AuthorizeSession calls
	start time.Time
	reply func(call int) (*credservice.AuthorizationResult, error)
}

func (a *timingAuth) SessionLive(string) (<-chan struct{}, bool) { return nil, true }

func (a *timingAuth) AuthorizeGitPush(ctx context.Context, id, owner, repo string, _ ...grants.Target) (*credservice.AuthorizationResult, error) {
	return a.AuthorizeSession(ctx, id, grants.Pair{Permission: "github:contents:write", Target: grants.Target{
		Kind: grants.TargetRepo, Owner: owner, Repo: repo,
	}})
}

func (a *timingAuth) AuthorizeSession(context.Context, string, grants.Pair) (*credservice.AuthorizationResult, error) {
	a.mu.Lock()
	a.calls = append(a.calls, time.Since(a.start))
	n := len(a.calls)
	a.mu.Unlock()
	return a.reply(n)
}

func (a *timingAuth) callTimes() []time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Duration(nil), a.calls...)
}

type watchRun struct {
	start     time.Time
	cancelled atomic.Bool
	cancelAt  atomic.Int64 // fake-clock offset of the first cancelOp call
	cancels   atomic.Int32
	stop      chan struct{}
	returned  chan struct{}
}

// startWatch runs watchAuthorization inside the current synctest bubble.
func startWatch(a *timingAuth, recheck time.Duration, initial *credservice.AuthorizationResult, sessDone <-chan struct{}) *watchRun {
	h := &Handler{
		auth:            a,
		now:             time.Now,
		dialTimeout:     time.Second,
		recheckInterval: recheck,
	}
	w := &watchRun{start: a.start, stop: make(chan struct{}), returned: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	cancelOp := func() {
		if w.cancels.Add(1) == 1 {
			w.cancelAt.Store(int64(time.Since(w.start)))
			w.cancelled.Store(true)
		}
		cancel()
	}
	pair := grants.Pair{
		Permission: "github:contents:write",
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: concOwner, Repo: concRepo},
	}
	go func() {
		defer close(w.returned)
		defer cancel()
		h.watchAuthorization(ctx, w.stop, cancelOp, "alice", pair, initial, sessDone)
	}()
	return w
}

func (w *watchRun) isReturned() bool {
	select {
	case <-w.returned:
		return true
	default:
		return false
	}
}

func timingResult(exp time.Time, done <-chan struct{}) *credservice.AuthorizationResult {
	return &credservice.AuthorizationResult{SessionID: "alice", GrantID: "g", ExpiresAt: exp, Done: done}
}

// The operation is cancelled exactly when the grant expires and cannot be
// renewed, and not a moment earlier.
func TestTimingWatchCancelsAtExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &timingAuth{start: time.Now(), reply: func(int) (*credservice.AuthorizationResult, error) {
			return nil, errors.New("expired")
		}}
		w := startWatch(a, time.Hour, timingResult(a.start.Add(30*time.Second), nil), nil)

		time.Sleep(30*time.Second - time.Nanosecond)
		synctest.Wait()
		if w.cancelled.Load() || w.isReturned() {
			t.Fatal("cancelled before the grant expired")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !w.cancelled.Load() || !w.isReturned() {
			t.Fatal("not cancelled when the grant expired")
		}
		if at := time.Duration(w.cancelAt.Load()); at != 30*time.Second {
			t.Errorf("cancelled at %v, want 30s", at)
		}
		if calls := a.callTimes(); len(calls) != 1 || calls[0] != 30*time.Second {
			t.Errorf("re-authorizations at %v, want one at 30s", calls)
		}
	})
}

// A grant renewed at expiry keeps the operation alive; it is cancelled at
// the first expiry whose renewal fails.
func TestTimingWatchRenewsAtExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const renewals = 3
		a := &timingAuth{start: time.Now(), reply: func(n int) (*credservice.AuthorizationResult, error) {
			if n > renewals {
				return nil, errors.New("revoked")
			}
			return timingResult(time.Now().Add(30*time.Second), nil), nil
		}}
		w := startWatch(a, time.Hour, timingResult(a.start.Add(30*time.Second), nil), nil)

		time.Sleep(renewals*30*time.Second + 29*time.Second)
		synctest.Wait()
		if w.cancelled.Load() {
			t.Fatalf("cancelled at %v despite successful renewals", time.Duration(w.cancelAt.Load()))
		}
		time.Sleep(time.Second)
		synctest.Wait()
		want := time.Duration(renewals+1) * 30 * time.Second
		if at := time.Duration(w.cancelAt.Load()); !w.cancelled.Load() || at != want {
			t.Fatalf("cancelled=%v at %v, want cancellation at %v", w.cancelled.Load(), at, want)
		}
		calls := a.callTimes()
		if len(calls) != renewals+1 {
			t.Fatalf("re-authorizations at %v, want %d", calls, renewals+1)
		}
		for i, c := range calls {
			if c != time.Duration(i+1)*30*time.Second {
				t.Errorf("re-authorization %d at %v, want %v", i, c, time.Duration(i+1)*30*time.Second)
			}
		}
		if !w.isReturned() {
			t.Error("watch did not return after cancelling")
		}
	})
}

// Long-lived grants are still re-checked every recheck interval, and the
// operation is cancelled at the first failing re-check.
func TestTimingWatchPeriodicRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &timingAuth{start: time.Now()}
		a.reply = func(n int) (*credservice.AuthorizationResult, error) {
			if n >= 3 {
				return nil, errors.New("revoked")
			}
			return timingResult(a.start.Add(24*time.Hour), nil), nil
		}
		w := startWatch(a, time.Minute, timingResult(a.start.Add(24*time.Hour), nil), nil)

		time.Sleep(3*time.Minute - time.Nanosecond)
		synctest.Wait()
		if w.cancelled.Load() {
			t.Fatal("cancelled before the failing re-check")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if at := time.Duration(w.cancelAt.Load()); !w.cancelled.Load() || at != 3*time.Minute {
			t.Fatalf("cancelled=%v at %v, want cancellation at 3m", w.cancelled.Load(), at)
		}
		if calls := a.callTimes(); fmt.Sprint(calls) != fmt.Sprint([]time.Duration{time.Minute, 2 * time.Minute, 3 * time.Minute}) {
			t.Errorf("re-checks at %v, want 1m, 2m, 3m", calls)
		}
	})
}

// Revocation (grant Done) and session end cancel immediately, without any
// time passing; finishing the operation (done) returns without cancelling.
func TestTimingWatchSignals(t *testing.T) {
	for _, tc := range []string{"grant done", "session done", "operation done"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &timingAuth{start: time.Now(), reply: func(int) (*credservice.AuthorizationResult, error) {
					return nil, errors.New("unexpected re-authorization")
				}}
				grantDone := make(chan struct{})
				sessDone := make(chan struct{})
				w := startWatch(a, time.Minute, timingResult(a.start.Add(time.Hour), grantDone), sessDone)
				synctest.Wait()
				switch tc {
				case "grant done":
					close(grantDone)
				case "session done":
					close(sessDone)
				case "operation done":
					close(w.stop)
				}
				synctest.Wait()
				if !w.isReturned() {
					t.Fatal("watch did not return")
				}
				wantCancel := tc != "operation done"
				if w.cancelled.Load() != wantCancel {
					t.Fatalf("cancelled = %v, want %v", w.cancelled.Load(), wantCancel)
				}
				if wantCancel && w.cancelAt.Load() != 0 {
					t.Errorf("cancelled after %v, want immediately", time.Duration(w.cancelAt.Load()))
				}
				if n := w.cancels.Load(); n > 1 {
					t.Errorf("cancelOp called %d times", n)
				}
				if calls := a.callTimes(); len(calls) != 0 {
					t.Errorf("unexpected re-authorizations at %v", calls)
				}
			})
		})
	}
}

// A renewal that does not extend the expiry must not make the watcher spin:
// re-authorizations are spaced at least 10ms apart.
func TestTimingWatchStaleRenewalDoesNotSpin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &timingAuth{start: time.Now()}
		exp := a.start.Add(time.Second)
		a.reply = func(int) (*credservice.AuthorizationResult, error) {
			return timingResult(exp, nil), nil
		}
		w := startWatch(a, time.Hour, timingResult(exp, nil), nil)

		time.Sleep(2*time.Second + 5*time.Millisecond)
		synctest.Wait()
		close(w.stop)
		synctest.Wait()
		if w.cancelled.Load() {
			t.Fatal("cancelled although every renewal succeeded")
		}
		calls := a.callTimes()
		if len(calls) == 0 || calls[0] != time.Second {
			t.Fatalf("first re-authorization at %v, want 1s", calls)
		}
		for i := 1; i < len(calls); i++ {
			if gap := calls[i] - calls[i-1]; gap < 10*time.Millisecond {
				t.Fatalf("re-authorizations %d and %d only %v apart", i-1, i, gap)
			}
		}
		if len(calls) > 101 {
			t.Errorf("%d re-authorizations in 1s after expiry, want at most 101", len(calls))
		}
	})
}

type rawFetch struct {
	advertised chan struct{}
	returned   chan struct{}
	cancel     context.CancelFunc
	client     net.Conn
	exitCode   atomic.Int32
	closeOnce  sync.Once
}

func (f *rawFetch) close() {
	f.closeOnce.Do(func() {
		f.cancel()
		_ = f.client.Close()
	})
}

func (e *concEnv) startRawFetch(sessionID string) *rawFetch {
	e.t.Helper()
	server, client := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	rf := &rawFetch{
		advertised: make(chan struct{}),
		returned:   make(chan struct{}),
		cancel:     cancel,
		client:     client,
	}
	rf.exitCode.Store(-1)
	go func() {
		defer close(rf.returned)
		e.h.HandleExec(ctx, sshgw.GitExecRequest{
			SessionID: sessionID,
			Command:   "git-upload-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   &frameChannel{conn: server},
			Transport: server,
		})
	}()
	go func() {
		advertised := false
		for {
			typ, payload, err := readFrame(client)
			if err != nil {
				return
			}
			switch {
			case typ == frameStdout && !advertised:
				advertised = true
				close(rf.advertised)
			case typ == frameExit && len(payload) == 4:
				rf.exitCode.Store(int32(binary.BigEndian.Uint32(payload)))
			}
		}
	}()
	return rf
}

func testCancelIdleFetch(t *testing.T, how string) {
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice")

	fetch := e.startRawFetch("alice")
	defer fetch.close()
	waitOrFatal(t, fetch.advertised, "ref advertisement")

	switch how {
	case "revoke":
		e.auth.Revoke("alice")
	case "session end":
		e.auth.EndSession("alice")
	case "disconnect":
		fetch.cancel()
	}
	waitOrFatal(t, fetch.returned, "the idle fetch to end")
	fetch.close()

	if code := fetch.exitCode.Load(); code == 0 {
		t.Errorf("idle fetch reported exit status 0 after %s", how)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

func TestConcurrencyRevokeIdleFetch(t *testing.T)     { testCancelIdleFetch(t, "revoke") }
func TestConcurrencySessionEndIdleFetch(t *testing.T) { testCancelIdleFetch(t, "session end") }
func TestConcurrencyDisconnectIdleFetch(t *testing.T) { testCancelIdleFetch(t, "disconnect") }

func TestTimingWatchRevokeDuringStaleBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &timingAuth{start: time.Now()}
		exp := a.start.Add(time.Second)
		grantDone := make(chan struct{})
		var revoked atomic.Bool
		a.reply = func(int) (*credservice.AuthorizationResult, error) {
			if revoked.Load() {
				return nil, errors.New("revoked")
			}
			return timingResult(exp, grantDone), nil
		}
		w := startWatch(a, time.Hour, timingResult(exp, grantDone), nil)

		time.Sleep(time.Second + time.Millisecond)
		synctest.Wait()
		if calls := a.callTimes(); len(calls) != 1 || calls[0] != time.Second {
			t.Fatalf("re-authorizations at %v, want one at 1s", calls)
		}
		revoked.Store(true)
		close(grantDone)

		time.Sleep(9 * time.Millisecond)
		synctest.Wait()
		if !w.cancelled.Load() || !w.isReturned() {
			t.Fatal("revocation during the back-off not acted on by its end")
		}
		if at := time.Duration(w.cancelAt.Load()); at < time.Second+time.Millisecond || at > time.Second+10*time.Millisecond {
			t.Errorf("cancelled at %v, want between the revocation (1.001s) and the end of the back-off (1.01s)", at)
		}
		if n := w.cancels.Load(); n != 1 {
			t.Errorf("cancelOp called %d times, want 1", n)
		}
		if calls := a.callTimes(); len(calls) > 2 {
			t.Errorf("re-authorizations at %v, want at most one after the revocation", calls)
		}
	})
}
