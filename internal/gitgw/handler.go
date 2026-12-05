package gitgw

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

const (
	defaultDialTimeout     = 15 * time.Second
	defaultOpTimeout       = 10 * time.Minute
	defaultRecheckInterval = 60 * time.Second
)

// Authorizer is the narrow subset of credservice.Service needed by gitgw.
type Authorizer interface {
	AuthorizeGitPush(ctx context.Context, sessionID, owner, repo string, branches ...string) (*credservice.AuthorizationResult, error)
	SessionLive(sessionID string) (done <-chan struct{}, ok bool)
	AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error)
}

// Config configures the git-over-SSH handler (§6.1-§6.4).
type Config struct {
	// DataDir stores bare mirrors and gateway-owned hook/shim links. Required.
	DataDir string
	// SSHKeyPEM is the owner's SSH private key PEM for upstream GitHub. Required.
	SSHKeyPEM string
	// UpstreamAddr defaults to github.com:22; overridable for tests.
	UpstreamAddr string
	// UpstreamUser defaults to "git"; overridable for tests.
	UpstreamUser string
	// HostKeys defaults to GitHub's published SSH host keys; overridable for tests.
	HostKeys []string
	// BinaryPath defaults to os.Executable().
	BinaryPath string
	// GitBin defaults to exec.LookPath("git").
	GitBin string
	Repos  map[string]githubpolicy.RepoPolicy
	Push   githubpolicy.PushPolicy
	// LiveConfig supplies the immutable GitHub settings for each newly authorized operation.
	LiveConfig func() *githubpolicy.GitHubConfig

	Now             func() time.Time
	DialTimeout     time.Duration
	OpTimeout       time.Duration
	RecheckInterval time.Duration
}

// Handler implements sshgw.GitHandler for git@ SSH sessions.
type Handler struct {
	repos           map[string]githubpolicy.RepoPolicy
	push            githubpolicy.PushPolicy
	auth            Authorizer
	liveConfig      func() *githubpolicy.GitHubConfig
	operationConfig *githubpolicy.GitHubConfig
	log             *auditlog.Logger
	now             func() time.Time
	dialTimeout     time.Duration
	opTimeout       time.Duration
	recheckInterval time.Duration

	ownerSigner  ssh.Signer
	upstreamAddr string
	upstreamUser string
	hostKeys     []ssh.PublicKey
	hostKeyAlgos []string

	gitBin      string
	gitPathEnv  string
	mirrorsDir  string
	hooksDir    string
	sshShimPath string
	sockDir     string

	baseCtx    context.Context
	cancelBase context.CancelFunc

	*handlerState
}

// handlerState is shared by all operations, including across config reloads.
type handlerState struct {
	repoMuLock sync.Mutex
	repoLocks  map[int64]*sync.Mutex

	closeOnce sync.Once
	// opMu orders HandleExec's wg.Add against Close's wg.Wait: once
	// closing is set no new operation may start.
	opMu    sync.Mutex
	closing bool
	wg      sync.WaitGroup
}

// New constructs a git-over-SSH handler backed by per-repo bare mirrors in
// cfg.DataDir and in-memory upstream SSH authentication.
func New(cfg Config, auth Authorizer, log *auditlog.Logger) (*Handler, error) {
	if auth == nil {
		return nil, errors.New("gitgw: authorizer is required")
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("gitgw: data directory is required")
	}
	ownerSigner, hostKeys, hostKeyAlgos, upstreamAddr, err := parseUpstream(cfg.SSHKeyPEM, cfg.UpstreamAddr, cfg.HostKeys)
	if err != nil {
		return nil, err
	}

	upstreamUser := strings.TrimSpace(cfg.UpstreamUser)
	if upstreamUser == "" {
		upstreamUser = DefaultUpstreamUser
	}

	gitBin := strings.TrimSpace(cfg.GitBin)
	if gitBin == "" {
		gitBin, err = exec.LookPath("git")
		if err != nil {
			return nil, fmt.Errorf("gitgw: git binary not found: %w", err)
		}
	}
	gitBin, err = filepath.Abs(gitBin)
	if err != nil {
		return nil, fmt.Errorf("gitgw: resolve git binary path: %w", err)
	}

	binPath := strings.TrimSpace(cfg.BinaryPath)
	if binPath == "" {
		binPath, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("gitgw: locate gateway executable: %w", err)
		}
	}
	binPath, err = filepath.Abs(binPath)
	if err != nil {
		return nil, fmt.Errorf("gitgw: resolve gateway executable path: %w", err)
	}

	absDataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("gitgw: resolve data dir: %w", err)
	}
	mirrorsDir := filepath.Join(absDataDir, "mirrors-id")
	hooksDir := filepath.Join(absDataDir, "hooks")
	for _, dir := range []string{absDataDir, mirrorsDir, hooksDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("gitgw: create dir %q: %w", dir, err)
		}
	}

	// Install gateway-controlled symlinks for pre-receive hook and upstream SSH shim.
	preReceivePath := filepath.Join(hooksDir, "pre-receive")
	sshShimPath := filepath.Join(hooksDir, "git-ssh-shim")
	if err := atomicSymlink(binPath, preReceivePath); err != nil {
		return nil, fmt.Errorf("gitgw: install pre-receive hook link: %w", err)
	}
	if err := atomicSymlink(binPath, sshShimPath); err != nil {
		return nil, fmt.Errorf("gitgw: install ssh shim link: %w", err)
	}

	// Keep ephemeral Unix socket paths short to stay well under sun_path limits.
	sockDir, err := os.MkdirTemp("", "gwgit-*")
	if err != nil {
		return nil, fmt.Errorf("gitgw: create socket dir: %w", err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		_ = os.RemoveAll(sockDir)
		return nil, fmt.Errorf("gitgw: chmod socket dir: %w", err)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	opTimeout := cfg.OpTimeout
	if opTimeout <= 0 {
		opTimeout = defaultOpTimeout
	}
	recheckInterval := cfg.RecheckInterval
	if recheckInterval <= 0 {
		recheckInterval = defaultRecheckInterval
	}

	// Live operations obtain the current upstream identity on demand.
	if cfg.LiveConfig != nil {
		ownerSigner, hostKeys, hostKeyAlgos = nil, nil, nil
		cfg.Repos, cfg.Push = nil, githubpolicy.PushPolicy{}
	}

	gitPathEnv := filepath.Dir(gitBin) + ":/usr/bin:/bin"
	baseCtx, cancel := context.WithCancel(context.Background())

	return &Handler{
		repos:           cfg.Repos,
		push:            cfg.Push,
		auth:            auth,
		liveConfig:      cfg.LiveConfig,
		log:             log,
		now:             nowFn,
		dialTimeout:     dialTimeout,
		opTimeout:       opTimeout,
		recheckInterval: recheckInterval,
		ownerSigner:     ownerSigner,
		upstreamAddr:    upstreamAddr,
		upstreamUser:    upstreamUser,
		hostKeys:        hostKeys,
		hostKeyAlgos:    hostKeyAlgos,
		gitBin:          gitBin,
		gitPathEnv:      gitPathEnv,
		mirrorsDir:      mirrorsDir,
		hooksDir:        hooksDir,
		sshShimPath:     sshShimPath,
		sockDir:         sockDir,
		baseCtx:         baseCtx,
		cancelBase:      cancel,
		handlerState:    &handlerState{repoLocks: make(map[int64]*sync.Mutex)},
	}, nil
}

// ValidateUpstream checks the Git SSH credentials and trust configuration
// before a replacement config is published.
func ValidateUpstream(cfg githubpolicy.GitHubConfig) error {
	_, _, _, _, err := parseUpstream(cfg.SSHKey, cfg.SSHUpstreamAddr, cfg.HostKeys)
	return err
}

func parseUpstream(key, addr string, pins []string) (ssh.Signer, []ssh.PublicKey, []string, string, error) {
	if strings.TrimSpace(key) == "" {
		return nil, nil, nil, "", errors.New("gitgw: upstream SSH private key is required")
	}
	signer, err := ssh.ParsePrivateKey([]byte(key))
	if err != nil {
		return nil, nil, nil, "", errors.New("gitgw: invalid upstream SSH private key")
	}
	hostKeys, algos, err := parsePinnedHostKeys(pins)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("gitgw: %w", err)
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = DefaultUpstreamAddr
	}
	return signer, hostKeys, algos, addr, nil
}

func (h *Handler) forOperation() (*Handler, error) {
	if h.liveConfig == nil {
		return h, nil
	}
	cfg := h.liveConfig()
	if cfg == nil {
		return nil, errors.New("gitgw: live configuration unavailable")
	}
	op := *h
	op.operationConfig = cfg
	var err error
	op.ownerSigner, op.hostKeys, op.hostKeyAlgos, op.upstreamAddr, err = parseUpstream(cfg.SSHKey, cfg.SSHUpstreamAddr, cfg.HostKeys)
	op.repos, op.push = cfg.Repos, cfg.Push
	return &op, err
}

// A new grant may appear while an old operation is being rechecked.
// Keep that grant from authorizing use of the operation's retired policy.
func (h *Handler) configStillCurrent(repo string, push bool) bool {
	if h.liveConfig == nil {
		return true
	}
	old, current := h.operationConfig, h.liveConfig()
	if old == nil || current == nil || old.Token != current.Token ||
		old.SSHKey != current.SSHKey || old.SSHUpstreamAddr != current.SSHUpstreamAddr ||
		!slices.Equal(old.HostKeys, current.HostKeys) {
		return false
	}
	return !push || (old.Push == current.Push &&
		slices.Equal(old.Repos[repo].ProtectedPaths, current.Repos[repo].ProtectedPaths))
}

func atomicSymlink(target, linkPath string) error {
	tmpName, err := randomHex(8)
	if err != nil {
		return err
	}
	tmpLink := filepath.Join(filepath.Dir(linkPath), ".link-"+tmpName)
	if err := os.Symlink(target, tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return err
	}
	return nil
}

// Close cancels in-flight git operations, waits for them to finish, and
// removes the ephemeral socket directory.
func (h *Handler) Close() error {
	var err error
	h.closeOnce.Do(func() {
		h.opMu.Lock()
		h.closing = true
		h.opMu.Unlock()
		h.cancelBase()
		h.wg.Wait()
		err = os.RemoveAll(h.sockDir)
	})
	return err
}

// beginOp registers an operation with Close, or reports false once Close
// has started.
func (h *Handler) beginOp() bool {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	if h.closing {
		return false
	}
	h.wg.Add(1)
	return true
}

// HandleExec implements sshgw.GitHandler.
func (h *Handler) HandleExec(ctx context.Context, req sshgw.GitExecRequest) {
	if !h.beginOp() {
		h.log.Warn("git_op",
			"session", req.SessionID,
			"result", "rejected",
			"reason", "shutting_down",
		)
		writeChannelStderr(req.Channel, "gateway: shutting down\n")
		replySSHRequest(req.Request, false)
		_ = req.Channel.Close()
		return
	}
	defer h.wg.Done()
	opCtx, cancelOp := context.WithTimeout(ctx, h.opTimeout)
	defer cancelOp()
	stopBase := context.AfterFunc(h.baseCtx, cancelOp)
	defer stopBase()

	// Closing an SSH channel performs protocol I/O and does not reliably
	// unblock a writer waiting for the peer's receive window. Close the
	// underlying connection when the operation is canceled.
	stopTransport := context.AfterFunc(opCtx, func() {
		if req.Transport != nil {
			_ = req.Transport.Close()
		} else {
			_ = req.Channel.Close()
		}
	})
	defer stopTransport()

	// Close the channel before wg.Done, so Close returning implies every
	// operation's channel is closed.
	defer req.Channel.Close()

	parsed, err := ParseExecCommand(req.Command)
	if err != nil {
		h.log.Warn("git_op",
			"session", req.SessionID,
			"result", "rejected",
			"reason", "invalid_command",
		)
		writeChannelStderr(req.Channel, "gateway: invalid git command\n")
		replySSHRequest(req.Request, false)
		return
	}

	if req.GitProtocol != "" && !ValidGitProtocol(req.GitProtocol) {
		h.log.Warn("git_op",
			"session", req.SessionID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "rejected",
			"reason", "invalid_git_protocol",
		)
		writeChannelStderr(req.Channel, "gateway: invalid GIT_PROTOCOL\n")
		replySSHRequest(req.Request, false)
		return
	}

	perm := "github:read"
	if parsed.Direction == DirectionPush {
		perm = "github:write"
	}
	pair := grants.Pair{
		Permission: perm,
		Target: grants.Target{
			Kind:  grants.TargetRepo,
			Owner: parsed.Owner,
			Repo:  parsed.Repo,
		},
	}

	sessDone, live := h.auth.SessionLive(req.SessionID)
	if !live {
		h.log.Warn("git_op",
			"session", req.SessionID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "denied",
			"reason", "session_not_live",
		)
		writeChannelStderr(req.Channel, "gateway: session ended\n")
		replySSHRequest(req.Request, false)
		return
	}

	authRes, err := h.authorizeExec(opCtx, req.SessionID, pair)
	if err != nil || authRes.RepoID <= 0 {
		reason := "access_denied"
		message := "gateway: access denied: missing " + pair.String()
		if err == nil || errors.Is(err, credservice.ErrRepositoryIdentity) {
			reason = "repo_identity_unverified"
			message = "gateway: GitHub repository identity does not match the grant"
		}
		h.log.Warn("git_op",
			"session", req.SessionID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "denied",
			"reason", reason,
		)
		writeChannelStderr(req.Channel, message+"\n")
		replySSHRequest(req.Request, false)
		return
	}

	// Take a config snapshot after authorization. Reload revokes the grant
	// if any GitHub settings changed, including during snapshot selection.
	op, err := h.forOperation()
	if err != nil {
		writeChannelStderr(req.Channel, "gateway: Git configuration changed; retry\n")
		replySSHRequest(req.Request, false)
		return
	}

	// Cancel the running git operation immediately if the grant or session ends.
	select {
	case <-authRes.Done:
		writeChannelStderr(req.Channel, "gateway: Git grant ended; retry\n")
		replySSHRequest(req.Request, false)
		return
	default:
	}
	watchDone := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		h.watchAuthorization(opCtx, watchDone, cancelOp, req.SessionID, pair, authRes, sessDone)
	}()
	defer func() {
		close(watchDone)
		watchWG.Wait()
	}()

	switch parsed.Direction {
	case DirectionFetch:
		op.handleFetch(opCtx, req, parsed, authRes)
	case DirectionPush:
		op.handlePush(opCtx, req, parsed, authRes)
	}
}

func (h *Handler) authorizeExec(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	if pair.Permission == "github:write" {
		return h.auth.AuthorizeGitPush(ctx, sessionID, pair.Target.Owner, pair.Target.Repo)
	}
	// Upload-pack serves the whole mirror, so fetch requires repo-wide read.
	return h.auth.AuthorizeSession(ctx, sessionID, pair)
}

func (h *Handler) watchAuthorization(
	ctx context.Context,
	done <-chan struct{},
	cancelOp context.CancelFunc,
	sessionID string,
	pair grants.Pair,
	initial *credservice.AuthorizationResult,
	sessDone <-chan struct{},
) {
	current := initial
	ticker := time.NewTicker(h.recheckInterval)
	defer ticker.Stop()

	for {
		var expC <-chan time.Time
		var expTimer *time.Timer
		if !current.ExpiresAt.IsZero() {
			expTimer = time.NewTimer(max(0, current.ExpiresAt.Sub(h.now())))
			expC = expTimer.C
		}
		stopExpiry := func() {
			if expTimer != nil {
				expTimer.Stop()
			}
		}

		select {
		case <-done:
			stopExpiry()
			return
		case <-ctx.Done():
			stopExpiry()
			return
		case <-sessDone:
			stopExpiry()
			cancelOp()
			return
		case <-current.Done:
			stopExpiry()
			cancelOp()
			return
		case <-expC:
			checkCtx, cancelCheck := context.WithTimeout(ctx, h.dialTimeout)
			next, err := h.authorizeExec(credservice.WithoutGrantActivity(checkCtx), sessionID, pair)
			cancelCheck()
			if err != nil || next.RepoID != initial.RepoID {
				cancelOp()
				return
			}
			if !next.ExpiresAt.IsZero() && !next.ExpiresAt.After(current.ExpiresAt) {
				select {
				case <-done:
					return
				case <-ctx.Done():
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
			current = next
		case <-ticker.C:
			stopExpiry()
			checkCtx, cancelCheck := context.WithTimeout(ctx, h.dialTimeout)
			next, err := h.authorizeExec(credservice.WithoutGrantActivity(checkCtx), sessionID, pair)
			cancelCheck()
			if err != nil || next.RepoID != initial.RepoID {
				cancelOp()
				return
			}
			current = next
		}
	}
}

func (h *Handler) verifyRepoIdentity(ctx context.Context, req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult) bool {
	if !h.configStillCurrent(parsed.RepoSlug(), parsed.Direction == DirectionPush) {
		writeChannelStderr(req.Channel, "gateway: Git configuration changed; retry\n")
		return false
	}
	perm := "github:read"
	if parsed.Direction == DirectionPush {
		perm = "github:write"
	}
	pair := grants.Pair{Permission: perm, Target: grants.Target{
		Kind: grants.TargetRepo, Owner: parsed.Owner, Repo: parsed.Repo,
	}}
	current, err := h.authorizeExec(ctx, req.SessionID, pair)
	if err == nil && current.RepoID == auth.RepoID {
		return true
	}
	h.log.Warn("git_op", "session", req.SessionID, "grant", auth.GrantID,
		"repo", parsed.RepoSlug(), "direction", parsed.Direction, "result", "denied", "reason", "repo_identity_unverified")
	writeChannelStderr(req.Channel, "gateway: GitHub repository identity does not match the grant\n")
	replySSHRequest(req.Request, false)
	return false
}

func (h *Handler) handleFetch(ctx context.Context, req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult) {
	repoSlug := parsed.RepoSlug()
	lock := h.repoLock(auth.RepoID)

	lock.Lock()
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		lock.Unlock()
		return
	}
	mp, _, err := h.ensureAndRefreshMirrorLocked(ctx, auth.RepoID, parsed.Owner, parsed.Repo)
	if err != nil {
		lock.Unlock()
		h.log.Warn("git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionFetch,
			"result", "upstream_error",
		)
		writeChannelStderr(req.Channel, "gateway: failed to refresh repository from upstream\n")
		replySSHRequest(req.Request, false)
		return
	}

	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		lock.Unlock()
		return
	}
	lock.Unlock()

	// upload-pack runs without the repo lock: it only reads the mirror and
	// is paced by the client, so holding the lock would let one stalled
	// fetch block every push and refresh of the repo. Concurrent writers
	// are safe for it: nothing in the gateway deletes objects (gc.auto=0,
	// fetch --no-auto-gc, no repack or prune), and git writes objects
	// before the refs that point at them and updates each ref atomically.

	replySSHRequest(req.Request, true)

	args := append(h.baseGitArgs(false), "upload-pack", mp)
	var extraEnv []string
	if req.GitProtocol != "" {
		extraEnv = append(extraEnv, "GIT_PROTOCOL="+req.GitProtocol)
	}
	exitCode := h.runGitOverChannel(ctx, req.Channel, args, extraEnv, nil)

	result := "ok"
	if exitCode != 0 {
		result = "error"
	}
	h.log.Info("git_op",
		"session", req.SessionID,
		"grant", auth.GrantID,
		"repo", repoSlug,
		"direction", DirectionFetch,
		"result", result,
		"exit_status", exitCode,
	)
}

func (h *Handler) handlePush(ctx context.Context, req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult) {
	repoSlug := parsed.RepoSlug()
	lock := h.repoLock(auth.RepoID)

	lock.Lock()
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		lock.Unlock()
		return
	}
	mp, head, err := h.ensureAndRefreshMirrorLocked(ctx, auth.RepoID, parsed.Owner, parsed.Repo)
	lock.Unlock()
	if err != nil {
		h.log.Warn("git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionPush,
			"result", "upstream_error",
		)
		writeChannelStderr(req.Channel, "gateway: failed to refresh repository from upstream\n")
		replySSHRequest(req.Request, false)
		return
	}

	var (
		hookLocked  bool
		hookCalled  bool
		hookUpdates []RefUpdate
		hookOutcome string
		hookReason  string
	)
	// The hook takes the repo lock and keeps it until receive-pack has
	// exited: receive-pack updates the mirror refs only after the hook
	// returns, and a mirror refresh in between would write the pushed refs
	// first and make receive-pack fail the push it just sent upstream.
	sockPath, token, cleanupHook, err := h.startHookServer(ctx, mp, func(hctx context.Context, hreq hookRequest) hookResponse {
		lock.Lock()
		hookLocked = true
		updates, outcome, reason, resp := h.validateAndPushUpstreamLocked(hctx, req.SessionID, parsed.Owner, parsed.Repo, mp, head, auth.RepoID, hreq)
		hookCalled = true
		hookUpdates = updates
		hookOutcome = outcome
		hookReason = reason
		return resp
	})
	if err != nil {
		h.log.Warn("git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionPush,
			"result", "error",
		)
		writeChannelStderr(req.Channel, "gateway: failed to start push hook\n")
		replySSHRequest(req.Request, false)
		return
	}

	// Check under the lock before accepting the exec request. Do not
	// hold it through receive-pack: the pre-receive hook takes it again.
	lock.Lock()
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		lock.Unlock()
		cleanupHook()
		return
	}
	lock.Unlock()
	replySSHRequest(req.Request, true)

	args := append(h.baseGitArgs(true), "receive-pack", mp)
	extraEnv := []string{
		envGitHelper + "=" + helperPreReceive,
		envHookSock + "=" + sockPath,
		envHookToken + "=" + token,
	}
	if req.GitProtocol != "" {
		extraEnv = append(extraEnv, "GIT_PROTOCOL="+req.GitProtocol)
	}
	exitCode := h.runGitOverChannel(ctx, req.Channel, args, extraEnv, func() {
		// Once receive-pack has exited and the hook server is done, neither
		// can change the refs or take the lock. Release it before waiting
		// for any remaining output to reach the client.
		cleanupHook()
		if hookLocked {
			lock.Unlock()
		}
	})

	result := hookOutcome
	reason := hookReason
	if !hookCalled {
		if exitCode == 0 {
			result = "ok"
		} else {
			result = "rejected"
			reason = "receive_pack_rejected"
		}
	} else if hookOutcome == "ok" && exitCode != 0 {
		result = "error"
	}

	fields := []any{
		"session", req.SessionID,
		"grant", auth.GrantID,
		"repo", repoSlug,
		"direction", DirectionPush,
		"refs", formatRefUpdates(hookUpdates),
		"result", result,
		"exit_status", exitCode,
	}
	if reason != "" {
		fields = append(fields, "reason", reason)
	}
	if result == "ok" {
		h.log.Info("git_op", fields...)
	} else {
		h.log.Warn("git_op", fields...)
	}
}

func (h *Handler) runGitOverChannel(ctx context.Context, ch ssh.Channel, args, extraEnv []string, onExit func()) int {
	// Own the output pipes so cmd.Wait can reap git independently of the
	// SSH writers without closing their readers and truncating output.
	cmd := exec.CommandContext(ctx, h.gitBin, args...)
	cmd.Env = h.cleanGitEnv(extraEnv...)
	finishProcess := func() {
		if onExit != nil {
			onExit()
		}
	}
	fail := func(message string, code int) int {
		finishProcess()
		writeChannelStderr(ch, message)
		sendExitStatus(ch, uint32(code))
		return code
	}

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return fail("gateway: failed to initialize git stdin\n", 1)
	}
	defer stdinPipe.Close()
	stdoutPipe, stdoutWriter, err := os.Pipe()
	if err != nil {
		return fail("gateway: failed to initialize git stdout\n", 1)
	}
	defer stdoutPipe.Close()
	defer stdoutWriter.Close()
	stderrPipe, stderrWriter, err := os.Pipe()
	if err != nil {
		return fail("gateway: failed to initialize git stderr\n", 1)
	}
	defer stderrPipe.Close()
	defer stderrWriter.Close()
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter

	if err := cmd.Start(); err != nil {
		return fail("gateway: failed to start git\n", 127)
	}
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()

	var stdinWG sync.WaitGroup
	stdinWG.Add(1)
	go func() {
		defer stdinWG.Done()
		_, _ = io.Copy(stdinPipe, ch)
		_ = stdinPipe.Close()
	}()

	var outWG sync.WaitGroup
	outWG.Add(2)
	go func() {
		defer outWG.Done()
		defer stdoutPipe.Close()
		_, _ = io.Copy(ch, stdoutPipe)
	}()
	go func() {
		defer outWG.Done()
		defer stderrPipe.Close()
		_, _ = io.Copy(ch.Stderr(), stderrPipe)
	}()

	waitErr := cmd.Wait()
	finishProcess()
	outWG.Wait()

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
			if exitCode < 0 {
				exitCode = 128
			}
		} else {
			exitCode = 128
		}
	}

	_ = ch.CloseWrite()
	sendExitStatus(ch, uint32(exitCode))
	_ = ch.Close()
	stdinWG.Wait()
	return exitCode
}

func replySSHRequest(req *ssh.Request, ok bool) {
	if req != nil && req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

func writeChannelStderr(ch ssh.Channel, msg string) {
	_, _ = io.WriteString(ch.Stderr(), msg)
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], code)
	_, _ = ch.SendRequest("exit-status", false, payload[:])
}
