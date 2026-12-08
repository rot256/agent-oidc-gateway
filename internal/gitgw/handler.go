package gitgw

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw/gitpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

const (
	defaultDialTimeout      = 15 * time.Second
	defaultOpTimeout        = 10 * time.Minute
	defaultRecheckInterval  = 60 * time.Second
	defaultPruneTimeout     = 1 * time.Minute
	defaultGCTimeout        = 5 * time.Minute
	defaultFullGCPackLimit  = 50
	defaultFullGCLooseLimit = 1024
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
	Limits gitpolicy.LimitsConfig
	// LiveConfig supplies the immutable GitHub settings for each newly authorized operation.
	LiveConfig func() *githubpolicy.GitHubConfig
	// LiveLimits optionally supplies the current mirror disk/pack budgets for each operation.
	LiveLimits func() gitpolicy.LimitsConfig

	Now              func() time.Time
	DialTimeout      time.Duration
	OpTimeout        time.Duration
	RecheckInterval  time.Duration
	PruneTimeout     time.Duration
	GCTimeout        time.Duration
	FullGCPackLimit  int
	FullGCLooseLimit int
	// FSFreeReserve overrides the minimum free filesystem bytes preserved on
	// the mirror volume (default 64 MiB; negative disables the floor).
	FSFreeReserve int64
	statfsAvail   func(string) (int64, bool)
}

// Handler implements sshgw.GitHandler for git@ SSH sessions.
type Handler struct {
	repos            map[string]githubpolicy.RepoPolicy
	push             githubpolicy.PushPolicy
	limits           gitpolicy.LimitsConfig
	auth             Authorizer
	liveConfig       func() *githubpolicy.GitHubConfig
	liveLimits       func() gitpolicy.LimitsConfig
	operationConfig  *githubpolicy.GitHubConfig
	log              *auditlog.Logger
	now              func() time.Time
	dialTimeout      time.Duration
	opTimeout        time.Duration
	recheckInterval  time.Duration
	pruneTimeout     time.Duration
	gcTimeout        time.Duration
	fullGCPackLimit  int
	fullGCLooseLimit int

	maxDiagBytes          int
	maxLSRemoteBytes      int
	maxRefSnapshotBytes   int
	maxRefSnapshotRecords int
	fsFreeReserve         int64
	statfsAvail           func(string) (int64, bool)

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
	repoMu             sync.Mutex
	repoEntries        map[string]*repoEntry // keyed by canonical mirror path
	dataDirLockFile    *os.File
	releaseDataDirLock func()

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
	if err := os.MkdirAll(absDataDir, 0o700); err != nil {
		return nil, fmt.Errorf("gitgw: create dir %q: %w", absDataDir, err)
	}
	// Resolve symlinks once so Git's canonical GIT_OBJECT_DIRECTORY paths match
	// h.mirrorsDir during pre-receive quarantine checks.
	canonDataDir, err := filepath.EvalSymlinks(absDataDir)
	if err != nil {
		return nil, fmt.Errorf("gitgw: canonicalize data dir: %w", err)
	}
	mirrorsDir := filepath.Join(canonDataDir, "mirrors-id")
	hooksDir := filepath.Join(canonDataDir, "hooks")
	for _, dir := range []string{mirrorsDir, hooksDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("gitgw: create dir %q: %w", dir, err)
		}
	}

	// Claim exclusive ownership of the canonical data directory for this
	// gateway process; fail fast if another handler or process already owns it.
	dataDirLockFile, releaseDataDirLock, err := acquireDataDirLock(canonDataDir)
	if err != nil {
		return nil, err
	}
	keepLock := false
	defer func() {
		if !keepLock {
			releaseDataDirLock()
		}
	}()
	if err := cleanupStaleInitDirs(mirrorsDir); err != nil {
		return nil, fmt.Errorf("gitgw: %w", err)
	}
	if err := gitpolicy.ValidateLimits(cfg.Limits); err != nil {
		return nil, fmt.Errorf("gitgw: %w", err)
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
	var sockDir string
	if len(os.TempDir()) > 60 {
		if st, statErr := os.Stat("/tmp"); statErr == nil && st.IsDir() {
			sockDir, _ = os.MkdirTemp("/tmp", "gwgit-*")
		}
	}
	if sockDir == "" {
		sockDir, err = os.MkdirTemp("", "gwgit-*")
		if err != nil {
			return nil, fmt.Errorf("gitgw: create socket dir: %w", err)
		}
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
	pruneTimeout := cfg.PruneTimeout
	if pruneTimeout <= 0 {
		pruneTimeout = defaultPruneTimeout
	}
	gcTimeout := cfg.GCTimeout
	if gcTimeout <= 0 {
		gcTimeout = defaultGCTimeout
	}
	fullGCPackLimit := cfg.FullGCPackLimit
	if fullGCPackLimit <= 0 {
		fullGCPackLimit = defaultFullGCPackLimit
	}
	fullGCLooseLimit := cfg.FullGCLooseLimit
	if fullGCLooseLimit <= 0 {
		fullGCLooseLimit = defaultFullGCLooseLimit
	}

	// Live operations obtain the current upstream identity on demand.
	if cfg.LiveConfig != nil {
		ownerSigner, hostKeys, hostKeyAlgos = nil, nil, nil
		cfg.Repos, cfg.Push = nil, githubpolicy.PushPolicy{}
	}

	gitPathEnv := filepath.Dir(gitBin) + ":/usr/bin:/bin"
	baseCtx, cancel := context.WithCancel(context.Background())

	keepLock = true
	return &Handler{
		repos:            cfg.Repos,
		push:             cfg.Push,
		limits:           cfg.Limits,
		auth:             auth,
		liveConfig:       cfg.LiveConfig,
		liveLimits:       cfg.LiveLimits,
		log:              log,
		now:              nowFn,
		dialTimeout:      dialTimeout,
		opTimeout:        opTimeout,
		recheckInterval:  recheckInterval,
		pruneTimeout:     pruneTimeout,
		gcTimeout:        gcTimeout,
		fullGCPackLimit:  fullGCPackLimit,
		fullGCLooseLimit: fullGCLooseLimit,
		fsFreeReserve:    cfg.FSFreeReserve,
		statfsAvail:      cfg.statfsAvail,
		ownerSigner:      ownerSigner,
		upstreamAddr:     upstreamAddr,
		upstreamUser:     upstreamUser,
		hostKeys:         hostKeys,
		hostKeyAlgos:     hostKeyAlgos,
		gitBin:           gitBin,
		gitPathEnv:       gitPathEnv,
		mirrorsDir:       mirrorsDir,
		hooksDir:         hooksDir,
		sshShimPath:      sshShimPath,
		sockDir:          sockDir,
		baseCtx:          baseCtx,
		cancelBase:       cancel,
		handlerState: &handlerState{
			repoEntries:        make(map[string]*repoEntry),
			dataDirLockFile:    dataDirLockFile,
			releaseDataDirLock: releaseDataDirLock,
		},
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
	if h.liveConfig == nil && h.liveLimits == nil {
		return h, nil
	}
	op := *h
	if h.liveLimits != nil {
		op.limits = h.liveLimits()
	}
	if h.liveConfig == nil {
		return &op, nil
	}
	cfg := h.liveConfig()
	if cfg == nil {
		return nil, errors.New("gitgw: live configuration unavailable")
	}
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

// Close cancels in-flight git operations, waits for them to finish, releases
// the data directory lock, and removes the ephemeral socket directory.
func (h *Handler) Close() error {
	var err error
	h.closeOnce.Do(func() {
		h.opMu.Lock()
		h.closing = true
		h.opMu.Unlock()
		h.cancelBase()
		h.wg.Wait()
		if h.releaseDataDirLock != nil {
			h.releaseDataDirLock()
		}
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

type gitAuditClientKey struct{}

func withGitAuditClient(ctx context.Context, client string) context.Context {
	if client == "" {
		return ctx
	}
	return context.WithValue(ctx, gitAuditClientKey{}, client)
}

func gitAuditClientFromContext(ctx context.Context) string {
	client, _ := ctx.Value(gitAuditClientKey{}).(string)
	return client
}

func appendClientAttr(client string, args []any) []any {
	if client == "" {
		return args
	}
	out := make([]any, 0, len(args)+2)
	out = append(out, args...)
	return append(out, "client", client)
}

func (h *Handler) resolveClient(req sshgw.GitExecRequest) string {
	if req.Client != "" {
		return req.Client
	}
	if req.SessionID != "" {
		if sc, ok := h.auth.(interface{ SessionClient(string) string }); ok {
			return sc.SessionClient(req.SessionID)
		}
	}
	return ""
}

func (h *Handler) logInfo(client, msg string, args ...any) {
	h.log.Info(msg, appendClientAttr(client, args)...)
}

func (h *Handler) logWarn(client, msg string, args ...any) {
	h.log.Warn(msg, appendClientAttr(client, args)...)
}

// HandleExec implements sshgw.GitHandler.
func (h *Handler) HandleExec(ctx context.Context, req sshgw.GitExecRequest) {
	req.Client = h.resolveClient(req)
	if !h.beginOp() {
		h.logWarn(req.Client, "git_op",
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
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"result", "rejected",
			"reason", "invalid_command",
		)
		writeChannelStderr(req.Channel, "gateway: invalid git command\n")
		replySSHRequest(req.Request, false)
		return
	}

	if req.GitProtocol != "" && !ValidGitProtocol(req.GitProtocol) {
		h.logWarn(req.Client, "git_op",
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
			Owner: strings.ToLower(parsed.Owner),
			Repo:  strings.ToLower(parsed.Repo),
		},
	}

	sessDone, live := h.auth.SessionLive(req.SessionID)
	if !live {
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "denied",
			"reason", "session_not_live",
		)
		replySSHRequest(req.Request, true)
		writeChannelStderr(req.Channel, "gateway: session ended\n")
		_ = req.Channel.CloseWrite()
		sendExitStatus(req.Channel, 1)
		return
	}

	authRes, err := h.authorizeExec(opCtx, req.SessionID, pair)
	if authRes != nil && authRes.Client != "" {
		req.Client = authRes.Client
	}
	if err != nil || authRes.RepoID <= 0 {
		reason := "access_denied"
		message := "gateway: access denied: missing " + pair.String() + "; run: " + pair.RequestHint()
		if err == nil || errors.Is(err, credservice.ErrRepositoryIdentity) {
			reason = "repo_identity_unverified"
			message = "gateway: GitHub repository identity does not match the grant"
		}
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "denied",
			"reason", reason,
		)
		replySSHRequest(req.Request, true)
		writeChannelStderr(req.Channel, message+"\n")
		_ = req.Channel.CloseWrite()
		sendExitStatus(req.Channel, 1)
		return
	}
	opCtx = withGitAuditClient(opCtx, req.Client)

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

func (h *Handler) hasRepoRead(ctx context.Context, sessionID, owner, repo string, repoID int64) bool {
	readPair := grants.Pair{
		Permission: "github:read",
		Target: grants.Target{
			Kind:  grants.TargetRepo,
			Owner: strings.ToLower(owner),
			Repo:  strings.ToLower(repo),
		},
	}
	res, err := h.auth.AuthorizeSession(credservice.WithoutGrantActivity(ctx), sessionID, readPair)
	return err == nil && res != nil && res.RepoID == repoID
}

// receiveHideRefsArgs restricts git-receive-pack ref and .have advertisement to
// the verified default branch, the caller's own agent/<name>/ prefix, and any
// safe branches in extraRefs (exact github:write grants outside the prefix)
// when the session lacks repo-wide github:read. Referencing an object from a
// hidden ref in a push pack or thin delta requires already knowing its object
// ID (and, for thin-pack delta bases, its exact uncompressed size), which
// hiding those refs prevents.
//
// Callers must pass only refs with no refs/heads/<b>/* descendants in the
// mirror for extraRefs: Git matches receive.hideRefs entries as both exact
// refs and directory prefixes, so unhiding `refs/heads/foo` when
// `refs/heads/foo/*` exists would leak those child branches.
func receiveHideRefsArgs(head defaultHead, prefix agentpki.BranchPrefix, extraRefs ...string) []string {
	args := []string{"-c", "receive.hideRefs=refs/"}
	seen := make(map[string]struct{}, 1+len(extraRefs))
	if head.ref != "" && ValidHeadsRef(head.ref) {
		args = append(args, "-c", "receive.hideRefs=!"+head.ref)
		seen[head.ref] = struct{}{}
	}
	refsPrefix := prefix.RefsPrefix()
	if refsPrefix != "" {
		args = append(args, "-c", "receive.hideRefs=!"+refsPrefix)
	}
	for _, ref := range extraRefs {
		if ref == "" || !ValidHeadsRef(ref) {
			continue
		}
		if refsPrefix != "" && strings.HasPrefix(ref, refsPrefix) {
			continue
		}
		if _, dup := seen[ref]; dup {
			continue
		}
		seen[ref] = struct{}{}
		args = append(args, "-c", "receive.hideRefs=!"+ref)
	}
	return args
}

// admittedReceiveRefs captures the refs unhidden from git-receive-pack when a
// push session lacks repo-wide github:read. A nil value means all refs were
// advertised (the session held repo-wide read at admission).
type admittedReceiveRefs struct {
	ownPrefix string
	exact     map[string]struct{}
}

func newAdmittedReceiveRefs(head defaultHead, prefix agentpki.BranchPrefix, extraRefs []string) *admittedReceiveRefs {
	a := &admittedReceiveRefs{
		ownPrefix: prefix.RefsPrefix(),
		exact:     make(map[string]struct{}, 1+len(extraRefs)),
	}
	if head.ref != "" && ValidHeadsRef(head.ref) {
		a.exact[head.ref] = struct{}{}
	}
	for _, ref := range extraRefs {
		if ref != "" && ValidHeadsRef(ref) {
			a.exact[ref] = struct{}{}
		}
	}
	return a
}

func (a *admittedReceiveRefs) allows(ref string) bool {
	if a == nil {
		return true
	}
	if a.ownPrefix != "" && strings.HasPrefix(ref, a.ownPrefix) {
		return true
	}
	_, ok := a.exact[ref]
	return ok
}

// unhiddenGrantedBranchRefsLocked returns exact refs/heads/<b> names for live
// exact github:write grants outside the caller's own prefix that are safe to
// unhide in git-receive-pack. A branch <b> is safe to unhide (whether it
// already exists or is being created) iff no refs exist under refs/heads/<b>/.
// Caller must hold repoEntry(repoID).mu.Lock().
func (h *Handler) unhiddenGrantedBranchRefsLocked(
	ctx context.Context,
	sessionID, owner, repo string,
	repoID int64,
	mirrorPath string,
	head defaultHead,
	prefix agentpki.BranchPrefix,
) []string {
	lister, ok := h.auth.(interface {
		GitPushBranches(sessionID, owner, repo string, repoID int64) []string
	})
	if !ok {
		return nil
	}
	branches := lister.GitPushBranches(sessionID, owner, repo, repoID)
	if len(branches) == 0 {
		return nil
	}
	candidates := make([]string, 0, len(branches))
	candidateSet := make(map[string]struct{}, len(branches))
	for _, branch := range branches {
		if prefix.OwnsBranch(branch) || prefix.IsForeignAgentBranch(branch) {
			continue
		}
		ref := "refs/heads/" + branch
		if ref == head.ref || !ValidHeadsRef(ref) {
			continue
		}
		if _, dup := candidateSet[ref]; dup {
			continue
		}
		candidateSet[ref] = struct{}{}
		candidates = append(candidates, ref)
	}
	if len(candidates) == 0 {
		return nil
	}

	args := append(h.baseGitArgs(false), "-C", mirrorPath, "for-each-ref", "--format=%(refname)")
	if len(candidates) == 1 {
		args = append(args, "--count=1")
	}
	args = append(args, "--")
	for _, ref := range candidates {
		args = append(args, ref+"/")
	}
	out, err := h.runGitStdoutLimited(ctx, h.refSnapshotByteLimit(), args, nil)
	if err != nil {
		if !errors.Is(err, errOutputLimitExceeded) {
			return nil
		}
		var refs []string
		for _, ref := range candidates {
			checkArgs := append(h.baseGitArgs(false), "-C", mirrorPath, "for-each-ref", "--count=1", "--format=%(refname)", "--", ref+"/")
			singleOut, singleErr := h.runGitStdout(ctx, checkArgs, nil)
			if singleErr == nil && len(bytes.TrimSpace(singleOut)) == 0 {
				refs = append(refs, ref)
			}
		}
		return refs
	}

	blocked := make(map[string]bool)
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 4096), maxRefSnapshotLineBytes)
	for sc.Scan() {
		gotRef := sc.Text()
		for i := len("refs/heads/"); i < len(gotRef); i++ {
			if gotRef[i] == '/' {
				parent := gotRef[:i]
				if _, ok := candidateSet[parent]; ok {
					blocked[parent] = true
				}
			}
		}
	}
	if sc.Err() != nil {
		return nil
	}

	refs := make([]string, 0, len(candidates))
	for _, ref := range candidates {
		if !blocked[ref] {
			refs = append(refs, ref)
		}
	}
	return refs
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
		replySSHRequest(req.Request, true)
		writeChannelStderr(req.Channel, "gateway: Git configuration changed; retry\n")
		_ = req.Channel.CloseWrite()
		sendExitStatus(req.Channel, 1)
		return false
	}
	perm := "github:read"
	if parsed.Direction == DirectionPush {
		perm = "github:write"
	}
	pair := grants.Pair{Permission: perm, Target: grants.Target{
		Kind: grants.TargetRepo, Owner: strings.ToLower(parsed.Owner), Repo: strings.ToLower(parsed.Repo),
	}}
	current, err := h.authorizeExec(ctx, req.SessionID, pair)
	if err == nil && current.RepoID == auth.RepoID {
		return true
	}
	h.logWarn(req.Client, "git_op", "session", req.SessionID, "grant", auth.GrantID,
		"repo", parsed.RepoSlug(), "direction", parsed.Direction, "result", "denied", "reason", "repo_identity_unverified")
	replySSHRequest(req.Request, true)
	writeChannelStderr(req.Channel, "gateway: GitHub repository identity does not match the grant\n")
	_ = req.Channel.CloseWrite()
	sendExitStatus(req.Channel, 1)
	return false
}

func isGitProtocolV2(proto string) bool {
	for tok := range strings.SplitSeq(proto, ":") {
		if tok == "version=2" {
			return true
		}
	}
	return false
}

func (h *Handler) handleFetch(ctx context.Context, req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult) {
	repoSlug := parsed.RepoSlug()
	entry := h.repoEntry(auth.RepoID)

	// Refresh and (when needed) prune under the exclusive per-repo RWMutex
	// before serving any fetch, then hold the shared read lock for the entire
	// upload-pack run so every fetch sees one consistent, pruned snapshot and
	// never overlaps pruning or receive-pack.
	entry.mu.Lock()
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		entry.mu.Unlock()
		return
	}
	mp, _, err := h.ensureAndRefreshMirrorLocked(ctx, auth.RepoID, parsed.Owner, parsed.Repo)
	entry.mu.Unlock()
	if err != nil {
		if isMirrorBudgetError(err) {
			h.logWarn(req.Client, "git_op",
				"session", req.SessionID,
				"grant", auth.GrantID,
				"repo", repoSlug,
				"direction", DirectionFetch,
				"result", "rejected",
				"reason", "mirror_budget_exceeded",
			)
			replySSHRequest(req.Request, true)
			writeChannelStderr(req.Channel, mirrorBudgetUserMessage(err)+"\n")
			_ = req.Channel.CloseWrite()
			sendExitStatus(req.Channel, 1)
			return
		}
		h.logWarn(req.Client, "git_op",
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

	entry.mu.RLock()
	if h.mirrorDirtyLocked(auth.RepoID, entry) {
		entry.mu.RUnlock()
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionFetch,
			"result", "error",
			"reason", "mirror_needs_prune",
		)
		writeChannelStderr(req.Channel, "gateway: repository mirror is awaiting cleanup; retry\n")
		replySSHRequest(req.Request, false)
		return
	}
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		entry.mu.RUnlock()
		return
	}

	replySSHRequest(req.Request, true)

	args := h.baseGitArgs(false)
	// Git protocol v0/v1 cannot fetch promised blobs without allowing
	// unadvertised SHA1 wants, so advertise --filter only on protocol v2.
	if isGitProtocolV2(req.GitProtocol) {
		args = append(args, "-c", "uploadpack.allowFilter=true")
	}
	args = append(args, "upload-pack", mp)
	var extraEnv []string
	if req.GitProtocol != "" {
		extraEnv = append(extraEnv, "GIT_PROTOCOL="+req.GitProtocol)
	}
	exitCode, _ := h.runGitOverChannel(ctx, req.Channel, args, extraEnv, pushInputLimits{}, func(int) {
		entry.mu.RUnlock()
	})

	result := "ok"
	if exitCode != 0 {
		result = "error"
	}
	h.logInfo(req.Client, "git_op",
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
	entry := h.repoEntry(auth.RepoID)

	// Hold the exclusive per-repo RWMutex across refresh, receive-pack, hook
	// execution, mirror ref updates, and post-push prune so receive-pack never
	// overlaps pruning, refreshes, or upload-pack.
	entry.mu.Lock()
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		entry.mu.Unlock()
		return
	}
	mp, head, err := h.ensureAndRefreshMirrorLocked(ctx, auth.RepoID, parsed.Owner, parsed.Repo)
	if err != nil {
		entry.mu.Unlock()
		if isMirrorBudgetError(err) {
			h.logWarn(req.Client, "git_op",
				"session", req.SessionID,
				"grant", auth.GrantID,
				"repo", repoSlug,
				"direction", DirectionPush,
				"result", "rejected",
				"reason", "mirror_budget_exceeded",
			)
			replySSHRequest(req.Request, true)
			writeChannelStderr(req.Channel, mirrorBudgetUserMessage(err)+"\n")
			_ = req.Channel.CloseWrite()
			sendExitStatus(req.Channel, 1)
			return
		}
		h.logWarn(req.Client, "git_op",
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
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		entry.mu.Unlock()
		return
	}

	// Refuse further pushes when the mirror (or aggregate mirror store) is over
	// its soft disk budget or when filesystem free-space headroom is exhausted.
	if entry.overBudget {
		entry.mu.Unlock()
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionPush,
			"result", "rejected",
			"reason", "mirror_budget_exceeded",
		)
		replySSHRequest(req.Request, true)
		writeChannelStderr(req.Channel, mirrorBudgetUserMessage(errMirrorBudgetExceeded)+"\n")
		_ = req.Channel.CloseWrite()
		sendExitStatus(req.Channel, 1)
		return
	}
	if headroomErr := h.checkFilesystemHeadroom(0); headroomErr != nil {
		entry.mu.Unlock()
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionPush,
			"result", "rejected",
			"reason", "mirror_budget_exceeded",
		)
		replySSHRequest(req.Request, true)
		writeChannelStderr(req.Channel, mirrorBudgetUserMessage(headroomErr)+"\n")
		_ = req.Channel.CloseWrite()
		sendExitStatus(req.Channel, 1)
		return
	}
	maxPackSize := h.limits.EffectiveMaxPackSize()

	var hideArgs []string
	var admittedRefs *admittedReceiveRefs
	if !h.hasRepoRead(ctx, req.SessionID, parsed.Owner, parsed.Repo, auth.RepoID) {
		extraRefs := h.unhiddenGrantedBranchRefsLocked(ctx, req.SessionID, parsed.Owner, parsed.Repo, auth.RepoID, mp, head, auth.BranchPrefix)
		hideArgs = receiveHideRefsArgs(head, auth.BranchPrefix, extraRefs...)
		admittedRefs = newAdmittedReceiveRefs(head, auth.BranchPrefix, extraRefs)
	}

	var (
		hookCalled  bool
		hookForced  bool
		hookUpdates []RefUpdate
		hookOutcome string
		hookReason  string
	)
	sockPath, token, cleanupHook, err := h.startHookServer(ctx, mp, func(hctx context.Context, hreq hookRequest) hookResponse {
		updates, outcome, reason, forced, resp := h.validateAndPushUpstreamLocked(hctx, req.SessionID, auth.BranchPrefix, parsed.Owner, parsed.Repo, mp, head, auth.RepoID, admittedRefs, hreq)
		hookCalled = true
		hookForced = forced
		hookUpdates = updates
		hookOutcome = outcome
		hookReason = reason
		return resp
	})
	if err != nil {
		entry.mu.Unlock()
		h.logWarn(req.Client, "git_op",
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

	if err := h.markMirrorDirtyLocked(auth.RepoID, entry); err != nil {
		cleanupHook()
		entry.mu.Unlock()
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionPush,
			"result", "error",
			"reason", "dirty_marker_failed",
		)
		writeChannelStderr(req.Channel, "gateway: failed to prepare repository mirror\n")
		replySSHRequest(req.Request, false)
		return
	}

	replySSHRequest(req.Request, true)

	args := append(h.baseGitArgs(true),
		"-c", fmt.Sprintf("receive.maxInputSize=%d", maxPackSize),
	)
	args = append(args, hideArgs...)
	args = append(args, "receive-pack", mp)
	extraEnv := []string{
		envGitHelper + "=" + helperPreReceive,
		envHookSock + "=" + sockPath,
		envHookToken + "=" + token,
	}
	if req.GitProtocol != "" {
		extraEnv = append(extraEnv, "GIT_PROTOCOL="+req.GitProtocol)
	}
	limits := pushInputLimits{
		maxHeaderBytes: maxPreReceiveBytes,
		maxPackBytes:   maxPackSize,
	}
	exitCode, budgetRejected := h.runGitOverChannel(ctx, req.Channel, args, extraEnv, limits, func(code int) {
		// Once receive-pack has exited and the hook server is done, finish
		// post-push cleanup before clearing `.needs-prune` and releasing the
		// exclusive lock. Force-pushes lose reachability on existing refs and run
		// full `git gc --prune=now` so replaced objects are scrubbed before any
		// reader is admitted (also run when pack or loose-object accumulation hits
		// the periodic GC threshold). Routine non-forced pushes run cheap
		// `git prune --expire=now` for quarantine and loose artifacts; any
		// unreferenced extra objects embedded inside an accepted push packfile
		// are reclaimed lazily by periodic or post-refresh GC.
		cleanupHook()
		if hookOutcome == "ok" && code == 0 {
			entry.overBudgetGCed = false
			entry.overBudgetGCBytes = 0
		}
		var pruneErr error
		if hookForced || ((hookCalled || code != 0) && h.mirrorNeedsFullGCLocked(mp)) {
			gcCtx, cancelGC := context.WithTimeout(h.baseCtx, h.gcTimeout)
			pruneErr = h.fullGCMirrorLocked(gcCtx, mp)
			cancelGC()
		} else if hookCalled || code != 0 {
			pruneCtx, cancelPrune := context.WithTimeout(h.baseCtx, h.pruneTimeout)
			pruneErr = h.pruneLooseObjectsLocked(pruneCtx, mp)
			cancelPrune()
		} else {
			pruneErr = h.cleanupMirrorTempStateLocked(mp)
		}
		if pruneErr != nil {
			h.log.Warn("git_mirror_prune_failed",
				"repo", repoSlug,
				"repo_id", auth.RepoID,
				"error", pruneErr.Error(),
			)
		} else if clearErr := h.clearMirrorDirtyLocked(auth.RepoID, entry); clearErr != nil {
			h.log.Warn("git_mirror_prune_failed",
				"repo", repoSlug,
				"repo_id", auth.RepoID,
				"error", clearErr.Error(),
			)
		}
		entry.mu.Unlock()
	})

	result := hookOutcome
	reason := hookReason
	if !hookCalled {
		if budgetRejected {
			result = "rejected"
			reason = "mirror_budget_exceeded"
		} else if exitCode == 0 {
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
		h.logInfo(req.Client, "git_op", fields...)
	} else {
		h.logWarn(req.Client, "git_op", fields...)
	}
}

type pushInputLimits struct {
	maxHeaderBytes int64
	maxPackBytes   int64
}

// maxPktLineLen is the longest pkt-line git accepts: git rejects a packet whose
// payload reaches LARGE_PACKET_MAX (65520 bytes), so with the 4-byte length
// prefix the longest valid packet is 65523 bytes.
const maxPktLineLen = 65523

func parsePktLineLen(b []byte) (int, bool) {
	if len(b) != 4 {
		return 0, false
	}
	n := 0
	for _, c := range b {
		n <<= 4
		switch {
		case '0' <= c && c <= '9':
			n |= int(c - '0')
		case 'a' <= c && c <= 'f':
			n |= int(c-'a') + 10
		case 'A' <= c && c <= 'F':
			n |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return n, true
}

func addSaturatingInt64(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// copyLimitedReceivePackInput streams git-receive-pack client input from src to
// dst while enforcing limits.maxHeaderBytes on the pkt-line command section and
// limits.maxPackBytes on the pack stream following it. Because the mirror runs
// with receive.advertisePushOptions=false, git-receive-pack reads the pack
// immediately after the first flush (0000), delim (0001), or response-end
// (0002) packet, so no push-options section is parsed. Malformed pkt-line
// framing falls back to streaming the remaining input under the combined
// maxHeaderBytes + maxPackBytes bound so git can report its protocol error
// within the outer ceiling. It returns true when any phase exceeds its limit.
func copyLimitedReceivePackInput(dst io.Writer, src io.Reader, limits pushInputLimits) (budgetExceeded bool) {
	totalLimit := addSaturatingInt64(limits.maxHeaderBytes, limits.maxPackBytes)
	br := bufio.NewReader(src)
	buf := make([]byte, 32<<10)
	var headerBytes int64

	copyBounded := func(limit int64) bool {
		if limit < 0 {
			return true
		}
		var copied int64
		for {
			n, err := br.Read(buf)
			if n > 0 {
				if int64(n) > limit-copied {
					return true
				}
				copied += int64(n)
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return false
				}
			}
			if err != nil {
				return false
			}
		}
	}

	var lenBuf [4]byte
	for {
		n, err := io.ReadFull(br, lenBuf[:])
		if n > 0 && int64(n) > limits.maxHeaderBytes-headerBytes {
			return true
		}
		if err != nil {
			if n > 0 {
				_, _ = dst.Write(lenBuf[:n])
			}
			return false
		}

		pktLen, ok := parsePktLineLen(lenBuf[:])
		if !ok || pktLen == 3 || pktLen > maxPktLineLen {
			if _, werr := dst.Write(lenBuf[:]); werr != nil {
				return false
			}
			headerBytes += 4
			return copyBounded(totalLimit - headerBytes)
		}

		if pktLen >= 4 && int64(pktLen) > limits.maxHeaderBytes-headerBytes {
			return true
		}

		if _, werr := dst.Write(lenBuf[:]); werr != nil {
			return false
		}
		headerBytes += 4

		// git-receive-pack treats flush (0000), delim (0001), and response-end
		// (0002) packets identically as end-of-commands.
		if pktLen <= 2 {
			break
		}

		rem := int64(pktLen - 4)
		for rem > 0 {
			chunk := buf
			if rem < int64(len(chunk)) {
				chunk = buf[:rem]
			}
			pn, perr := br.Read(chunk)
			if pn > 0 {
				if _, werr := dst.Write(chunk[:pn]); werr != nil {
					return false
				}
				headerBytes += int64(pn)
				rem -= int64(pn)
			}
			if perr != nil {
				return false
			}
		}
	}

	return copyBounded(limits.maxPackBytes)
}

func (h *Handler) runGitOverChannel(
	ctx context.Context,
	ch ssh.Channel,
	args, extraEnv []string,
	limits pushInputLimits,
	onExit func(exitCode int),
) (exitCode int, budgetRejected bool) {
	cmdCtx, cancelCmd := context.WithCancel(ctx)
	defer cancelCmd()

	// Own the output pipes so proc.Wait can reap git independently of the
	// SSH writers without closing their readers and truncating output.
	cmd := exec.Command(h.gitBin, args...)
	cmd.Env = h.cleanGitEnv(extraEnv...)
	finishProcess := func(code int) {
		if onExit != nil {
			onExit(code)
		}
	}
	fail := func(message string, code int) (int, bool) {
		finishProcess(code)
		writeChannelStderr(ch, message)
		_ = ch.CloseWrite()
		sendExitStatus(ch, uint32(code))
		return code, false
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

	proc, err := startGitProcess(cmdCtx, cmd, h.lockFile())
	if err != nil {
		return fail("gateway: failed to start git\n", 127)
	}
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()

	var (
		stdinWG       sync.WaitGroup
		stdinOverMu   sync.Mutex
		stdinOverflow bool
	)
	stdinWG.Add(1)
	go func() {
		defer stdinWG.Done()
		defer stdinPipe.Close()
		if limits.maxPackBytes <= 0 {
			_, _ = io.Copy(stdinPipe, ch)
			return
		}
		if copyLimitedReceivePackInput(stdinPipe, ch, limits) {
			stdinOverMu.Lock()
			stdinOverflow = true
			stdinOverMu.Unlock()
			_ = stdinPipe.Close()
			cancelCmd()
		}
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

	waitErr := proc.Wait()
	exitCode = 0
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
	stdinOverMu.Lock()
	stdinExceeded := stdinOverflow
	stdinOverMu.Unlock()
	if stdinExceeded && exitCode == 0 {
		exitCode = 1
	}
	finishProcess(exitCode)
	outWG.Wait()

	if limits.maxPackBytes > 0 {
		budgetRejected = stdinExceeded
		if budgetRejected {
			writeChannelStderr(ch, "gateway: push exceeds git mirror disk budget; raise limits.max_pack_size, limits.mirror_repo_disk, or limits.mirror_disk\n")
		}
	}

	_ = ch.CloseWrite()
	sendExitStatus(ch, uint32(exitCode))
	_ = ch.Close()
	stdinWG.Wait()
	return exitCode, budgetRejected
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
