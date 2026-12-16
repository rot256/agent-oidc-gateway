package gitgw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

const (
	defaultDialTimeout     = 15 * time.Second
	defaultRecheckInterval = 60 * time.Second
)

// Authorizer is the narrow subset of credservice.Service needed by gitgw.
type Authorizer interface {
	AuthorizeGitPush(ctx context.Context, sessionID, owner, repo string, refs ...grants.Target) (*credservice.AuthorizationResult, error)
	SessionLive(sessionID string) (done <-chan struct{}, ok bool)
	AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error)
}

// Config configures the stateless git-over-SSH relay handler.
type Config struct {
	// SSHKeyPEM is the owner's SSH private key PEM for upstream GitHub. Required.
	SSHKeyPEM string
	// UpstreamAddr defaults to github.com:22; overridable for tests.
	UpstreamAddr string
	// UpstreamUser defaults to "git"; overridable for tests.
	UpstreamUser string
	// HostKeys defaults to GitHub's published SSH host keys; overridable for tests.
	HostKeys []string
	// LiveConfig supplies the immutable GitHub settings for each newly authorized operation.
	LiveConfig func() *githubpolicy.GitHubConfig

	Now             func() time.Time
	DialTimeout     time.Duration
	RecheckInterval time.Duration
}

// Handler implements sshgw.GitHandler as a stateless SSH relay to GitHub.
type Handler struct {
	auth                Authorizer
	liveConfig          func() *githubpolicy.GitHubConfig
	operationConfig     *githubpolicy.GitHubConfig
	log                 *auditlog.Logger
	now                 func() time.Time
	dialTimeout         time.Duration
	recheckInterval     time.Duration
	maxPushCommandBytes int

	// dialContext, when set by tests, replaces dialing the upstream.
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// beforeCancelOp, when set by tests, runs inside endOp after closeAgent
	// and before cancelOp, receiving the channel closed once handlePush or
	// handleFetch returns so tests can deterministically exercise the window
	// where the agent connection is closed while opCtx is still active.
	beforeCancelOp func(opDone <-chan struct{})

	ownerSigner  ssh.Signer
	upstreamAddr string
	upstreamUser string
	hostKeys     []ssh.PublicKey
	hostKeyAlgos []string

	baseCtx    context.Context
	cancelBase context.CancelFunc

	*handlerState
}

// handlerState is shared by all operations, including across config reloads.
type handlerState struct {
	closeOnce sync.Once
	// opMu orders HandleExec's wg.Add against Close's wg.Wait: once
	// closing is set no new operation may start.
	opMu    sync.Mutex
	closing bool
	wg      sync.WaitGroup
}

// New constructs a stateless git-over-SSH relay handler using in-memory
// upstream SSH authentication.
func New(cfg Config, auth Authorizer, log *auditlog.Logger) (*Handler, error) {
	if auth == nil {
		return nil, errors.New("gitgw: authorizer is required")
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	ownerSigner, hostKeys, hostKeyAlgos, upstreamAddr, err := parseUpstream(cfg.SSHKeyPEM, cfg.UpstreamAddr, cfg.HostKeys)
	if err != nil {
		return nil, err
	}

	upstreamUser := strings.TrimSpace(cfg.UpstreamUser)
	if upstreamUser == "" {
		upstreamUser = DefaultUpstreamUser
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	recheckInterval := cfg.RecheckInterval
	if recheckInterval <= 0 {
		recheckInterval = defaultRecheckInterval
	}

	// Live operations obtain the current upstream identity on demand.
	if cfg.LiveConfig != nil {
		ownerSigner, hostKeys, hostKeyAlgos = nil, nil, nil
	}

	baseCtx, cancel := context.WithCancel(context.Background())

	return &Handler{
		auth:            auth,
		liveConfig:      cfg.LiveConfig,
		log:             log,
		now:             nowFn,
		dialTimeout:     dialTimeout,
		recheckInterval: recheckInterval,
		ownerSigner:     ownerSigner,
		upstreamAddr:    upstreamAddr,
		upstreamUser:    upstreamUser,
		hostKeys:        hostKeys,
		hostKeyAlgos:    hostKeyAlgos,
		baseCtx:         baseCtx,
		cancelBase:      cancel,
		handlerState:    &handlerState{},
	}, nil
}

// ValidateUpstream checks the Git SSH credentials and trust configuration
// before a replacement config is published.
func ValidateUpstream(cfg githubpolicy.GitHubConfig) error {
	_, _, _, _, err := parseUpstream(cfg.SSHKey.Reveal(), cfg.SSHUpstreamAddr, cfg.HostKeys)
	return err
}

func parseUpstream(key, addr string, pins []string) (ssh.Signer, []ssh.PublicKey, []string, string, error) {
	if strings.TrimSpace(key) == "" {
		return nil, nil, nil, "", errors.New("gitgw: upstream SSH private key is required")
	}
	// Parse the upstream SSH private key in memory; never log the key or error text that might contain it.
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
	op := *h
	cfg := h.liveConfig()
	if cfg == nil {
		return nil, errors.New("gitgw: live configuration unavailable")
	}
	op.operationConfig = cfg
	var err error
	op.ownerSigner, op.hostKeys, op.hostKeyAlgos, op.upstreamAddr, err = parseUpstream(cfg.SSHKey.Reveal(), cfg.SSHUpstreamAddr, cfg.HostKeys)
	return &op, err
}

// A new grant may appear while an old operation is being rechecked.
// Keep that grant from authorizing use of the operation's retired upstream credentials.
func (h *Handler) configStillCurrent() bool {
	if h.liveConfig == nil {
		return true
	}
	old, current := h.operationConfig, h.liveConfig()
	if old == nil || current == nil || !old.Token.Equal(current.Token) ||
		!old.SSHKey.Equal(current.SSHKey) || old.SSHUpstreamAddr != current.SSHUpstreamAddr ||
		!slices.Equal(old.HostKeys, current.HostKeys) {
		return false
	}
	return true
}

// Close cancels in-flight git operations and waits for them to finish.
func (h *Handler) Close() error {
	h.closeOnce.Do(func() {
		h.opMu.Lock()
		h.closing = true
		h.opMu.Unlock()
		h.cancelBase()
		h.wg.Wait()
	})
	return nil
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

// agentCloser returns a function that closes the agent's connection (or,
// without one, its channel). It captures both when called, so the function
// can run from a cancellation callback while the caller goes on changing
// its copy of req (such as req.Client).
func agentCloser(req sshgw.GitExecRequest) func() {
	transport, channel := req.Transport, req.Channel
	return func() {
		if transport != nil {
			_ = transport.Close()
		} else {
			_ = channel.Close()
		}
	}
}

// failExec accepts the SSH exec request, writes a specific error line to the
// client's stderr, half-closes stdout/stderr, and exits with status 1 so both
// OpenSSH and gw reliably display the refusal reason.
func failExec(req sshgw.GitExecRequest, msg string) {
	replySSHRequest(req.Request, true)
	writeChannelStderr(req.Channel, msg)
	_ = req.Channel.CloseWrite()
	_, _ = sshwire.SendExitStatus(req.Channel, sshwire.ExitError)
}

// authorityEnded reports whether the grant the operation was admitted
// under, or its session, has ended. A refusal on such an operation is not
// sent: the agent's connection is dropped instead, as when the grant or
// session ends while the operation runs, whether or not the watcher has
// acted yet.
func (h *Handler) authorityEnded(sessionID string, auth *credservice.AuthorizationResult) bool {
	select {
	case <-auth.Done:
		return true
	default:
	}
	_, live := h.auth.SessionLive(sessionID)
	return !live
}

// failOp refuses an admitted operation with msg, or drops the agent's
// connection if its grant or session has ended.
func (h *Handler) failOp(req sshgw.GitExecRequest, auth *credservice.AuthorizationResult, msg string) {
	if h.authorityEnded(req.SessionID, auth) {
		agentCloser(req)()
		return
	}
	failExec(req, msg)
}

// HandleExec implements sshgw.GitHandler.
func (h *Handler) HandleExec(ctx context.Context, req sshgw.GitExecRequest) {
	req.Client = h.resolveClient(req)
	if !h.beginOp() {
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"result", "rejected",
			"reason", auditlog.DenialShuttingDown,
		)
		failExec(req, "Baxter: shutting down\n")
		_ = req.Channel.Close()
		return
	}
	defer h.wg.Done()
	// Do not impose a wall-clock operation timeout on relayed clones, fetches,
	// or pushes; GitHub's own limits apply, while opCtx cancels immediately on
	// agent disconnect (ctx), grant/session revocation, or Baxter shutdown.
	// The operation holds every grant it is authorized under until it ends.
	opCtx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	opCtx, cancelOp := context.WithCancel(opCtx)
	defer cancelOp()
	// endOp ends the operation from Baxter's side (grant or session
	// ended, Baxter shutting down): it drops the agent's connection first,
	// then cancels the operation, which closes the upstream. Cancelling first
	// lets the relay end the agent's session with an exit status over a
	// connection that is still open, which an SSH client takes for the
	// command ending instead of the connection being dropped.
	var agentDropped atomic.Bool
	rawCloseAgent := agentCloser(req)
	closeAgent := func() {
		agentDropped.Store(true)
		rawCloseAgent()
	}
	watchDone := make(chan struct{})
	var closeWatchDone sync.Once
	finishWatch := func() { closeWatchDone.Do(func() { close(watchDone) }) }
	defer finishWatch()
	beforeCancelOp := h.beforeCancelOp
	endOp := func() {
		closeAgent()
		if beforeCancelOp != nil {
			beforeCancelOp(watchDone)
		}
		cancelOp()
	}
	stopBase := context.AfterFunc(h.baseCtx, endOp)
	defer stopBase()

	// Closing an SSH channel performs protocol I/O and does not reliably
	// unblock a writer waiting for the peer's receive window. Close the
	// underlying connection when the operation is canceled.
	stopTransport := context.AfterFunc(opCtx, closeAgent)
	defer stopTransport()

	// Close the channel before wg.Done, so Close returning implies every
	// operation's channel is closed.
	defer req.Channel.Close()

	parsed, err := ParseExecCommand(req.Command)
	if errors.Is(err, ErrLFSUnsupported) {
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"result", "rejected",
			"reason", auditlog.DenialLFSUnsupported,
		)
		failExec(req, "Baxter: Git LFS is not supported; git fetch and push work, LFS objects do not\n")
		return
	}
	if err != nil {
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"result", "rejected",
			"reason", auditlog.DenialInvalidCommand,
		)
		failExec(req, "Baxter: invalid git command\n")
		return
	}

	if req.GitProtocol != "" && !ValidGitProtocol(req.GitProtocol) {
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"direction", parsed.Direction,
			"result", "rejected",
			"reason", auditlog.DenialInvalidGitProtocol,
		)
		failExec(req, "Baxter: invalid GIT_PROTOCOL\n")
		return
	}

	perm := githubpolicy.PermContentsRead
	if parsed.Direction == DirectionPush {
		perm = githubpolicy.PermContentsWrite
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
			"direction", parsed.Direction,
			"result", "denied",
			"reason", auditlog.DenialSessionNotLive,
		)
		// Not admitted yet: refuse with the reason, like every other
		// admission refusal. Once admitted, a session or grant that ends
		// drops the connection instead.
		failExec(req, "Baxter: session ended\n")
		return
	}

	authRes, err := h.authorizeExec(opCtx, req.SessionID, pair)
	if authRes != nil && authRes.Client != "" {
		req.Client = authRes.Client
	}
	if err != nil || authRes.RepoID <= 0 {
		var reason auditlog.DenialCode
		var message string
		var missing *credservice.MissingGrantError
		cause, repoFailed := credservice.RepositoryCauseOf(err)
		if err == nil {
			// Authorized without a repository ID: not confirmed.
			cause, repoFailed = credservice.RepositoryLookupFailed, true
		}
		switch {
		case repoFailed:
			reason, message = repoFailure(err, cause, parsed.Owner, parsed.Repo, true)
		case errors.As(err, &missing):
			hintPair, advice := pair, credservice.PairAdvice{}
			if missing.Pair.Permission != "" {
				hintPair, advice = missing.Pair, missing.AdviceFor(0)
			}
			hintPair, advice = credservice.WithRepoSpelling(hintPair, advice, parsed.Owner, parsed.Repo)
			reason = auditlog.DenialAccessDenied
			message = credservice.MissingGrantMessage(hintPair, advice)
		default:
			reason, message = authFailure(err)
		}
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"direction", parsed.Direction,
			"result", "denied",
			"reason", reason,
		)
		failExec(req, message+"\n")
		return
	}
	// Take a config snapshot after authorization. Reload revokes the grant
	// if any GitHub settings changed, including during snapshot selection.
	op, err := h.forOperation()
	if err != nil {
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", authRes.GrantID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "denied",
			"reason", auditlog.DenialConfigChanged,
		)
		failExec(req, "Baxter: Git configuration changed; retry\n")
		return
	}

	// Cancel the running git operation immediately if the grant or session ends.
	select {
	case <-authRes.Done:
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", authRes.GrantID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "denied",
			"reason", auditlog.DenialGrantEnded,
		)
		// Admitted, and the grant has already ended: drop the
		// connection, as the watcher would.
		closeAgent()
		return
	default:
	}
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		h.watchAuthorization(opCtx, watchDone, endOp, req.SessionID, pair, authRes, sessDone)
	}()
	defer func() {
		finishWatch()
		watchWG.Wait()
	}()

	switch parsed.Direction {
	case DirectionFetch:
		op.handleFetch(opCtx, req, parsed, authRes, &agentDropped)
	case DirectionPush:
		op.handlePush(opCtx, req, parsed, authRes, closeAgent, &agentDropped)
	}
}

func (h *Handler) authorizeExec(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	if pair.Permission == githubpolicy.PermContentsWrite {
		return h.auth.AuthorizeGitPush(ctx, sessionID, pair.Target.Owner, pair.Target.Repo)
	}
	// Upload-pack serves the whole repository, so fetch requires contents read
	// (also satisfied by any contents write grant on the repo).
	return h.auth.AuthorizeSession(ctx, sessionID, pair)
}

func (h *Handler) watchAuthorization(
	ctx context.Context,
	done <-chan struct{},
	endOp func(),
	sessionID string,
	pair grants.Pair,
	initial *credservice.AuthorizationResult,
	sessDone <-chan struct{},
) {
	current := initial
	ticker := time.NewTicker(h.recheckInterval)
	defer ticker.Stop()
	follow := func(next *credservice.AuthorizationResult) {
		current = next
	}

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
			endOp()
			return
		case <-current.Done:
			stopExpiry()
			endOp()
			return
		case <-expC:
			checkCtx, cancelCheck := context.WithTimeout(ctx, h.dialTimeout)
			next, err := h.authorizeExec(credservice.WithoutGrantActivity(checkCtx), sessionID, pair)
			cancelCheck()
			if err != nil || next.RepoID != initial.RepoID {
				endOp()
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
			follow(next)
		case <-ticker.C:
			stopExpiry()
			checkCtx, cancelCheck := context.WithTimeout(ctx, h.dialTimeout)
			next, err := h.authorizeExec(credservice.WithoutGrantActivity(checkCtx), sessionID, pair)
			cancelCheck()
			if err != nil || next.RepoID != initial.RepoID {
				endOp()
				return
			}
			follow(next)
		}
	}
}

func (h *Handler) verifyRepoIdentity(ctx context.Context, req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult) bool {
	if !h.configStillCurrent() {
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", parsed.RepoSlug(),
			"direction", parsed.Direction,
			"result", "denied",
			"reason", auditlog.DenialConfigChanged,
		)
		h.failOp(req, auth, "Baxter: Git configuration changed; retry\n")
		return false
	}
	perm := githubpolicy.PermContentsRead
	if parsed.Direction == DirectionPush {
		perm = githubpolicy.PermContentsWrite
	}
	pair := grants.Pair{Permission: perm, Target: grants.Target{
		Kind: grants.TargetRepo, Owner: strings.ToLower(parsed.Owner), Repo: strings.ToLower(parsed.Repo),
	}}
	current, err := h.authorizeExec(ctx, req.SessionID, pair)
	if err == nil && current.RepoID == auth.RepoID {
		return true
	}
	var reason auditlog.DenialCode
	var message string
	var missing *credservice.MissingGrantError
	cause, repoFailed := credservice.RepositoryCauseOf(err)
	switch {
	case err == nil:
		// Access still holds, but the name now resolves to another
		// repository ID: no grant pins the old one.
		reason, message = repoChangedDuringOp(parsed.Owner, parsed.Repo)
	case repoFailed:
		reason, message = repoFailure(err, cause, parsed.Owner, parsed.Repo, true)
	case errors.As(err, &missing):
		hintPair, advice := pair, credservice.PairAdvice{}
		if missing.Pair.Permission != "" {
			hintPair, advice = missing.Pair, missing.AdviceFor(0)
		}
		hintPair, advice = credservice.WithRepoSpelling(hintPair, advice, parsed.Owner, parsed.Repo)
		reason, message = auditlog.DenialAccessDenied, credservice.MissingGrantMessage(hintPair, advice)
	default:
		reason, message = authFailure(err)
	}
	h.logWarn(req.Client, "git_op",
		"session", req.SessionID,
		"grant", auth.GrantID,
		"direction", parsed.Direction,
		"result", "denied",
		"reason", reason,
	)
	h.failOp(req, auth, message+"\n")
	return false
}

func (h *Handler) handleUpstreamConnectFailure(req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult, err error) {
	connectErr := sshgw.AsUpstreamConnectError(err)
	h.logWarn(req.Client, "git_op", append([]any{
		"session", req.SessionID,
		"grant", auth.GrantID,
		"repo", parsed.RepoSlug(),
		"direction", parsed.Direction,
		"result", "upstream_error",
		"reason", auditlog.DenialUpstreamConnectFailed,
	}, connectErr.LogFields()...)...)
	h.failOp(req, auth, githubConnectMessage(connectErr)+"\n")
}

func (h *Handler) handleFetch(ctx context.Context, req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult, agentDropped *atomic.Bool) {
	repoSlug := parsed.RepoSlug()
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		return
	}

	up, err := h.openUpstreamExec(ctx, parsed.UpstreamExecCommand(), req.GitProtocol)
	if err != nil {
		h.handleUpstreamConnectFailure(req, parsed, auth, err)
		return
	}
	defer up.Close()

	replySSHRequest(req.Request, true)

	stdin := sshgw.StartUpstreamInput(up.ch, req.Channel, nil, req.ConnectionWorkers)
	// Stop forwarding, then close the dedicated upstream on return to
	// release a write waiting for window. Agent reads end with its channel.
	defer stdin.Stop()

	completion := up.WaitExit(ctx, relayUpstreamOutput(up, req.Channel, req.Channel.Stderr()))

	result := "ok"
	if completion.status != 0 {
		result = "error"
	}
	h.logInfo(req.Client, "git_op",
		"session", req.SessionID,
		"grant", auth.GrantID,
		"repo", repoSlug,
		"direction", DirectionFetch,
		"result", result,
		"exit_status", int(completion.status),
	)
	h.finishRelay(ctx, agentDropped, req, parsed, auth.GrantID, completion)
}

func (h *Handler) pushCommandLimit() int {
	if h.maxPushCommandBytes > 0 {
		return h.maxPushCommandBytes
	}
	return pushCommandByteLimit
}

func (h *Handler) handlePush(ctx context.Context, req sshgw.GitExecRequest, parsed ParsedCommand, auth *credservice.AuthorizationResult, closeAgent func(), agentDropped *atomic.Bool) {
	repoSlug := parsed.RepoSlug()
	if !h.verifyRepoIdentity(ctx, req, parsed, auth) {
		return
	}

	up, err := h.openUpstreamExec(ctx, parsed.UpstreamExecCommand(), req.GitProtocol)
	if err != nil {
		h.handleUpstreamConnectFailure(req, parsed, auth, err)
		return
	}
	defer up.Close()

	replySSHRequest(req.Request, true)

	stderrRelay := startAsyncRelay(req.Channel.Stderr(), up.errOut, nil, up.Abort)

	sawFlush, advErr := relayAdvertisement(req.Channel, up.out)
	if !sawFlush {
		if advErr != nil {
			// Writing the advertisement to the agent failed (or reading
			// it did): nobody will send receive-pack its commands, so it
			// would wait for them while the relay waits for its stderr.
			// End the upstream before waiting on either reader.
			up.Abort()
		}
		<-stderrRelay.readDone
		completion := up.WaitExit(ctx, advErr == nil && stderrRelay.readClean.Load())
		result := "ok"
		if completion.status != 0 {
			result = "error"
		}
		h.logWarn(req.Client, "git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionPush,
			"result", result,
			"exit_status", int(completion.status),
		)
		completion = deliveredResult(completion, stderrRelay)
		h.finishRelay(ctx, agentDropped, req, parsed, auth.GrantID, completion)
		return
	}

	parsedPush, parseErr := parsePushCommandsWithLimit(req.Channel, h.pushCommandLimit())

	dropAgent := func() {
		if !agentDropped.Load() {
			closeAgent()
		}
	}
	refusePush := func(verifiedRepo, outcome string, reason auditlog.DenialCode, refCount int, caps pushCapabilities, decisions []pushRefDecision, fallbackMsg string, drainStdin bool) {
		// The grant the operation was admitted under, or the session,
		// ended: drop the agent's connection before tearing down the
		// upstream, so neither the refusal nor an exit status reaches it.
		if h.authorityEnded(req.SessionID, auth) {
			dropAgent()
		}
		useReportStatus := len(decisions) > 0 && caps.supportsReportStatus()
		exitCode := sshwire.ExitError
		if useReportStatus {
			exitCode = sshwire.ExitOK
		}

		// Outcome and exit status are already decided; emit the audit entries
		// before upstream teardown, waiting on stderr copy, replying, or
		// draining the agent's stream so no client behaviour can delay refusal
		// logging.
		h.logPushAudit(pushAuditEntry{
			Client:     req.Client,
			SessionID:  req.SessionID,
			GrantID:    auth.GrantID,
			Repo:       verifiedRepo,
			RefCount:   refCount,
			Decisions:  decisions,
			Result:     outcome,
			Reason:     reason,
			ExitStatus: int(exitCode),
			Warn:       true,
		})

		// End upstream receive-pack cleanly with zero updates before replying to the agent.
		_, _ = io.WriteString(up.ch, "0000")
		_ = up.ch.CloseWrite()
		up.Abort()
		up.Close()
		<-stderrRelay.readDone
		<-stderrRelay.deliverDone
		if agentDropped.Load() {
			return
		}

		var drainDone chan struct{}
		if drainStdin {
			// Drain any pack bytes the agent sends until its EOF or operation
			// cancellation (disconnect, revocation, or Baxter shutdown) so git
			// finishes pack-objects and reads our report-status cleanly instead of
			// hitting SIGPIPE.
			drainDone = make(chan struct{})
			go func() {
				defer close(drainDone)
				_, _ = io.Copy(io.Discard, req.Channel)
			}()
		}

		var writeErr error
		if useReportStatus {
			writeErr = writeReportStatus(req.Channel, caps, decisions)
		} else {
			writeErr = writeRelayBytes(req.Channel.Stderr(), []byte(fallbackMsg+"\n"))
		}
		if writeErr != nil || !stderrRelay.delivered.Load() {
			exitCode = sshwire.ExitTransportError
			if ctx.Err() == nil && !agentDropped.Load() {
				h.reportRelayFailure(req, DirectionPush, verifiedRepo, auth.GrantID, failedRelay(sshgw.RelayFailureOutputIncomplete))
			}
		}
		_ = req.Channel.CloseWrite()
		_, _ = sshwire.SendExitStatus(req.Channel, exitCode)

		if drainDone != nil {
			select {
			case <-drainDone:
			case <-ctx.Done():
			}
		}
		_ = req.Channel.Close()
		if drainDone != nil {
			<-drainDone
		}
	}

	if parseErr != nil {
		reason, msg := classifyPushParseError(parseErr)
		refusePush(repoSlug, "rejected", reason, 0, pushCapabilities{}, nil, msg, !errors.Is(parseErr, ErrPushCommandListTooLarge))
		return
	}

	// Empty push (e.g. git push when already up to date, or client closed cleanly).
	if parsedPush.UpdateCount() == 0 {
		if len(parsedPush.RawBytes) > 0 {
			_, _ = up.ch.Write(parsedPush.RawBytes)
		}
		_ = up.ch.CloseWrite()

		stdoutRelay := startAsyncRelay(req.Channel, up.out, nil, up.Abort)
		<-stdoutRelay.readDone
		<-stderrRelay.readDone
		completion := up.WaitExit(ctx, stdoutRelay.readClean.Load() && stderrRelay.readClean.Load())

		result := "ok"
		if completion.status != 0 {
			result = "error"
		}
		h.logInfo(req.Client, "git_op",
			"session", req.SessionID,
			"grant", auth.GrantID,
			"repo", repoSlug,
			"direction", DirectionPush,
			"result", result,
			"exit_status", int(completion.status),
		)

		completion = deliveredResult(completion, stdoutRelay, stderrRelay)
		h.finishRelay(ctx, agentDropped, req, parsed, auth.GrantID, completion)
		return
	}

	// 1. Stream-level policy checks (ref namespaces and valid ref names).
	targets, decisions, firstReason, allAllowed := evaluatePushCommandList(parsedPush)
	if !allAllowed {
		refusePush(repoSlug, "rejected", firstReason, parsedPush.UpdateCount(), parsedPush.Caps, decisions, firstDeniedMessage(decisions), true)
		return
	}

	// 2. Re-check session liveness, per-ref grants, repository identity, and
	// live configuration snapshot before forwarding anything to GitHub.
	if _, live := h.auth.SessionLive(req.SessionID); !live {
		msg := "Baxter: session ended"
		updates := parsedPush.Updates()
		refusePush("", "denied", auditlog.DenialSessionNotLive, len(updates), parsedPush.Caps, denyAllUpdates(updates, auditlog.DenialSessionNotLive, msg), msg, true)
		return
	}

	pushAuth, authErr := h.auth.AuthorizeGitPush(ctx, req.SessionID, parsed.Owner, parsed.Repo, targets...)
	targets = nil
	repoVerified := authErr == nil && pushAuth != nil && pushAuth.RepoID == auth.RepoID
	if !repoVerified || pushAuth.BranchPrefix != auth.BranchPrefix {
		updates := parsedPush.Updates()
		reason, authDecisions, msg := gitPushAuthFailure(authErr, parsed.Owner, parsed.Repo, repoVerified, updates)
		// A pre-connect verification is not enough when the final
		// authorization cannot confirm the same repository identity.
		verifiedRepo := ""
		if repoVerified {
			verifiedRepo = repoSlug
		}
		refusePush(verifiedRepo, "denied", reason, len(updates), parsedPush.Caps, authDecisions, msg, true)
		return
	}

	if !h.configStillCurrent() {
		msg := "Baxter: Git configuration changed; retry"
		updates := parsedPush.Updates()
		refusePush(repoSlug, "denied", auditlog.DenialConfigChanged, len(updates), parsedPush.Caps, denyAllUpdates(updates, auditlog.DenialConfigChanged, msg), msg, true)
		return
	}

	pushCtx, cancelPush := pushAuth.BindContext(ctx)
	defer cancelPush()
	if pushCtx.Err() != nil {
		// A grant backing a pushed ref ended after it was checked:
		// drop the agent's connection before refusePush aborts the
		// upstream, as when it ends later (below), so the refusal never
		// reaches the agent over a live connection as the push's result.
		dropAgent()
		msg := "Baxter: Git grant ended; retry"
		updates := parsedPush.Updates()
		refusePush(repoSlug, "denied", auditlog.DenialGrantEnded, len(updates), parsedPush.Caps, denyAllUpdates(updates, auditlog.DenialGrantEnded, msg), msg, true)
		return
	}

	// A grant backing one of the pushed refs ended: drop the agent's
	// connection before aborting the upstream, so the relay's exit status
	// for the aborted upstream never reaches the agent over a live
	// connection (as for the whole operation, see endOp).
	stopPushCancel := context.AfterFunc(pushCtx, func() {
		closeAgent()
		up.Abort()
	})
	defer stopPushCancel()

	// 3. Forward the exact command section (and push options) unchanged and
	// stream the remaining pack bytes straight through to GitHub.
	stdin := sshgw.StartUpstreamInput(up.ch, req.Channel, parsedPush.RawBytes, req.ConnectionWorkers)
	// Stop forwarding, then close the dedicated upstream on return to
	// release a write waiting for window. Agent reads end with its channel.
	defer stdin.Stop()

	var (
		statusParser *reportStatusParser
		statusTap    io.Writer
	)
	if parsedPush.Caps.supportsReportStatus() {
		statusParser = newReportStatusParser(parsedPush.Caps, parsedPush.UpdateCount())
		statusTap = statusParser
	}
	// Buffer up to asyncRelayMaxQueuedBytes of upstream stdout so small
	// report-status replies reach statusParser even if the agent stops reading;
	// once the buffer fills, backpressure pauses upstream reads and delays
	// readDone and the audit entry until the client reads again or the
	// operation is cancelled.
	stdoutRelay := startAsyncRelay(req.Channel, up.out, statusTap, up.Abort)

	<-stdoutRelay.readDone
	<-stderrRelay.readDone
	completion := up.WaitExit(pushCtx, stdoutRelay.readClean.Load() && stderrRelay.readClean.Load())

	var statusSummary *reportStatusSummary
	if statusParser != nil {
		s := statusParser.Summary()
		statusSummary = &s
	}
	outcome := classifyPushOutcomeCommands(pushCtx.Err() != nil && ctx.Err() == nil, uint32(completion.status), parsedPush, statusSummary)

	// Emit the audit entry as soon as the upstream outcome is known, before
	// waiting for the agent to drain stdout/stderr or close the channel.
	h.logPushAudit(pushAuditEntry{
		Client:           req.Client,
		SessionID:        req.SessionID,
		GrantID:          pushAuth.GrantID,
		Repo:             repoSlug,
		RefCount:         parsedPush.UpdateCount(),
		Result:           outcome.Result,
		Reason:           outcome.Reason,
		ExitStatus:       int(completion.status),
		Unpack:           outcome.Unpack,
		RefStatusOKCount: outcome.RefStatusOKCount,
		RefStatus:        outcome.RefStatus,
		Warn:             outcome.Result != "ok",
	})

	completion = deliveredResult(completion, stdoutRelay, stderrRelay)
	h.finishRelay(pushCtx, agentDropped, req, parsed, pushAuth.GrantID, completion)
}

// deliveredResult waits for all writers before deciding what status the
// agent can trust. The earlier push audit still records the upstream outcome.
func deliveredResult(res relayResult, relays ...*asyncRelay) relayResult {
	for _, r := range relays {
		<-r.deliverDone
		if !r.delivered.Load() {
			res = failedRelay(sshgw.RelayFailureOutputIncomplete)
		}
	}
	return res
}

func (h *Handler) finishRelay(ctx context.Context, agentDropped *atomic.Bool, req sshgw.GitExecRequest, parsed ParsedCommand, grantID string, res relayResult) {
	defer req.Channel.Close()
	if ctx.Err() != nil || (agentDropped != nil && agentDropped.Load()) || res.reason == sshgw.RelayFailureCancelled {
		return
	}
	if res.reason != "" {
		h.reportRelayFailure(req, parsed.Direction, parsed.RepoSlug(), grantID, res)
	}
	_ = req.Channel.CloseWrite()
	_, _ = sshwire.SendExitStatus(req.Channel, res.status)
}

// reportRelayFailure records what reached the agent separately from the
// upstream or policy outcome. A refused push can have no verified repo.
func (h *Handler) reportRelayFailure(req sshgw.GitExecRequest, direction, verifiedRepo, grantID string, res relayResult) {
	logID := newOpID()
	fields := []any{
		"session", req.SessionID,
		"grant", grantID,
		"direction", direction,
		"exit_status", int(res.status),
		"reason", string(res.reason),
		"log_id", logID,
	}
	if verifiedRepo != "" {
		fields = append(fields, "repo", verifiedRepo)
	}
	h.logWarn(req.Client, "git_relay_failed", fields...)
	writeChannelStderr(req.Channel, gitRelayFailureMessage(res.reason, logID))
}

func gitRelayFailureMessage(reason sshgw.RelayFailure, logID string) string {
	var what string
	switch reason {
	case sshgw.RelayFailureOutputIncomplete:
		what = "the Git response could not be relayed in full"
	case sshgw.RelayFailureWindowFailed:
		what = "the SSH connection failed while relaying GitHub's output"
	case sshgw.RelayFailureNoExitStatus:
		what = "GitHub did not report one exit status for the command"
	default:
		what = "Baxter could not confirm the command's result with GitHub"
	}
	return "Baxter: " + what + " (log " + logID + ")\n"
}

// asyncRelayMaxQueuedBytes caps the memory buffered between upstream reads and
// a slow or stalled client writer before applying backpressure to upstream.
// Small replies (such as report-status and hook banners) fit in the buffer,
// while larger output pauses upstream reads — delaying readDone and the audit
// entry — until the client reads again or the operation is cancelled.
const asyncRelayMaxQueuedBytes = 256 << 10

// asyncRelay decouples upstream reads from downstream writes up to
// asyncRelayMaxQueuedBytes, then applies backpressure to src when dst falls
// behind. When tap is non-nil, every chunk read from src is written to tap
// immediately on read.
//
// readClean reports the upstream side (src reached EOF), delivered the
// agent side (every byte read was written to dst): a relay whose agent
// write failed keeps reading src, discarding it, so the upstream's outcome
// can still be audited promptly, but it never counts as delivered. A
// failed write also calls onWriteFail, which stops the upstream.
type asyncRelay struct {
	readDone    chan struct{}
	deliverDone chan struct{}
	readClean   atomic.Bool
	delivered   atomic.Bool
}

func startAsyncRelay(dst io.Writer, src io.Reader, tap io.Writer, onWriteFail func()) *asyncRelay {
	return startAsyncRelayWithLimit(dst, src, tap, asyncRelayMaxQueuedBytes, onWriteFail)
}

func startAsyncRelayWithLimit(dst io.Writer, src io.Reader, tap io.Writer, maxQueued int, onWriteFail func()) *asyncRelay {
	if maxQueued <= 0 {
		maxQueued = asyncRelayMaxQueuedBytes
	}
	r := &asyncRelay{
		readDone:    make(chan struct{}),
		deliverDone: make(chan struct{}),
	}
	var (
		mu      sync.Mutex
		cond    = sync.NewCond(&mu)
		chunks  [][]byte
		queued  int
		srcDone bool
		dstErr  bool
	)

	go func() {
		defer close(r.deliverDone)
		for {
			mu.Lock()
			for len(chunks) == 0 && !srcDone {
				cond.Wait()
			}
			if len(chunks) == 0 && srcDone {
				mu.Unlock()
				r.delivered.Store(true)
				return
			}
			chunk := chunks[0]
			chunks[0] = nil
			chunks = chunks[1:]
			queued -= len(chunk)
			if len(chunks) == 0 {
				chunks = nil
			}
			cond.Broadcast()
			mu.Unlock()

			if _, err := dst.Write(chunk); err != nil {
				mu.Lock()
				dstErr = true
				chunks = nil
				queued = 0
				cond.Broadcast()
				mu.Unlock()
				if onWriteFail != nil {
					onWriteFail()
				}
				return
			}
		}
	}()

	go func() {
		defer close(r.readDone)
		defer func() {
			mu.Lock()
			srcDone = true
			cond.Broadcast()
			mu.Unlock()
		}()
		bufSize := 32 * 1024
		if maxQueued < bufSize {
			bufSize = maxQueued
		}
		buf := make([]byte, bufSize)
		for {
			mu.Lock()
			for queued >= maxQueued && !dstErr {
				cond.Wait()
			}
			readLim := len(buf)
			if !dstErr && maxQueued-queued < readLim {
				readLim = maxQueued - queued
			}
			mu.Unlock()

			n, err := src.Read(buf[:readLim])
			if n > 0 {
				if tap != nil {
					_, _ = tap.Write(buf[:n])
				}
				mu.Lock()
				if !dstErr {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					chunks = append(chunks, cp)
					queued += n
					cond.Broadcast()
				}
				mu.Unlock()
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					r.readClean.Store(true)
				}
				return
			}
		}
	}()

	return r
}

func relayAdvertisement(dst io.Writer, src io.Reader) (bool, error) {
	var lenBuf [4]byte
	buf := make([]byte, 32*1024)
	for {
		n, err := io.ReadFull(src, lenBuf[:])
		if n > 0 {
			if werr := writeRelayBytes(dst, lenBuf[:n]); werr != nil {
				return false, werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && n == 0 {
				return false, nil
			}
			return false, err
		}
		pktLen, ok := parsePktLineLen(lenBuf[:])
		if !ok || pktLen == 3 || pktLen > maxPktLineLen {
			_, cerr := io.CopyBuffer(dst, src, buf)
			return false, cerr
		}
		if pktLen == 0 {
			return true, nil
		}
		if pktLen <= 2 {
			continue
		}
		rem := pktLen - 4
		for rem > 0 {
			chunk := buf
			if rem < len(chunk) {
				chunk = buf[:rem]
			}
			pn, perr := src.Read(chunk)
			if pn > 0 {
				if werr := writeRelayBytes(dst, chunk[:pn]); werr != nil {
					return false, werr
				}
				rem -= pn
			}
			if perr != nil {
				return false, perr
			}
		}
	}
}

func writeRelayBytes(dst io.Writer, p []byte) error {
	n, err := dst.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

func classifyPushParseError(err error) (reason auditlog.DenialCode, msg string) {
	switch {
	case errors.Is(err, ErrPushCommandListTooLarge):
		return PushReasonCommandListTooLarge, "Baxter: " + err.Error()
	case errors.Is(err, ErrPushUnsupportedSection):
		return auditlog.DenialUnsupportedPushSection, "Baxter: " + err.Error()
	default:
		return auditlog.DenialMalformedRefUpdates, "Baxter: " + err.Error()
	}
}

func denyAllUpdates(updates []RefUpdate, reason auditlog.DenialCode, msg string) []pushRefDecision {
	out := make([]pushRefDecision, len(updates))
	for i, u := range updates {
		out[i] = pushRefDecision{
			Ref:     u.Ref,
			Allowed: false,
			Reason:  reason,
			Message: msg,
		}
	}
	return out
}

// authFailure maps an authorization error other than a missing grant or a
// repository identity mismatch to the reason logged and the message the
// agent sees. Only a missing grant names a pair to add.
func authFailure(err error) (auditlog.DenialCode, string) {
	var autoRL *credservice.AutoDecideRateLimitError
	switch {
	case errors.As(err, &autoRL):
		return auditlog.DenialLimitReached, "Baxter: " + autoRL.Error()
	case errors.Is(err, credservice.ErrStandingLimit):
		return auditlog.DenialLimitReached, "Baxter: standing access limit reached: every standing access record of this identity is in use; retry when one of its operations or bearers ends"
	case errors.Is(err, credservice.ErrActiveIdentityLimit):
		return auditlog.DenialLimitReached, "Baxter: this client has too many active identities; release unused access and retry"
	case errors.Is(err, credservice.ErrConfigChanged):
		return auditlog.DenialConfigChanged, "Baxter: Git configuration changed; retry"
	case errors.Is(err, credservice.ErrInvalidSession), errors.Is(err, credservice.ErrClosed):
		return auditlog.DenialSessionNotLive, "Baxter: session ended"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return auditlog.DenialInterrupted, "Baxter: access check interrupted; retry"
	case errors.Is(err, credservice.ErrAccessDenied):
		return auditlog.DenialAccessDenied, "Baxter: access denied"
	default:
		return auditlog.DenialAccessCheckFailed, "Baxter: could not check access; retry"
	}
}

// repoFailure is the log reason and the agent's message for a repository
// Baxter could not use. exec is set when the message ends the exec
// before git says anything: a repository GitHub does not show then gets
// GitHub's own words, so git prints exactly what it prints for GitHub
// itself. Inside a push, where the message is a per-ref "ng" reason, it
// is Baxter's.
func repoFailure(err error, cause credservice.RepositoryCause, owner, repo string, exec bool) (auditlog.DenialCode, string) {
	slug := owner + "/" + repo
	switch cause {
	case credservice.RepositoryNotFound:
		if exec {
			return auditlog.DenialRepoNotFound, "ERROR: Repository not found."
		}
		return auditlog.DenialRepoNotFound, "Baxter: GitHub repository " + slug + " was not found, or Baxter's GitHub credential cannot access it"
	case credservice.RepositoryLookupFailed:
		return auditlog.DenialRepoLookupFailed, "Baxter: could not check GitHub repository " + slug + " with GitHub; retry"
	case credservice.RepositoryRateLimited:
		msg := "Baxter: GitHub is rate limiting Baxter's GitHub credential"
		var limited *githubpolicy.RateLimitError
		if errors.As(err, &limited) {
			msg += "; retry after " + limited.RetryAfter.String()
		}
		return auditlog.DenialRateLimited, msg
	case credservice.RepositoryMoved:
		return auditlog.DenialRepositoryMoved, "Baxter: GitHub reports that this repository was renamed or transferred; use its current name"
	case credservice.RepositoryLookupRefused:
		return auditlog.DenialUpstreamForbidden, "Baxter: GitHub refused the repository lookup: Baxter's GitHub credential may lack access to it, or GitHub may be applying a secondary rate limit; retrying immediately will not help"
	default:
		return auditlog.DenialRepositoryIdentityChanged, "Baxter: GitHub repository " + slug + " is no longer the repository the grant was approved for (deleted and recreated, or another repository took its name); remove the grant with bx rm and request it again with bx add"
	}
}

// repoChangedDuringOp is the log reason and the agent's message for a
// repository whose name led to a different repository partway through an
// operation, while access, not pinned to the old repository by a grant,
// still holds. There is no grant to remove: the agent checks that the name
// still means the repository it wants, and retries.
func repoChangedDuringOp(owner, repo string) (auditlog.DenialCode, string) {
	return auditlog.DenialRepositoryIdentityChanged, "Baxter: GitHub repository " + owner + "/" + repo + " changed during this operation (deleted and recreated, or another repository took its name); check that it is still the repository you mean, then retry"
}

func firstDeniedMessage(decisions []pushRefDecision) string {
	for _, d := range decisions {
		if !d.Allowed && d.Message != "" {
			return d.Message
		}
	}
	return "Baxter: push rejected"
}

func gitPushAuthFailure(
	err error,
	owner, repo string,
	repoVerified bool,
	updates []RefUpdate,
) (reason auditlog.DenialCode, decisions []pushRefDecision, msg string) {
	if err == nil && !repoVerified {
		// Access still holds, but the name now resolves to another
		// repository ID: no grant pins the old one.
		code, msg := repoChangedDuringOp(owner, repo)
		return code, denyAllUpdates(updates, code, msg), msg
	}
	cause, repoFailed := credservice.RepositoryCauseOf(err)
	if repoFailed {
		code, msg := repoFailure(err, cause, owner, repo, false)
		return code, denyAllUpdates(updates, code, msg), msg
	}
	if err != nil {
		var missing *credservice.MissingGrantError
		if !errors.As(err, &missing) {
			code, msg := authFailure(err)
			return code, denyAllUpdates(updates, code, msg), msg
		}
		reason = auditlog.DenialAccessDenied
		msg = "Baxter: access denied"
		type refDenial struct {
			reason auditlog.DenialCode
			msg    string
		}
		byRef := make(map[string]refDenial)
		firstSet := false
		for i, pair := range missing.MissingPairs() {
			if pair.Permission != githubpolicy.PermContentsWrite {
				continue
			}
			pair, advice := credservice.WithRepoSpelling(pair, missing.AdviceFor(i), owner, repo)
			refReason := auditlog.DenialAccessDenied
			var refKey string
			switch pair.Target.Kind {
			case grants.TargetRepoBranch:
				if pair.Target.AllowDelete {
					refReason = auditlog.DenialDeleteDenied
				}
				refKey = "refs/heads/" + pair.Target.Branch
			case grants.TargetRepoTag:
				switch {
				case pair.Target.AllowDelete:
					refReason = auditlog.DenialDeleteDenied
				case pair.Target.AllowUpdate:
					refReason = auditlog.DenialTagUpdateDenied
				default:
					refReason = auditlog.DenialTagDenied
				}
				refKey = "refs/tags/" + pair.Target.Tag
			}
			refMsg := credservice.MissingGrantMessage(pair, advice)
			if !firstSet {
				reason = refReason
				msg = refMsg
				firstSet = true
			}
			if refKey != "" {
				byRef[refKey] = refDenial{reason: refReason, msg: refMsg}
			}
		}
		if len(byRef) > 0 {
			decisions = make([]pushRefDecision, len(updates))
			for i, u := range updates {
				if d, denied := byRef[u.Ref]; denied {
					decisions[i] = pushRefDecision{Ref: u.Ref, Allowed: false, Reason: d.reason, Message: d.msg}
				} else {
					decisions[i] = pushRefDecision{Ref: u.Ref, Allowed: true}
				}
			}
			return reason, decisions, msg
		}
		decisions = denyAllUpdates(updates, reason, msg)
		return reason, decisions, msg
	}
	msg = "Baxter: identity branch prefix changed; retry"
	return auditlog.DenialBranchPrefixMismatch, denyAllUpdates(updates, auditlog.DenialBranchPrefixMismatch, msg), msg
}

func replySSHRequest(req *ssh.Request, ok bool) {
	if req != nil && req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

func writeChannelStderr(ch ssh.Channel, msg string) {
	_, _ = io.WriteString(ch.Stderr(), msg)
}
