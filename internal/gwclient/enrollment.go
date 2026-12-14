package gwclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"golang.org/x/sys/unix"
)

var (
	// ErrIdentityRejected reports that the gateway no longer accepts the
	// workspace identity: the enrollment expired, its client was cut off or
	// removed, or its certificate expired or was issued by a client CA the
	// gateway has since rotated. gw init (and automatic enrollment) replace
	// such an identity.
	ErrIdentityRejected = errors.New("the gateway no longer accepts this identity")

	// ErrIssuerRotated reports that the gateway's client CA differs from the
	// one that issued the workspace identity.
	ErrIssuerRotated = errors.New("the gateway's client CA changed")

	// ErrReplaceRequired reports an enrollment that gw init replaces only
	// with --replace: one for another gateway origin, or one found in a
	// parent directory that the gateway rejects.
	ErrReplaceRequired = errors.New("enrollment needs an explicit replace")

	// ErrDurabilityUncertain reports that a new workspace or generation was
	// published at its destination, but syncing the enclosing directory failed
	// so crash durability is uncertain. The published state is kept intact.
	ErrDurabilityUncertain = errors.New("workspace published but directory sync failed (durability uncertain)")

	// ErrLocalCommit indicates the gateway accepted enrollment, but committing
	// or syncing the workspace state locally failed.
	ErrLocalCommit = errors.New("local workspace commit failed after gateway accepted enrollment")
)

// LocalCommitError describes a local filesystem commit or sync failure that
// occurred after the gateway already accepted enrollment. It names the
// operation and workspace path, states whether anything was published, reports
// any retained temporary path if cleanup failed, and gives recovery steps.
type LocalCommitError struct {
	Operation     string
	WorkspacePath string
	Published     bool
	RetainedPath  string
	Recovery      string
	Err           error
}

func (e *LocalCommitError) Error() string {
	op := e.Operation
	if op == "" {
		op = "commit workspace state"
	}
	detail := localCommitCauseDetail(e.Err)
	var pubState string
	if e.Published {
		pubState = "the new identity was published (durability uncertain)"
	} else {
		pubState = "nothing was published"
		if e.RetainedPath != "" {
			pubState += fmt.Sprintf("; temporary state retained at %s", e.RetainedPath)
		}
	}
	recovery := e.Recovery
	if recovery == "" {
		recovery = localCommitRecovery(e.WorkspacePath, e.Published, detail, e.Err)
	}
	return fmt.Sprintf("gateway accepted enrollment, but %s for %s failed (%s); %s; %s",
		op, e.WorkspacePath, detail, pubState, recovery)
}

func (e *LocalCommitError) Unwrap() []error          { return []error{ErrLocalCommit, e.Err} }
func (e *LocalCommitError) hasRemediationHint() bool { return true }

func localCommitCauseDetail(err error) string {
	if err == nil {
		return "local filesystem error"
	}
	var safeErr *safeClientError
	if errors.As(err, &safeErr) && safeErr.msg != "" {
		return safeErr.msg
	}
	switch {
	case errors.Is(err, syscall.EEXIST), errors.Is(err, syscall.ENOTEMPTY):
		return "destination already exists"
	case errors.Is(err, syscall.ENOSPC):
		return "no space left on device"
	case errors.Is(err, syscall.EDQUOT):
		return "disk quota exceeded"
	case errors.Is(err, syscall.EROFS):
		return "read-only filesystem"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "permission denied"
	case errors.Is(err, syscall.EIO):
		return "I/O error"
	default:
		return "local filesystem error"
	}
}

func localCommitRecovery(wsPath string, published bool, detail string, err error) string {
	if published {
		return "verify with \"gw status\""
	}
	switch {
	case strings.Contains(detail, "umask"):
		return "fix umask (mode 0700/0600 required) and re-run \"gw init\""
	case errors.Is(err, syscall.EEXIST), errors.Is(err, syscall.ENOTEMPTY):
		return fmt.Sprintf("inspect %s and re-run \"gw init\" or set %s to a different directory", wsPath, EnvDir)
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return fmt.Sprintf("free disk space for %s and re-run \"gw init\"", wsPath)
	case errors.Is(err, syscall.EROFS), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return fmt.Sprintf("fix filesystem permissions for %s and re-run \"gw init\" (or set %s to a different directory)", wsPath, EnvDir)
	default:
		return fmt.Sprintf("inspect %s and re-run \"gw init\" (or set %s to a different directory)", wsPath, EnvDir)
	}
}

func commitOpFromErr(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "write generation record"):
		return "write generation record"
	case strings.Contains(msg, "write generation key"):
		return "write generation key"
	case strings.Contains(msg, "create generation directory"):
		return "create generation directory"
	case strings.Contains(msg, "create gens directory"):
		return "create gens directory"
	case strings.Contains(msg, "create workspace lock"):
		return "create workspace lock"
	case strings.Contains(msg, "create workspace format marker"):
		return "write workspace format marker"
	case strings.Contains(msg, "fsync generation directory"):
		return "sync generation directory"
	case strings.Contains(msg, "fsync gens directory"):
		return "sync gens directory"
	case strings.Contains(msg, "publish current generation"):
		return "publish current pointer"
	default:
		return fallback
	}
}

func postPublishDurabilityError(op, wsPath, genID, name string, cause error) error {
	return &postPublishError{
		err: &LocalCommitError{
			Operation:     op,
			WorkspacePath: wsPath,
			Published:     true,
			Recovery:      fmt.Sprintf("workspace generation %s (%s) is present on disk; verify with \"gw status\"", genID, SanitizeDisplayText(name)),
			Err:           fmt.Errorf("%w: %w", ErrDurabilityUncertain, cause),
		},
	}
}

// postPublishError wraps an error that occurred after a new workspace or
// generation was already published on disk (parent fsync failure, post-publish
// relocation, or post-publish verification failure) so wrapper warnings omit
// the generic "could not enroll" prefix.
type postPublishError struct {
	err error
}

func (e *postPublishError) Error() string { return e.err.Error() }
func (e *postPublishError) Unwrap() error { return e.err }

// Test hooks for post-publish parent fsync failures and post-publish move races.
var (
	fsyncParentDirFunc         = syscall.Fsync
	afterEnrollPublishHook     func()
	beforeVerifySharedLockHook func()
)

// ReplaceReason says why an enrollment is not replaced implicitly.
type ReplaceReason int

const (
	// ReplaceOtherOrigin: the enrollment is for a different gateway origin.
	ReplaceOtherOrigin ReplaceReason = iota + 1
	// ReplaceInherited: the enrollment was found in a parent directory.
	ReplaceInherited
)

// ReplaceRequiredError describes an enrollment gw init leaves alone unless
// run with --replace.
type ReplaceRequiredError struct {
	Reason        ReplaceReason
	WorkspacePath string
	Name          string
	Origin        string // the enrollment's origin
	Configured    string // GW_ORIGIN
	Rejection     error  // why the gateway rejects it (ReplaceInherited only)
}

func (e *ReplaceRequiredError) Error() string {
	switch e.Reason {
	case ReplaceOtherOrigin:
		return fmt.Sprintf("%s holds the enrollment %s for %s, not for %s (GW_ORIGIN); run \"gw init --replace\" to replace it, or set %s to a different directory to keep it",
			e.WorkspacePath, e.Name, e.Origin, e.Configured, EnvDir)
	default:
		return fmt.Sprintf("the gateway no longer accepts %s (%s), and its enrollment is in the parent directory %s; run \"gw init --replace\" to replace it there, or set %s to a different directory",
			e.Name, rejectionText(e.Rejection), e.WorkspacePath, EnvDir)
	}
}

func (e *ReplaceRequiredError) Unwrap() error            { return ErrReplaceRequired }
func (e *ReplaceRequiredError) hasRemediationHint() bool { return true }

// identityRejectedError carries the reason the gateway rejected an identity.
type identityRejectedError struct {
	reason error
}

func (e *identityRejectedError) Error() string {
	return ErrIdentityRejected.Error() + " (" + rejectionText(e.reason) + ")"
}

func (e *identityRejectedError) Unwrap() []error { return []error{ErrIdentityRejected, e.reason} }

// rejectionText renders why the gateway rejects an identity as a short,
// gw-authored phrase.
func rejectionText(reason error) string {
	var apiErr *RemoteAPIError
	switch {
	case errors.Is(reason, ErrCertificateExpired):
		return "its certificate expired"
	case errors.Is(reason, ErrIssuerRotated):
		return "the gateway's client CA changed"
	case errors.As(reason, &apiErr) && apiErr.Code == "client_disabled":
		return "its client was cut off or removed"
	case errors.As(reason, &apiErr) && apiErr.Code == "enrollment_expired":
		return "its enrollment expired"
	case errors.As(reason, &apiErr) && apiErr.Code == "issuer_changed":
		return "the gateway's client CA changed"
	case errors.As(reason, &apiErr) && apiErr.Code == "certificate_expired":
		return "its certificate expired"
	default:
		return "rejected by the gateway"
	}
}

// needsEnrollment reports whether a session failed because the workspace has
// no enrollment or the gateway rejects it, which enrolling repairs.
func needsEnrollment(err error) bool {
	return errors.Is(err, ErrNotEnrolled) ||
		errors.Is(err, ErrCertificateExpired) ||
		errors.Is(err, ErrIdentityRejected)
}

// InitOptions configures Init (gw init [--replace]) and automatic enrollment.
type InitOptions struct {
	Cwd string
	// Replace allows replacing an enrollment for another gateway origin, or
	// one in a parent directory that the gateway rejects. An identity the
	// gateway accepts is never replaced.
	Replace          bool
	Getenv           GetenvFunc
	Now              func() time.Time
	Warnings         io.Writer    // optional destination for cleanup warnings
	LeftoverReported *atomic.Bool // optional per-invocation guard so leftovers are scanned at most once
	// keepLocalUsable skips the gateway liveness probe when an existing
	// same-origin leaf is already locally unexpired. Used only by pre-exec
	// enrollment so processes losing a first-use lock race reuse the winner's
	// identity with zero gateway requests.
	keepLocalUsable bool
}

// InitOutcome says what Init did.
type InitOutcome int

const (
	// InitEnrolled: the workspace had no enrollment and now has one.
	InitEnrolled InitOutcome = iota + 1
	// InitKept: the gateway accepts the existing identity; nothing changed.
	InitKept
	// InitReplaced: a rejected (or, with Replace, foreign) identity was
	// replaced by a new one.
	InitReplaced
)

// InitResult reports the public metadata of the workspace's enrollment after
// Init.
type InitResult struct {
	Outcome             InitOutcome
	WorkspacePath       string
	Generation          string
	Origin              string
	Name                string
	Client              string
	PrincipalID         string
	NotBefore           time.Time
	NotAfter            time.Time
	EnrollmentExpiresAt time.Time
	// PreviousName and PreviousOrigin describe the replaced identity
	// (InitReplaced only); ReplacedBecause says why it was replaced: an
	// ErrIdentityRejected error, or ErrOriginMismatch with Replace.
	PreviousName    string
	PreviousOrigin  string
	ReplacedBecause error
}

// Init makes sure the workspace is enrolled with the configured gateway,
// which chooses the agent's name. It never replaces an identity the gateway
// accepts: then it reports that identity and changes nothing (InitKept).
//
// With no enrollment, it enrolls with the bootstrap token (InitEnrolled). An
// enrollment the gateway rejects is replaced (InitReplaced) when the
// rejection is authoritative:
//   - its signed leaf certificate is locally expired,
//   - a pinned mTLS probe returns an authoritative server disable/expiry
//     ((403, client_disabled), (403, enrollment_expired), or
//     (401, certificate_expired)), or
//   - an mTLS handshake/transport failure (other than server-certificate
//     verification, cancellation/timeout, or local proxy configuration errors)
//     or pinned (401, unauthorized/issuer_changed) is followed by a separate
//     server-only pinned POST /gw/v1/enroll/check whose authenticated
//     issuer_spki differs from the installed issuer (and that digest is
//     echoed as expected_issuer_spki).
//
// Two enrollments are only replaced with opts.Replace and otherwise fail with
// a *ReplaceRequiredError: one for a different gateway origin, and a rejected
// one found in a parent directory (Workspace.Inherited).
func Init(ctx context.Context, opts InitOptions) (InitResult, error) {
	getenv := defaultGetenv(opts.Getenv)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	endpoint, err := LoadEndpointConfig(getenv)
	if err != nil {
		return InitResult{}, err
	}
	// A missing token only matters once Init has to talk to the bootstrap
	// endpoints; an accepted identity needs none.
	token, tokenErr := LoadBootstrapToken(getenv)
	if tokenErr != nil && !errors.Is(tokenErr, ErrNoBootstrapToken) {
		return InitResult{}, tokenErr
	}

	// Without a token Init can only report an identity that is already
	// there, so it looks for one without creating any directory.
	if tokenErr != nil {
		ws, err := DiscoverExisting(ctx, opts.Cwd, getenv)
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
			return InitResult{}, tokenErr
		}
		if err != nil {
			return InitResult{}, err
		}
		lock, existing, err := lockAndLoadEnrollment(ctx, ws)
		if err != nil {
			_ = ws.Close()
			return InitResult{}, err
		}
		if existing == nil {
			_ = lock.Unlock()
			_ = ws.Close()
			return InitResult{}, tokenErr
		}
		return initExistingWorkspace(ctx, ws, lock, existing, endpoint, token, tokenErr, opts, nowFn)
	}

	ws, lock, existing, createDir, err := resolveInitTarget(ctx, opts.Cwd, getenv)
	if err != nil {
		return InitResult{}, err
	}
	if createDir != "" {
		return initNewWorkspace(ctx, createDir, endpoint, token, opts, nowFn)
	}
	return initExistingWorkspace(ctx, ws, lock, existing, endpoint, token, nil, opts, nowFn)
}

func enrollWithGateway(
	ctx context.Context,
	endpoint EndpointConfig,
	token string,
	expectedIssuerSPKI string,
	nowFn func() time.Time,
) (keyPEM []byte, rec GenerationRecord, enrollmentExpiresAt time.Time, err error) {
	privKey, keyPEM, err := generateMLDSA65Key()
	if err != nil {
		return nil, GenerationRecord{}, time.Time{}, err
	}
	csrPEM, err := agentpki.CreateCSR(privKey)
	if err != nil {
		return nil, GenerationRecord{}, time.Time{}, fmt.Errorf("create enrollment CSR: %w", err)
	}

	// Server-only pinned HTTPS client (never presents a client cert on bootstrap).
	bootstrapClient, err := tlsutil.NewPinnedGatewayHTTPClient(
		endpoint.Origin,
		endpoint.ServerPins,
		endpoint.ProxyDialer,
		tlsutil.PinnedHTTPClientOptions{
			Now:            nowFn,
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return nil, GenerationRecord{}, time.Time{}, fmt.Errorf("create pinned gateway client: %w", err)
	}
	defer bootstrapClient.CloseIdleConnections()

	enrollResp, err := postEnroll(ctx, bootstrapClient, endpoint.Origin.Canonical, token, enrollproto.EnrollRequest{
		Origin:             endpoint.Origin.Canonical,
		CSR:                string(csrPEM),
		ExpectedIssuerSPKI: expectedIssuerSPKI,
	})
	if err != nil {
		return nil, GenerationRecord{}, time.Time{}, err
	}

	rec, enrollmentExpiresAt, err = verifyAndBuildEnrollRecord(enrollResp, endpoint.Origin.Canonical, expectedIssuerSPKI, privKey.PublicKey(), nowFn().UTC())
	if err != nil {
		return nil, GenerationRecord{}, time.Time{}, err
	}
	return keyPEM, rec, enrollmentExpiresAt, nil
}

// initNewWorkspace enrolls into a brand-new or pre-created/partial stateDir:
//  1. Lock the validated parent directory, revalidate that parentDir still
//     matches its descriptor, and inspect stateDir read-only.
//  2. Generate keys and perform POST /gw/v1/enroll entirely in memory (no
//     staging directory or layout modification exists on disk during any
//     network or lock wait).
//  3. After the gateway accepts, revalidate parentDir, perform one short local
//     commit, sync the enclosing directory, release locks, and verify via
//     normal discovery.
func initNewWorkspace(
	ctx context.Context,
	stateDir string,
	endpoint EndpointConfig,
	token string,
	opts InitOptions,
	nowFn func() time.Time,
) (InitResult, error) {
	parentDir := filepath.Dir(stateDir)
	baseName := filepath.Base(stateDir)
	if err := validateSingleName(baseName); err != nil {
		return InitResult{}, err
	}
	parentFD, parentSt, err := openDirNoFollow(parentDir, false)
	if err != nil {
		return InitResult{}, err
	}
	defer syscall.Close(parentFD)

	parentLock, err := acquireParentDirLock(ctx, parentFD, parentDir)
	if err != nil {
		return InitResult{}, err
	}
	parentUnlocked := false
	unlockParent := func() {
		if !parentUnlocked {
			parentUnlocked = true
			_ = parentLock.Unlock()
		}
	}
	defer unlockParent()

	// Validate that parentDir still refers to the locked descriptor before
	// opening or modifying stateDir (guards against a project swap while we
	// waited on parentLock).
	if err := verifyDirPathMatchesStat(parentDir, false, parentSt, false); err != nil {
		return InitResult{}, err
	}

	// Recheck stateDir under the parent directory lock: another process may
	// have created or formatted stateDir while we waited, or stateDir may be a
	// pre-created empty/partial directory.
	existingFD, wsSt, openErr := openDirNoFollow(stateDir, true)
	if openErr == nil {
		ws := &Workspace{Path: stateDir, dirFD: existingFD}
		fmtErr := ws.verifyFormatMarker()
		hasLock, lockErr := ws.hasValidLockFile()
		if lockErr != nil {
			_ = ws.Close()
			return InitResult{}, lockErr
		}
		if fmtErr == nil && hasLock {
			// Complete formatted workspace with lock file: release parentLock
			// before acquiring the workspace's own lock.
			unlockParent()
			lock, existing, err := lockAndLoadEnrollment(ctx, ws)
			if err != nil {
				_ = ws.Close()
				return InitResult{}, err
			}
			return initExistingWorkspace(ctx, ws, lock, existing, endpoint, token, nil, opts, nowFn)
		}
		return initPartialWorkspaceLocked(ctx, ws, wsSt, parentFD, parentDir, parentSt, baseName, unlockParent, fmtErr, hasLock, endpoint, token, opts, nowFn)
	}
	if !errors.Is(openErr, os.ErrNotExist) {
		return InitResult{}, openErr
	}

	// Report any abandoned staging directories from a previously killed
	// enrollment while parentLock proves no active creator is running here.
	if opts.Warnings != nil && claimLeftoverReport(opts.LeftoverReported) {
		warnLeftoverStageDirsAt(opts.Warnings, parentFD, parentDir, baseName)
	}

	// Generate keys and complete the enrollment POST entirely in memory before
	// creating any staging directory on disk.
	keyPEM, rec, enrollmentExpiresAt, err := enrollWithGateway(ctx, endpoint, token, "", nowFn)
	if err != nil {
		return InitResult{}, err
	}

	// Revalidate parentDir after the network wait before touching the filesystem.
	if err := verifyDirPathMatchesStat(parentDir, false, parentSt, false); err != nil {
		return InitResult{}, &LocalCommitError{
			Operation:     "revalidate workspace parent directory",
			WorkspacePath: stateDir,
			Published:     false,
			Recovery:      fmt.Sprintf("re-run \"gw init\" at the new path (or set %s)", EnvDir),
			Err:           err,
		}
	}

	genID, err := newGenerationID()
	if err != nil {
		return InitResult{}, &LocalCommitError{
			Operation:     "generate workspace generation ID",
			WorkspacePath: stateDir,
			Published:     false,
			Err:           err,
		}
	}

	// Short local commit: create private stage, write layout + generation +
	// no-replace current, fsync, and publish atomically.
	stageName, stageFD, stageSt, err := createPrivateStageDir(parentFD, parentDir)
	if err != nil {
		return InitResult{}, &LocalCommitError{
			Operation:     "create temporary staging directory",
			WorkspacePath: stateDir,
			Published:     false,
			Err:           err,
		}
	}
	stagePath := filepath.Join(parentDir, stageName)
	staged := newStagedTree(stageName, stageFD, stageSt)
	defer staged.Close()
	cleanupStage := func() string {
		cleanErr := removeStageDirFunc(parentFD, staged)
		staged.Close()
		if cleanErr != nil {
			if opts.Warnings != nil {
				fmt.Fprintf(opts.Warnings, "gw: warning: could not remove temporary enrollment directory %s (%s)\n",
					SanitizeDisplayText(stagePath), FormatClientError(cleanErr))
			}
			return stagePath
		}
		return ""
	}

	if err := initStageLayoutTracked(staged, stagePath); err != nil {
		ret := cleanupStage()
		return InitResult{}, &LocalCommitError{
			Operation:     commitOpFromErr(err, "initialize workspace layout"),
			WorkspacePath: stateDir,
			Published:     false,
			RetainedPath:  ret,
			Err:           err,
		}
	}

	loaded, err := stageGenerationTracked(staged, stagePath, stateDir, genID, keyPEM, rec)
	if err != nil {
		ret := cleanupStage()
		return InitResult{}, &LocalCommitError{
			Operation:     commitOpFromErr(err, "stage workspace generation"),
			WorkspacePath: stateDir,
			Published:     false,
			RetainedPath:  ret,
			Err:           err,
		}
	}
	if err := fsyncDirFunc(stageFD); err != nil {
		ret := cleanupStage()
		return InitResult{}, &LocalCommitError{
			Operation:     "sync staging workspace directory",
			WorkspacePath: stateDir,
			Published:     false,
			RetainedPath:  ret,
			Err:           fmt.Errorf("fsync staging workspace: %w", err),
		}
	}

	mismatch, pubErr := publishStageDirAt(parentFD, parentDir, stateDir, stageName, stageSt)
	if pubErr != nil {
		if mismatch {
			staged.Close()
			return InitResult{}, &LocalCommitError{
				Operation:     "publish workspace directory",
				WorkspacePath: stateDir,
				Published:     false,
				RetainedPath:  stagePath,
				Recovery:      fmt.Sprintf("inspect %s and %s before re-running \"gw init\"", stagePath, stateDir),
				Err:           pubErr,
			}
		}
		ret := cleanupStage()
		return InitResult{}, &LocalCommitError{
			Operation:     "publish workspace directory",
			WorkspacePath: stateDir,
			Published:     false,
			RetainedPath:  ret,
			Err:           fmt.Errorf("publish workspace directory %s: %w", stateDir, pubErr),
		}
	}
	staged.Close()

	res := InitResult{
		Outcome:             InitEnrolled,
		WorkspacePath:       stateDir,
		Generation:          loaded.ID,
		Origin:              loaded.Record.Origin,
		Name:                loaded.Record.Name,
		Client:              loaded.Record.Client,
		PrincipalID:         loaded.Record.PrincipalID,
		NotBefore:           loaded.NotBefore,
		NotAfter:            loaded.NotAfter,
		EnrollmentExpiresAt: enrollmentExpiresAt,
	}

	if err := fsyncParentDirFunc(parentFD); err != nil {
		unlockParent()
		return res, postPublishDurabilityError("sync parent directory", stateDir, loaded.ID, loaded.Record.Name, err)
	}
	unlockParent()

	if afterEnrollPublishHook != nil {
		afterEnrollPublishHook()
	}
	if err := verifyWorkspaceAfterInit(ctx, opts.Cwd, defaultGetenv(opts.Getenv), stateDir, loaded.ID, stageSt, true); err != nil {
		return res, &postPublishError{err: err}
	}
	return res, nil
}

// initPartialWorkspaceLocked enrolls into an existing pre-created empty,
// lock-only, or format-only workspace directory while parentLock is held.
// No files, directories, or cleanup mutations occur until the gateway accepts
// the in-memory enrollment POST. Owns ws and closes it before returning.
func initPartialWorkspaceLocked(
	ctx context.Context,
	ws *Workspace,
	wsSt syscall.Stat_t,
	parentFD int,
	parentDir string,
	parentSt syscall.Stat_t,
	baseName string,
	unlockParent func(),
	fmtErr error,
	hasLock bool,
	endpoint EndpointConfig,
	token string,
	opts InitOptions,
	nowFn func() time.Time,
) (InitResult, error) {
	wsPath := ws.Path
	var wsLock *WorkspaceLock
	closed := false
	releaseAll := func() {
		if !closed {
			closed = true
			if wsLock != nil {
				_ = wsLock.Unlock()
				wsLock = nil
			}
			_ = ws.Close()
		}
		unlockParent()
	}
	defer releaseAll()

	hasFormat := fmtErr == nil
	if !hasFormat {
		if !errors.Is(fmtErr, errMissingFormatMarker) {
			return InitResult{}, fmtErr
		}
		if err := ws.validateRecoverablePartialLayout(); err != nil {
			return InitResult{}, rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", wsPath, EnvDir)
		}
	}

	// If the workspace already has a lock file (lock-only partial layout), take
	// its exclusive lock now (preserving strict parentLock -> wsLock order) and
	// recheck whether another caller finished formatting it.
	if hasLock {
		var err error
		wsLock, err = ws.LockExclusiveContext(ctx)
		if err != nil {
			return InitResult{}, err
		}
		if ws.verifyFormatMarker() == nil {
			// Another caller completed formatting; hand off to initExistingWorkspace
			// after releasing parentLock.
			unlockParent()
			existing, err := ws.loadCurrentGenerationLocked()
			switch {
			case err == nil:
			case errors.Is(err, ErrNotEnrolled):
				existing = nil
			default:
				return InitResult{}, fmt.Errorf("existing workspace state is invalid: %w", err)
			}
			// Transfer ownership of ws and wsLock to initExistingWorkspace.
			handedLock := wsLock
			wsLock = nil
			closed = true
			return initExistingWorkspace(ctx, ws, handedLock, existing, endpoint, token, nil, opts, nowFn)
		}
	}

	// Read-only check on any existing gens/ entries before contacting the gateway.
	if err := ws.checkPrunableGenerationsLocked(); err != nil {
		return InitResult{}, safeWrap(fmt.Sprintf("cannot enroll until old workspace identities are cleaned up: %s. Unmount anything mounted there and remove leftover generations manually", SanitizeDisplayText(err.Error())), err)
	}

	if opts.Warnings != nil && claimLeftoverReport(opts.LeftoverReported) {
		warnLeftoverStageDirsAt(opts.Warnings, parentFD, parentDir, baseName)
	}

	// Generate keys and complete POST /gw/v1/enroll entirely in memory before
	// modifying the pre-created/partial directory on disk.
	keyPEM, rec, enrollmentExpiresAt, err := enrollWithGateway(ctx, endpoint, token, "", nowFn)
	if err != nil {
		return InitResult{}, err
	}

	if err := verifyDirPathMatchesStat(parentDir, false, parentSt, false); err != nil {
		return InitResult{}, &LocalCommitError{
			Operation:     "revalidate workspace parent directory",
			WorkspacePath: wsPath,
			Published:     false,
			Recovery:      fmt.Sprintf("re-run \"gw init\" at the new path (or set %s)", EnvDir),
			Err:           err,
		}
	}
	if err := verifyDirPathMatchesStat(wsPath, true, wsSt, false); err != nil {
		return InitResult{}, &LocalCommitError{
			Operation:     "revalidate workspace directory",
			WorkspacePath: wsPath,
			Published:     false,
			Recovery:      fmt.Sprintf("re-run \"gw init\" at the new path (or set %s)", EnvDir),
			Err:           err,
		}
	}

	genID, err := newGenerationID()
	if err != nil {
		return InitResult{}, &LocalCommitError{
			Operation:     "generate workspace generation ID",
			WorkspacePath: wsPath,
			Published:     false,
			Err:           err,
		}
	}

	// Short local commit: complete any missing layout entries (tracking only
	// what THIS call creates), stage the generation, and publish `current` via
	// synced temp file + no-replace rename.
	var createdRootFiles []trackedEntry
	createdLock := false
	rollbackPartial := func() string {
		if createdLock && wsLock != nil {
			_ = wsLock.Unlock()
			wsLock = nil
		}
		var cleanErr error
		for i := len(createdRootFiles) - 1; i >= 0; i-- {
			if err := unlinkTrackedFileAt(ws.dirFD, createdRootFiles[i]); err != nil && cleanErr == nil {
				cleanErr = err
			}
		}
		if cleanErr != nil {
			if opts.Warnings != nil {
				fmt.Fprintf(opts.Warnings, "gw: warning: could not remove incomplete workspace files in %s (%s)\n",
					SanitizeDisplayText(wsPath), FormatClientError(cleanErr))
			}
			return wsPath
		}
		return ""
	}

	if !hasFormat {
		if err := ws.cleanInitTempsLocked(); err != nil {
			return InitResult{}, &LocalCommitError{
				Operation:     "clean leftover init temp files",
				WorkspacePath: wsPath,
				Published:     false,
				Err:           err,
			}
		}
	}

	if !hasLock {
		lockSt, lockCreated, err := writeFileExclusiveStatAt(ws.dirFD, lockFilename, nil)
		if lockCreated {
			createdRootFiles = append(createdRootFiles, newTrackedEntry(lockFilename, lockSt))
			createdLock = true
		}
		if err != nil {
			ret := rollbackPartial()
			return InitResult{}, &LocalCommitError{
				Operation:     "create workspace lock",
				WorkspacePath: wsPath,
				Published:     false,
				RetainedPath:  ret,
				Err:           err,
			}
		}
		wsLock, err = ws.LockExclusiveContext(ctx)
		if err != nil {
			ret := rollbackPartial()
			return InitResult{}, &LocalCommitError{
				Operation:     "lock workspace",
				WorkspacePath: wsPath,
				Published:     false,
				RetainedPath:  ret,
				Err:           err,
			}
		}
	}

	if !hasFormat {
		fmtSt, fmtCreated, err := writeFileExclusiveStatAt(ws.dirFD, formatFilename, []byte(formatMarker))
		if fmtCreated {
			createdRootFiles = append(createdRootFiles, newTrackedEntry(formatFilename, fmtSt))
		}
		if err != nil {
			ret := rollbackPartial()
			return InitResult{}, &LocalCommitError{
				Operation:     "write workspace format marker",
				WorkspacePath: wsPath,
				Published:     false,
				RetainedPath:  ret,
				Err:           err,
			}
		}
	}

	loaded, published, genRetained, err := ws.stageAndPublishGenerationCheckedLocked(
		genID, keyPEM, rec, currentPointerExpectation{replace: false}, opts.Warnings,
	)
	if err != nil {
		if published {
			res := InitResult{
				Outcome:             InitEnrolled,
				WorkspacePath:       wsPath,
				Generation:          loaded.ID,
				Origin:              loaded.Record.Origin,
				Name:                loaded.Record.Name,
				Client:              loaded.Record.Client,
				PrincipalID:         loaded.Record.PrincipalID,
				NotBefore:           loaded.NotBefore,
				NotAfter:            loaded.NotAfter,
				EnrollmentExpiresAt: enrollmentExpiresAt,
			}
			releaseAll()
			return res, postPublishDurabilityError("sync workspace directory", wsPath, loaded.ID, loaded.Record.Name, err)
		}
		layoutRet := rollbackPartial()
		ret := genRetained
		if ret == "" {
			ret = layoutRet
		}
		return InitResult{}, &LocalCommitError{
			Operation:     commitOpFromErr(err, "publish workspace generation"),
			WorkspacePath: wsPath,
			Published:     false,
			RetainedPath:  ret,
			Err:           err,
		}
	}

	if err := ws.pruneGenerationsLocked(); err != nil && opts.Warnings != nil {
		fmt.Fprintf(opts.Warnings, "gw: warning: could not remove old workspace identities (%s)\n", FormatClientError(err))
	}

	res := InitResult{
		Outcome:             InitEnrolled,
		WorkspacePath:       wsPath,
		Generation:          loaded.ID,
		Origin:              loaded.Record.Origin,
		Name:                loaded.Record.Name,
		Client:              loaded.Record.Client,
		PrincipalID:         loaded.Record.PrincipalID,
		NotBefore:           loaded.NotBefore,
		NotAfter:            loaded.NotAfter,
		EnrollmentExpiresAt: enrollmentExpiresAt,
	}
	releaseAll()
	if afterEnrollPublishHook != nil {
		afterEnrollPublishHook()
	}
	if err := verifyWorkspaceAfterInit(ctx, opts.Cwd, defaultGetenv(opts.Getenv), wsPath, loaded.ID, wsSt, true); err != nil {
		return res, &postPublishError{err: err}
	}
	return res, nil
}

// verifyWorkspaceAfterInit reopens the workspace through normal discovery and
// loads the expected generation (verifying both path and directory dev:ino)
// after any exclusive lock has been released.
//
// It reports ErrWorkspaceRelocated ONLY when there is evidence of a move or
// replacement (missing path, different path, different directory identity, or
// record relocation error), advising the caller to restore the original path
// or enroll into a fresh empty directory. Timeouts, cancellations, and other
// local I/O errors are preserved without misclassifying them as relocation.
func verifyWorkspaceAfterInit(
	ctx context.Context,
	cwd string,
	getenv GetenvFunc,
	expectedPath, expectedGenID string,
	expectedSt syscall.Stat_t,
	published bool,
) error {
	relocatedErr := func(detail string, cause error) error {
		var msg string
		if published {
			msg = fmt.Sprintf("workspace was published at %s, %s; restore the original location or enroll into a fresh empty directory (or set %s)", expectedPath, detail, EnvDir)
		} else {
			msg = fmt.Sprintf("workspace at %s %s; restore the original location or enroll into a fresh empty directory (or set %s)", expectedPath, detail, EnvDir)
		}
		if cause != nil {
			return safeWrap(msg, fmt.Errorf("%w: %w", ErrWorkspaceRelocated, cause))
		}
		return safeWrap(msg, ErrWorkspaceRelocated)
	}
	verifyFailedErr := func(err error) error {
		if !published {
			return err
		}
		return safeWrap(
			fmt.Sprintf("workspace was published at %s (generation %s), but verification failed (%s); verify with gw status",
				expectedPath, expectedGenID, FormatClientError(err)),
			err,
		)
	}

	ws, err := DiscoverExisting(ctx, cwd, getenv)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return verifyFailedErr(err)
		}
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrWorkspaceDisappeared) || errors.Is(err, os.ErrNotExist) {
			return relocatedErr("but it is no longer present at that path", err)
		}
		return verifyFailedErr(err)
	}
	defer ws.Close()

	if ws.Path != expectedPath {
		return relocatedErr(fmt.Sprintf("but discovery resolved to %s instead", ws.Path), nil)
	}
	var curSt syscall.Stat_t
	if err := syscall.Fstat(ws.dirFD, &curSt); err != nil {
		return verifyFailedErr(err)
	}
	if !sameFileIdentity(curSt, expectedSt) {
		return relocatedErr("but the directory at that path was replaced", nil)
	}

	if beforeVerifySharedLockHook != nil {
		beforeVerifySharedLockHook()
	}

	lock, err := ws.LockSharedContext(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return verifyFailedErr(err)
		}
		return verifyFailedErr(err)
	}
	defer lock.Unlock()

	loaded, err := ws.loadCurrentGenerationLocked()
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return verifyFailedErr(err)
		}
		if errors.Is(err, ErrWorkspaceRelocated) {
			return relocatedErr("but its recorded path no longer matches", err)
		}
		return verifyFailedErr(err)
	}
	if loaded.ID != expectedGenID {
		return verifyFailedErr(fmt.Errorf("expected generation %s, found %s", expectedGenID, loaded.ID))
	}

	// Re-check discovery and directory identity AFTER acquiring the shared lock
	// and loading the generation so a project move during the lock wait cannot
	// yield false success.
	wsAfter, err := DiscoverExisting(ctx, cwd, getenv)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return verifyFailedErr(err)
		}
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrWorkspaceDisappeared) || errors.Is(err, os.ErrNotExist) {
			return relocatedErr("but it is no longer present at that path", err)
		}
		return verifyFailedErr(err)
	}
	defer wsAfter.Close()
	if wsAfter.Path != expectedPath {
		return relocatedErr(fmt.Sprintf("but discovery resolved to %s instead", wsAfter.Path), nil)
	}
	var afterSt syscall.Stat_t
	if err := syscall.Fstat(wsAfter.dirFD, &afterSt); err != nil {
		return verifyFailedErr(err)
	}
	if !sameFileIdentity(afterSt, expectedSt) {
		return relocatedErr("but the directory at that path was replaced", nil)
	}
	return nil
}

// initExistingWorkspace owns ws and lock and closes/unlocks both before returning.
func initExistingWorkspace(
	ctx context.Context,
	ws *Workspace,
	lock *WorkspaceLock,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	token string,
	tokenErr error,
	opts InitOptions,
	nowFn func() time.Time,
) (InitResult, error) {
	closed := false
	unlockAndClose := func() {
		if !closed {
			closed = true
			_ = lock.Unlock()
			_ = ws.Close()
		}
	}
	defer unlockAndClose()

	var wsSt syscall.Stat_t
	if err := syscall.Fstat(ws.dirFD, &wsSt); err != nil {
		return InitResult{}, fmt.Errorf("stat workspace directory %s: %w", ws.Path, err)
	}
	wsPath := ws.Path

	var currentExpect currentPointerExpectation
	if existing != nil {
		var origCurSt unix.Stat_t
		if err := unix.Fstatat(ws.dirFD, currentFilename, &origCurSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return InitResult{}, fmt.Errorf("stat workspace current pointer: %w", err)
		}
		currentExpect = currentPointerExpectation{
			replace:    true,
			expectedID: existing.ID,
			expectedSt: origCurSt,
		}
	}

	// Read-only check before contacting the gateway: refuse if prior cleanup
	// still cannot remove retired generations, without deleting anything until
	// after the gateway accepts and the new generation is published.
	if err := ws.checkPrunableGenerationsLocked(); err != nil {
		return InitResult{}, safeWrap(fmt.Sprintf("cannot enroll until old workspace identities are cleaned up: %s. Unmount anything mounted there and remove leftover generations manually", SanitizeDisplayText(err.Error())), err)
	}

	var (
		expectedIssuerSPKI string
		replacedBecause    error
	)
	if existing != nil {
		if existing.Record.Origin != endpoint.Origin.Canonical {
			if !opts.Replace {
				return InitResult{}, &ReplaceRequiredError{
					Reason:        ReplaceOtherOrigin,
					WorkspacePath: ws.Path,
					Name:          existing.Record.Name,
					Origin:        existing.Record.Origin,
					Configured:    endpoint.Origin.Canonical,
				}
			}
			replacedBecause = ErrOriginMismatch
		} else if opts.keepLocalUsable && nowFn().UTC().Before(existing.NotAfter) {
			res := InitResult{
				Outcome:       InitKept,
				WorkspacePath: wsPath,
				Generation:    existing.ID,
				Origin:        existing.Record.Origin,
				Name:          existing.Record.Name,
				Client:        existing.Record.Client,
				PrincipalID:   existing.Record.PrincipalID,
				NotBefore:     existing.NotBefore,
				NotAfter:      existing.NotAfter,
			}
			unlockAndClose()
			if err := verifyWorkspaceAfterInit(ctx, opts.Cwd, defaultGetenv(opts.Getenv), wsPath, existing.ID, wsSt, false); err != nil {
				return InitResult{}, err
			}
			return res, nil
		} else {
			status, err := checkExistingIdentityLocked(ctx, existing, endpoint, token, tokenErr, nowFn)
			if err != nil {
				return InitResult{}, err
			}
			if status.accepted {
				res := InitResult{
					Outcome:             InitKept,
					WorkspacePath:       wsPath,
					Generation:          existing.ID,
					Origin:              existing.Record.Origin,
					Name:                existing.Record.Name,
					Client:              existing.Record.Client,
					PrincipalID:         existing.Record.PrincipalID,
					NotBefore:           existing.NotBefore,
					NotAfter:            existing.NotAfter,
					EnrollmentExpiresAt: status.enrollmentExpiresAt,
				}
				unlockAndClose()
				if err := verifyWorkspaceAfterInit(ctx, opts.Cwd, defaultGetenv(opts.Getenv), wsPath, existing.ID, wsSt, false); err != nil {
					return InitResult{}, err
				}
				if opts.Warnings != nil && claimLeftoverReport(opts.LeftoverReported) {
					WarnLeftoverStageDirs(opts.Warnings, wsPath)
				}
				return res, nil
			}
			if ws.Inherited && !opts.Replace {
				return InitResult{}, &ReplaceRequiredError{
					Reason:        ReplaceInherited,
					WorkspacePath: ws.Path,
					Name:          existing.Record.Name,
					Origin:        existing.Record.Origin,
					Configured:    endpoint.Origin.Canonical,
					Rejection:     status.rejected,
				}
			}
			replacedBecause = status.rejected
			expectedIssuerSPKI = status.expectedIssuerSPKI
		}
	}
	if tokenErr != nil {
		return InitResult{}, tokenErr
	}

	keyPEM, rec, enrollmentExpiresAt, err := enrollWithGateway(ctx, endpoint, token, expectedIssuerSPKI, nowFn)
	if err != nil {
		return InitResult{}, err
	}

	if err := verifyDirPathMatchesStat(wsPath, true, wsSt, existing != nil); err != nil {
		recov := fmt.Sprintf("re-run \"gw init\" at the new path (or set %s)", EnvDir)
		if existing != nil {
			recov = fmt.Sprintf("restore the original location or enroll into a fresh empty directory (or set %s)", EnvDir)
		}
		return InitResult{}, &LocalCommitError{
			Operation:     "revalidate workspace directory",
			WorkspacePath: wsPath,
			Published:     false,
			Recovery:      recov,
			Err:           err,
		}
	}

	genID, err := newGenerationID()
	if err != nil {
		return InitResult{}, &LocalCommitError{
			Operation:     "generate workspace generation ID",
			WorkspacePath: wsPath,
			Published:     false,
			Err:           err,
		}
	}
	loaded, published, retainedPath, err := ws.stageAndPublishGenerationCheckedLocked(genID, keyPEM, rec, currentExpect, opts.Warnings)
	if err != nil {
		if published {
			res := InitResult{
				Outcome:             InitEnrolled,
				WorkspacePath:       wsPath,
				Generation:          loaded.ID,
				Origin:              loaded.Record.Origin,
				Name:                loaded.Record.Name,
				Client:              loaded.Record.Client,
				PrincipalID:         loaded.Record.PrincipalID,
				NotBefore:           loaded.NotBefore,
				NotAfter:            loaded.NotAfter,
				EnrollmentExpiresAt: enrollmentExpiresAt,
			}
			if existing != nil {
				res.Outcome = InitReplaced
				res.PreviousName = existing.Record.Name
				res.PreviousOrigin = existing.Record.Origin
				res.ReplacedBecause = replacedBecause
			}
			unlockAndClose()
			return res, postPublishDurabilityError("sync workspace directory", wsPath, loaded.ID, loaded.Record.Name, err)
		}
		return InitResult{}, &LocalCommitError{
			Operation:     commitOpFromErr(err, "publish workspace generation"),
			WorkspacePath: wsPath,
			Published:     false,
			RetainedPath:  retainedPath,
			Err:           err,
		}
	}

	if err := ws.pruneGenerationsLocked(); err != nil && opts.Warnings != nil {
		fmt.Fprintf(opts.Warnings, "gw: warning: could not remove old workspace identities (%s)\n", FormatClientError(err))
	}

	res := InitResult{
		Outcome:             InitEnrolled,
		WorkspacePath:       wsPath,
		Generation:          loaded.ID,
		Origin:              loaded.Record.Origin,
		Name:                loaded.Record.Name,
		Client:              loaded.Record.Client,
		PrincipalID:         loaded.Record.PrincipalID,
		NotBefore:           loaded.NotBefore,
		NotAfter:            loaded.NotAfter,
		EnrollmentExpiresAt: enrollmentExpiresAt,
	}
	if existing != nil {
		res.Outcome = InitReplaced
		res.PreviousName = existing.Record.Name
		res.PreviousOrigin = existing.Record.Origin
		res.ReplacedBecause = replacedBecause
	}
	unlockAndClose()
	if opts.Warnings != nil && claimLeftoverReport(opts.LeftoverReported) {
		WarnLeftoverStageDirs(opts.Warnings, wsPath)
	}
	if afterEnrollPublishHook != nil {
		afterEnrollPublishHook()
	}
	if err := verifyWorkspaceAfterInit(ctx, opts.Cwd, defaultGetenv(opts.Getenv), wsPath, loaded.ID, wsSt, true); err != nil {
		return res, &postPublishError{err: err}
	}
	return res, nil
}

// resolveInitTarget locates an existing workspace (returning ws, lock, and
// existing with createDir=="") or returns createDir!="" when Init should stage
// and publish a brand-new workspace at createDir. A .gw in a parent directory
// is never modified unless it already holds an enrollment: empty or partial
// parent directories are passed over in favor of <cwd>/.gw.
func resolveInitTarget(ctx context.Context, cwd string, getenv GetenvFunc) (*Workspace, *WorkspaceLock, *LoadedGeneration, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, "", err
	}
	if envDir := getenv(EnvDir); envDir != "" {
		if err := validateCleanAbsPath(envDir); err != nil {
			return nil, nil, nil, "", safeWrap(fmt.Sprintf("%s must be a clean absolute path", EnvDir), err)
		}
		dirFD, _, err := openDirNoFollow(envDir, true)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, envDir, nil
		}
		if err != nil {
			return nil, nil, nil, "", err
		}
		ws := &Workspace{Path: envDir, dirFD: dirFD}
		fmtErr := ws.verifyFormatMarker()
		if errors.Is(fmtErr, errMissingFormatMarker) && afterVerifyMissingFormatHook != nil {
			afterVerifyMissingFormatHook(envDir)
			fmtErr = ws.verifyFormatMarker()
		}
		hasLock, lockErr := ws.hasValidLockFile()
		if lockErr != nil {
			_ = ws.Close()
			return nil, nil, nil, "", lockErr
		}
		if fmtErr != nil || !hasLock {
			_ = ws.Close()
			return nil, nil, nil, envDir, nil
		}
		lock, existing, err := lockAndLoadEnrollment(ctx, ws)
		if err != nil {
			_ = ws.Close()
			return nil, nil, nil, "", err
		}
		return ws, lock, existing, "", nil
	}

	ceilings, err := ParseCeilingDirs(getenv(EnvCeilingDirs))
	if err != nil {
		return nil, nil, nil, "", err
	}
	startDir, err := resolveWorkingDir(cwd)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if ceilings[startDir] {
		return nil, nil, nil, "", rejectPath("working directory %s is excluded by %s; set %s to enroll", startDir, EnvCeilingDirs, EnvDir)
	}

	cand, found, err := walkForStateDir(startDir, ceilings)
	if err != nil {
		return nil, nil, nil, "", err
	}
	own := filepath.Join(startDir, DefaultStateDirName)
	if !found {
		return nil, nil, nil, own, nil
	}
	if cand == own {
		dirFD, _, err := openDirNoFollow(own, true)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, own, nil
		}
		if err != nil {
			return nil, nil, nil, "", err
		}
		ws := &Workspace{Path: own, dirFD: dirFD}
		fmtErr := ws.verifyFormatMarker()
		if errors.Is(fmtErr, errMissingFormatMarker) && afterVerifyMissingFormatHook != nil {
			afterVerifyMissingFormatHook(own)
			fmtErr = ws.verifyFormatMarker()
		}
		hasLock, lockErr := ws.hasValidLockFile()
		if lockErr != nil {
			_ = ws.Close()
			return nil, nil, nil, "", lockErr
		}
		if fmtErr != nil || !hasLock {
			_ = ws.Close()
			return nil, nil, nil, own, nil
		}
		lock, existing, err := lockAndLoadEnrollment(ctx, ws)
		if err != nil {
			_ = ws.Close()
			return nil, nil, nil, "", err
		}
		return ws, lock, existing, "", nil
	}

	// Candidate in a parent directory: inspect read-only without modifying it.
	ws, err := openInheritedWorkspace(cand)
	if errors.Is(err, errNoInheritedWorkspace) {
		return nil, nil, nil, own, nil
	}
	if err != nil {
		return nil, nil, nil, "", err
	}
	lock, existing, err := lockAndLoadEnrollment(ctx, ws)
	if err != nil {
		_ = ws.Close()
		return nil, nil, nil, "", err
	}
	if existing != nil {
		return ws, lock, existing, "", nil
	}
	// Parent .gw is formatted but holds no enrollment: leave it alone and
	// enroll into a new .gw in the working directory.
	_ = lock.Unlock()
	_ = ws.Close()
	return nil, nil, nil, own, nil
}

func lockAndLoadEnrollment(ctx context.Context, ws *Workspace) (*WorkspaceLock, *LoadedGeneration, error) {
	lock, err := ws.LockExclusiveContext(ctx)
	if err != nil {
		return nil, nil, err
	}
	existing, err := ws.loadCurrentGenerationLocked()
	switch {
	case err == nil:
		return lock, existing, nil
	case errors.Is(err, ErrNotEnrolled):
		return lock, nil, nil
	default:
		_ = lock.Unlock()
		return nil, nil, fmt.Errorf("existing workspace state is invalid: %w", err)
	}
}

// identityStatus is what the configured gateway says about an existing
// same-origin identity: it accepts it, or it authoritatively rejects it
// (rejected wraps ErrIdentityRejected).
type identityStatus struct {
	accepted            bool
	enrollmentExpiresAt time.Time // accepted only
	rejected            error
	expectedIssuerSPKI  string // rejected after a client CA rotation
}

// checkExistingIdentityLocked asks the gateway whether it still accepts an
// installed same-origin identity. It returns an error, and the caller keeps
// the identity, whenever the answer is not authoritative.
//
// It uses read-only GET /gw/v1/capabilities as the mTLS liveness probe so
// checking an active enrollment never issues a leaf or charges the renewal
// throttle.
func checkExistingIdentityLocked(
	ctx context.Context,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	bootstrapToken string,
	tokenErr error,
	nowFn func() time.Time,
) (identityStatus, error) {
	now := nowFn().UTC()

	// Only the signed leaf certificate's expiry establishes local expiry.
	if !now.Before(existing.NotAfter) {
		return identityStatus{rejected: &identityRejectedError{reason: ErrCertificateExpired}}, nil
	}

	capsResp, probeErr := probeActiveIdentityMTLS(ctx, existing, endpoint, nowFn)
	if probeErr == nil {
		if capsResp.PrincipalID != existing.Record.PrincipalID ||
			capsResp.Name != existing.Record.Name ||
			capsResp.Client != existing.Record.Client {
			return identityStatus{}, errors.New("active enrollment probe returned mismatched identity; keeping current workspace state")
		}
		return identityStatus{accepted: true, enrollmentExpiresAt: capsResp.EnrollmentExpiresAt}, nil
	}

	var apiErr *RemoteAPIError
	if errors.As(probeErr, &apiErr) {
		switch {
		case apiErr.Status == http.StatusUnauthorized && (apiErr.Code == "unauthorized" || apiErr.Code == "issuer_changed"):
			// Pinned 401 (no acceptable client cert requested or issuer
			// changed): only the separate bootstrap issuer check can tell.
			return runIssuerRotationBootstrapCheck(ctx, existing, endpoint, bootstrapToken, tokenErr, nowFn)
		case apiErr.rejectsIdentity():
			// Authoritative enrollment-specific status+code. Generic 403
			// identity_inactive is excluded so a transient namespace fence
			// or authority check never replaces a valid same-issuer identity.
			return identityStatus{rejected: &identityRejectedError{reason: apiErr}}, nil
		case apiErr.Status == http.StatusUpgradeRequired:
			return identityStatus{}, apiErr
		case apiErr.Status == http.StatusServiceUnavailable:
			// Locked, store_fenced, unavailable, issuer_unavailable, or 503
			// certificate_expired are NEVER proof that the existing identity is dead.
			return identityStatus{}, fmt.Errorf("cannot verify existing enrollment while gateway is unavailable (%w); keeping current workspace state", apiErr)
		default:
			return identityStatus{}, fmt.Errorf("cannot verify existing enrollment (%w); keeping current workspace state", apiErr)
		}
	}

	// Non-HTTP error: server-certificate verification failures, local proxy
	// configuration errors, and caller cancellation/timeouts never enter the
	// server-only issuer check. Any other mTLS failure queries the gateway's
	// current client issuer SPKI over a separate server-only pinned connection
	// and permits replacement only on a verified issuer mismatch.
	if isServerCertError(probeErr) ||
		errors.Is(probeErr, context.Canceled) ||
		errors.Is(probeErr, context.DeadlineExceeded) {
		return identityStatus{}, fmt.Errorf("cannot verify existing enrollment: %w; keeping current workspace state", probeErr)
	}
	if _, isProxyErr := proxyConfigErrorMessage(probeErr); isProxyErr {
		return identityStatus{}, fmt.Errorf("cannot verify existing enrollment: %w; keeping current workspace state", probeErr)
	}

	return runIssuerRotationBootstrapCheck(ctx, existing, endpoint, bootstrapToken, tokenErr, nowFn)
}

// probeActiveIdentityMTLS probes GET /gw/v1/capabilities over a fresh pinned
// mTLS connection.
func probeActiveIdentityMTLS(
	ctx context.Context,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	nowFn func() time.Time,
) (CapabilitiesResponse, error) {
	mtlsClient, err := tlsutil.NewPinnedGatewayHTTPClient(
		endpoint.Origin,
		endpoint.ServerPins,
		endpoint.ProxyDialer,
		tlsutil.PinnedHTTPClientOptions{
			ClientCert:     &existing.ClientTLSCert,
			Now:            nowFn,
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return CapabilitiesResponse{}, fmt.Errorf("create mTLS probe client: %w", err)
	}
	defer mtlsClient.CloseIdleConnections()

	return getCapabilities(ctx, mtlsClient, endpoint.Origin.Canonical)
}

func runIssuerRotationBootstrapCheck(
	ctx context.Context,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	bootstrapToken string,
	tokenErr error,
	nowFn func() time.Time,
) (identityStatus, error) {
	if tokenErr != nil {
		return identityStatus{}, fmt.Errorf("cannot check whether the gateway's client CA changed: %w; keeping current workspace state", tokenErr)
	}
	// Distinct server-only pinned HTTPS connection (never sends client cert).
	checkClient, err := tlsutil.NewPinnedGatewayHTTPClient(
		endpoint.Origin,
		endpoint.ServerPins,
		endpoint.ProxyDialer,
		tlsutil.PinnedHTTPClientOptions{
			Now:            nowFn,
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return identityStatus{}, fmt.Errorf("create pinned bootstrap check client: %w", err)
	}
	defer checkClient.CloseIdleConnections()

	checkResp, err := postEnrollCheck(ctx, checkClient, endpoint.Origin.Canonical, bootstrapToken, enrollproto.CheckRequest{
		Origin: endpoint.Origin.Canonical,
	})
	if err != nil {
		return identityStatus{}, fmt.Errorf("bootstrap issuer check failed: %w; keeping current workspace state", err)
	}
	if checkResp.Origin != endpoint.Origin.Canonical {
		return identityStatus{}, errors.New("bootstrap issuer check returned mismatched origin; keeping current workspace state")
	}
	if _, err := agentpki.ValidateSPKIDigest(checkResp.IssuerSPKI); err != nil {
		return identityStatus{}, errors.New("bootstrap issuer check returned malformed issuer SPKI; keeping current workspace state")
	}
	if agentpki.EqualSPKIDigest(checkResp.IssuerSPKI, existing.Record.IssuerSPKI) {
		return identityStatus{}, fmt.Errorf("workspace identity (%s) uses the current gateway issuer and cannot be replaced; keeping current workspace state", existing.Record.Name)
	}
	return identityStatus{
		rejected:           &identityRejectedError{reason: ErrIssuerRotated},
		expectedIssuerSPKI: checkResp.IssuerSPKI,
	}, nil
}

// enrollBeforeExec enrolls before gw starts a tool whose gw helpers run
// without the bootstrap token: gw strips GW_CLIENT_TOKEN(_FILE) from every
// child, so git's gw --gw-ssh and gw -Y sign helpers and the AWS
// credential_process helper cannot enroll themselves. It enrolls (see
// autoEnroll) only when GW_ORIGIN and a bootstrap token are set and the
// local state shows no usable enrollment: none at all, or a certificate that
// expired. With whenNone false it leaves a working tree without any
// workspace alone. It does not contact the gateway otherwise, so a usable
// identity costs nothing. A rejection only the gateway can report (client
// cut off, client CA rotated) is reported by the helper that meets it, with
// the remedy gw init.
func enrollBeforeExec(ctx context.Context, opts SessionOptions, whenNone bool) (bool, error) {
	getenv := defaultGetenv(opts.Getenv)
	if getenv(EnvOrigin) == "" {
		return false, nil
	}
	if _, err := LoadBootstrapToken(getenv); errors.Is(err, ErrNoBootstrapToken) {
		return false, nil
	}
	cause := localEnrollmentProblem(ctx, opts)
	if cause == nil || !whenNone && errors.Is(cause, ErrWorkspaceNotFound) {
		return false, nil
	}
	return true, autoEnrollWithOptions(ctx, opts, cause, true)
}

// enrollBeforeExecOrWarn is enrollBeforeExec for a command that works
// without the gateway: a failure only prints a warning on opts.Notices
// (stderr by default). It returns whether an enrollment was attempted and
// only the context's error.
func enrollBeforeExecOrWarn(ctx context.Context, opts SessionOptions, whenNone bool) (bool, error) {
	attempted, err := enrollBeforeExec(ctx, opts, whenNone)
	if err == nil {
		return attempted, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return attempted, ctxErr
	}
	notices := opts.Notices
	if notices == nil {
		notices = os.Stderr
	}
	var (
		pubErr    *postPublishError
		commitErr *LocalCommitError
	)
	if errors.As(err, &pubErr) || errors.As(err, &commitErr) || errors.Is(err, ErrDurabilityUncertain) {
		fmt.Fprintf(notices, "gw: warning: %s\n", FormatClientError(err))
		return attempted, nil
	}
	fmt.Fprintf(notices, "gw: warning: could not enroll with the gateway (%s)\n", FormatClientError(err))
	return attempted, nil
}

// localEnrollmentProblem reports, from local state only, why the workspace
// has no usable enrollment for GW_ORIGIN: ErrWorkspaceNotFound,
// ErrNotEnrolled or ErrCertificateExpired. It returns nil when the
// enrollment looks usable, and for any state automatic enrollment must not
// touch (invalid state, an enrollment for another origin).
func localEnrollmentProblem(ctx context.Context, opts SessionOptions) error {
	endpoint, err := LoadEndpointConfig(defaultGetenv(opts.Getenv))
	if err != nil {
		return nil
	}
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
		return err
	}
	if err != nil {
		return nil
	}
	defer ws.Close()
	gen, err := ws.LoadCurrentGenerationContext(ctx)
	if errors.Is(err, ErrNotEnrolled) {
		return err
	}
	if err != nil || gen.Record.Origin != endpoint.Origin.Canonical {
		return nil
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if !nowFn().Before(gen.NotAfter) {
		return ErrCertificateExpired
	}
	return nil
}

// discoverOrEnroll finds the workspace for a command that needs the gateway,
// enrolling first (see autoEnroll) when there is none.
func discoverOrEnroll(ctx context.Context, opts SessionOptions) (*Workspace, error) {
	ws, _, err := discoverOrEnrollTracked(ctx, opts)
	return ws, err
}

func discoverOrEnrollTracked(ctx context.Context, opts SessionOptions) (*Workspace, bool, error) {
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if !(errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled)) || opts.ExpectedGeneration != "" || opts.nativeWhenNotEnrolled {
		return ws, false, err
	}
	if err := autoEnroll(ctx, opts, err); err != nil {
		return nil, false, err
	}
	ws, err = DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	return ws, err == nil, err
}

// autoEnroll runs Init for a command that needs the gateway and found no
// usable enrollment (cause): none at all, or one the gateway rejects. It
// needs a bootstrap token; without one it returns cause unchanged. It
// prints one line on opts.Notices (stderr by default) naming the identity
// the gateway assigned, and nothing when Init kept an identity (another gw
// process enrolled meanwhile). Init's rules apply: an enrollment for another
// origin or a rejected one in a parent directory is never replaced here.
func autoEnroll(ctx context.Context, opts SessionOptions, cause error) error {
	return autoEnrollWithOptions(ctx, opts, cause, false)
}

func autoEnrollWithOptions(ctx context.Context, opts SessionOptions, cause error, keepLocalUsable bool) error {
	if _, err := LoadBootstrapToken(opts.Getenv); err != nil {
		if errors.Is(err, ErrNoBootstrapToken) {
			return cause
		}
		return err
	}
	notices := opts.Notices
	if notices == nil {
		notices = os.Stderr
	}
	warnings := opts.Warnings
	if warnings == nil {
		warnings = notices
	}
	res, err := Init(ctx, InitOptions{
		Cwd:              opts.Cwd,
		Getenv:           opts.Getenv,
		Now:              opts.Now,
		Warnings:         warnings,
		LeftoverReported: opts.LeftoverReported,
		keepLocalUsable:  keepLocalUsable,
	})
	if err != nil {
		return err
	}
	if line := EnrollmentNotice(res); line != "" {
		fmt.Fprintln(notices, line)
	}
	return nil
}

// EnrollmentNotice is the line gw prints after Init enrolled or replaced an
// identity, and "" when Init kept the existing one.
func EnrollmentNotice(res InitResult) string {
	name := SanitizeDisplayText(res.Name)
	switch res.Outcome {
	case InitEnrolled:
		return fmt.Sprintf("gw: enrolled with the gateway as %s", name)
	case InitReplaced:
		prev := SanitizeDisplayText(res.PreviousName)
		if errors.Is(res.ReplacedBecause, ErrOriginMismatch) {
			return fmt.Sprintf("gw: replaced %s (enrolled with %s); enrolled with the gateway as %s",
				prev, SanitizeDisplayText(res.PreviousOrigin), name)
		}
		return fmt.Sprintf("gw: the gateway no longer accepts %s (%s); enrolled as %s",
			prev, rejectionText(res.ReplacedBecause), name)
	default:
		return ""
	}
}
