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
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"golang.org/x/sys/unix"
)

var (
	// ErrIdentityRejected reports that Bxtion no longer accepts the
	// workspace identity: the enrollment expired, its client was cut off or
	// removed, or its certificate expired or was issued by a client CA the
	// Bxtion has since rotated. gw init (and automatic enrollment) replace
	// such an identity.
	ErrIdentityRejected = errors.New("this identity is no longer accepted by Bxtion")

	// ErrIssuerRotated reports that Bxtion's client CA differs from the
	// one that issued the workspace identity.
	ErrIssuerRotated = errors.New("the Bxtion client CA changed")

	// ErrReplaceRequired reports an enrollment that gw init replaces only
	// with --replace: one for another Bxtion origin, or one found in a
	// parent directory that Bxtion rejects.
	ErrReplaceRequired = errors.New("enrollment needs an explicit replace")

	// ErrDurabilityUncertain reports that a new workspace or generation was
	// published at its destination, but syncing the enclosing directory failed
	// so crash durability is uncertain. The published state is kept intact.
	ErrDurabilityUncertain = errors.New("workspace published but directory sync failed (durability uncertain)")

	// ErrLocalCommit indicates Bxtion accepted enrollment, but committing
	// or syncing the workspace state locally failed.
	ErrLocalCommit = errors.New("local workspace commit failed after Bxtion accepted enrollment")

	// ErrCreatedDirNotOwnerReadable indicates a newly created private
	// workspace directory could not be opened by its owner (typically due to
	// a restrictive umask stripping owner read/execute bits).
	ErrCreatedDirNotOwnerReadable = errors.New("newly created directory is not readable by owner")
)

// LocalCommitError describes a local filesystem commit or sync failure that
// occurred after Bxtion already accepted enrollment. It names the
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
		recovery = localCommitRecovery(e.WorkspacePath, e.Published, e.Err)
	}
	return fmt.Sprintf("Bxtion accepted enrollment, but %s for %s failed (%s); %s; %s",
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

func localCommitRecovery(wsPath string, published bool, err error) string {
	if published {
		return "verify with \"bx status\""
	}
	switch {
	case errors.Is(err, ErrCreatedDirNotOwnerReadable):
		return "fix umask (mode 0700/0600 required) and re-run \"bx init\""
	case errors.Is(err, syscall.EEXIST), errors.Is(err, syscall.ENOTEMPTY):
		return fmt.Sprintf("inspect %s and re-run \"bx init\" or set %s to a different directory", wsPath, EnvDir)
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return fmt.Sprintf("free disk space for %s and re-run \"bx init\"", wsPath)
	case errors.Is(err, syscall.EROFS), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return fmt.Sprintf("fix filesystem permissions for %s and re-run \"bx init\" (or set %s to a different directory)", wsPath, EnvDir)
	default:
		return fmt.Sprintf("inspect %s and re-run \"bx init\" (or set %s to a different directory)", wsPath, EnvDir)
	}
}

type commitStep int

const (
	commitStepNone commitStep = iota
	commitStepWriteGenRecord
	commitStepWriteGenKey
	commitStepCreateGenDir
	commitStepCreateGensDir
	commitStepCreateWorkspaceLock
	commitStepWriteFormatMarker
	commitStepSyncGenDir
	commitStepSyncGensDir
	commitStepPublishCurrentPointer
)

func (s commitStep) String() string {
	switch s {
	case commitStepWriteGenRecord:
		return "write generation record"
	case commitStepWriteGenKey:
		return "write generation key"
	case commitStepCreateGenDir:
		return "create generation directory"
	case commitStepCreateGensDir:
		return "create gens directory"
	case commitStepCreateWorkspaceLock:
		return "create workspace lock"
	case commitStepWriteFormatMarker:
		return "write workspace format marker"
	case commitStepSyncGenDir:
		return "sync generation directory"
	case commitStepSyncGensDir:
		return "sync gens directory"
	case commitStepPublishCurrentPointer:
		return "publish current pointer"
	default:
		return ""
	}
}

type commitStepError struct {
	Step commitStep
	Err  error
}

func (e *commitStepError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Step.String()
}

func (e *commitStepError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func wrapCommitStep(step commitStep, err error) error {
	if err == nil {
		return nil
	}
	return &commitStepError{Step: step, Err: err}
}

func commitOpFromErr(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	var stepErr *commitStepError
	if errors.As(err, &stepErr) {
		if op := stepErr.Step.String(); op != "" {
			return op
		}
	}
	return fallback
}

func postPublishDurabilityError(op, wsPath, genID, name string, cause error) error {
	return &postPublishError{
		err: &LocalCommitError{
			Operation:     op,
			WorkspacePath: wsPath,
			Published:     true,
			Recovery:      fmt.Sprintf("workspace generation %s (%s) is present on disk; verify with \"bx status\"", genID, SanitizeDisplayText(name)),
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
	// ReplaceOtherOrigin: the enrollment is for a different Bxtion origin.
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
	Rejection     error  // why Bxtion rejects it (ReplaceInherited only)
}

func (e *ReplaceRequiredError) Error() string {
	switch e.Reason {
	case ReplaceOtherOrigin:
		return fmt.Sprintf("%s holds the enrollment %s for %s, not for %s (%s); run \"bx init --replace\" to replace it, or set %s to a different directory to keep it",
			e.WorkspacePath, e.Name, e.Origin, e.Configured, EnvOrigin, EnvDir)
	default:
		return fmt.Sprintf("Bxtion no longer accepts %s (%s), and its enrollment is in the parent directory %s; run \"bx init --replace\" to replace it there, or set %s to a different directory",
			e.Name, rejectionText(e.Rejection), e.WorkspacePath, EnvDir)
	}
}

func (e *ReplaceRequiredError) Unwrap() error            { return ErrReplaceRequired }
func (e *ReplaceRequiredError) hasRemediationHint() bool { return true }

// identityRejectedError carries the reason Bxtion rejected an identity.
type identityRejectedError struct {
	reason error
}

func (e *identityRejectedError) Error() string {
	return ErrIdentityRejected.Error() + " (" + rejectionText(e.reason) + ")"
}

func (e *identityRejectedError) Unwrap() []error { return []error{ErrIdentityRejected, e.reason} }

// rejectionText renders why Bxtion rejects an identity as a short,
// gw-authored phrase.
func rejectionText(reason error) string {
	var apiErr *RemoteAPIError
	switch {
	case errors.Is(reason, ErrCertificateExpired):
		return "its certificate expired"
	case errors.Is(reason, ErrIssuerRotated):
		return "Bxtion's client CA changed"
	case errors.As(reason, &apiErr) && apiErr.Code == errcode.ClientDisabled.String():
		return "its client was cut off or removed"
	case errors.As(reason, &apiErr) && apiErr.Code == errcode.EnrollmentExpired.String():
		return "its enrollment expired"
	case errors.As(reason, &apiErr) && apiErr.Code == errcode.IssuerChanged.String():
		return "Bxtion's client CA changed"
	case errors.As(reason, &apiErr) && apiErr.Code == errcode.CertificateExpired.String():
		return "its certificate expired"
	default:
		return "rejected by Bxtion"
	}
}

// needsEnrollment reports whether a session failed because the workspace has
// no enrollment or Bxtion rejects it, which enrolling repairs.
func needsEnrollment(err error) bool {
	return errors.Is(err, ErrNotEnrolled) ||
		errors.Is(err, ErrCertificateExpired) ||
		errors.Is(err, ErrIdentityRejected)
}

// InitOptions configures Init (gw init [--replace]) and automatic enrollment.
type InitOptions struct {
	Cwd string
	// Replace allows replacing an enrollment for another Bxtion origin, or
	// one in a parent directory that Bxtion rejects. An identity the
	// Bxtion accepts is never replaced.
	Replace          bool
	Getenv           GetenvFunc
	Now              func() time.Time
	Warnings         io.Writer     // optional destination for cleanup warnings
	LeftoverReported *atomic.Bool  // optional per-invocation guard so leftovers are scanned at most once
	LegacyWarner     *LegacyWarner // optional deduplicator for legacy alias warnings
	// keepLocalUsable skips Bxtion liveness probe when an existing
	// same-origin leaf is already locally unexpired. Used only by pre-exec
	// enrollment so processes losing a first-use lock race reuse the winner's
	// identity with zero Bxtion requests.
	keepLocalUsable bool
}

// InitOutcome says what Init did.
type InitOutcome int

const (
	// InitEnrolled: the workspace had no enrollment and now has one.
	InitEnrolled InitOutcome = iota + 1
	// InitKept: Bxtion accepts the existing identity; nothing changed.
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

// Init makes sure the workspace is enrolled with the configured Bxtion,
// which chooses the agent's name. It never replaces an identity Bxtion
// accepts: then it reports that identity and changes nothing (InitKept).
//
// With no enrollment, it enrolls with the bootstrap token (InitEnrolled). An
// enrollment Bxtion rejects is replaced (InitReplaced) when the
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
// a *ReplaceRequiredError: one for a different Bxtion origin, and a rejected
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
		return nil, GenerationRecord{}, time.Time{}, fmt.Errorf("create pinned Bxtion client: %w", err)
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

// initNewWorkspace enrolls into a missing or empty stateDir:
//  1. Lock the validated parent directory, revalidate that parentDir still
//     matches its descriptor, and inspect stateDir read-only. If another init
//     already published an enrolled workspace while we waited, adopt it. If
//     stateDir is a non-empty incomplete directory, refuse without writing.
//  2. Generate keys and perform POST /gw/v1/enroll entirely in memory (no
//     staging directory exists on disk during any network or lock wait).
//  3. After Bxtion accepts, build the full workspace in a private sibling
//     stage and atomically rename it into place (RENAME_NOREPLACE / RENAME_EXCL
//     for a missing destination; plain renameat(2) onto an empty directory),
//     sync the parent, release the parent lock, and verify via normal discovery.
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
	// opening or modifying stateDir.
	if err := verifyDirPathMatchesStat(parentDir, false, parentSt, false); err != nil {
		return InitResult{}, err
	}

	// Recheck stateDir under the parent directory lock:
	//   - missing: stage and publish via RENAME_NOREPLACE / RENAME_EXCL;
	//   - empty 0700 dir: stage and atomically replace via renameat(2);
	//   - already enrolled (another concurrent init won): release parentLock and adopt;
	//   - any other non-empty dir: refuse cleanly without modifying anything.
	replaceEmpty := false
	existingFD, _, openErr := openDirNoFollow(stateDir, true)
	if openErr == nil {
		ws := &Workspace{Path: stateDir, dirFD: existingFD}
		enrolled, enrollErr := ws.hasEnrolledLayout()
		if enrollErr != nil {
			_ = ws.Close()
			return InitResult{}, enrollErr
		}
		if enrolled {
			unlockParent()
			lock, existing, err := lockAndLoadEnrollment(ctx, ws)
			if err != nil {
				_ = ws.Close()
				return InitResult{}, err
			}
			if existing == nil {
				rejectErr := ws.rejectNonWorkspaceDirError()
				_ = lock.Unlock()
				_ = ws.Close()
				return InitResult{}, rejectErr
			}
			return initExistingWorkspace(ctx, ws, lock, existing, endpoint, token, nil, opts, nowFn)
		}
		empty, emptyErr := ws.isEmptyDir()
		if emptyErr != nil {
			_ = ws.Close()
			return InitResult{}, emptyErr
		}
		if !empty {
			rejectErr := ws.rejectNonWorkspaceDirError()
			_ = ws.Close()
			return InitResult{}, rejectErr
		}
		_ = ws.Close()
		if migratedErr := checkExplicitMigratedSibling(stateDir); migratedErr != nil {
			return InitResult{}, migratedErr
		}
		replaceEmpty = true
	} else if !errors.Is(openErr, os.ErrNotExist) {
		return InitResult{}, openErr
	} else if migratedErr := checkExplicitMigratedSibling(stateDir); migratedErr != nil {
		return InitResult{}, migratedErr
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
			Recovery:      fmt.Sprintf("re-run \"bx init\" at the new path (or set %s)", EnvDir),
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
	// current, fsync, and publish atomically.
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
	cleanupStage := func(causeErr error) string {
		cleanErr := removeStageDirFunc(parentFD, staged)
		staged.Close()
		var retained []string
		var rf *retainedFileError
		if errors.As(causeErr, &rf) {
			rfPath := filepath.Join(stagePath, rf.name)
			if rf.name == keyFilename || rf.name == recordFilename {
				rfPath = filepath.Join(stagePath, gensDirName, genID, rf.name)
			}
			retained = append(retained, rfPath)
		}
		if cleanErr != nil {
			if opts.Warnings != nil {
				fmt.Fprintf(opts.Warnings, "bx: warning: could not remove temporary enrollment directory %s (%s)\n",
					SanitizeDisplayText(stagePath), FormatClientError(cleanErr))
			}
			retained = append(retained, stagePath)
		} else if len(retained) > 0 && opts.Warnings != nil {
			fmt.Fprintf(opts.Warnings, "bx: warning: could not remove temporary file %s (%s)\n",
				SanitizeDisplayText(retained[0]), FormatClientError(rf.cleanErr))
		}
		return strings.Join(retained, ", ")
	}

	if err := initStageLayoutTracked(staged, stagePath); err != nil {
		ret := cleanupStage(err)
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
		ret := cleanupStage(err)
		return InitResult{}, &LocalCommitError{
			Operation:     commitOpFromErr(err, "stage workspace generation"),
			WorkspacePath: stateDir,
			Published:     false,
			RetainedPath:  ret,
			Err:           err,
		}
	}
	if err := fsyncDirFunc(stageFD); err != nil {
		ret := cleanupStage(nil)
		return InitResult{}, &LocalCommitError{
			Operation:     "sync staging workspace directory",
			WorkspacePath: stateDir,
			Published:     false,
			RetainedPath:  ret,
			Err:           fmt.Errorf("fsync staging workspace: %w", err),
		}
	}

	renamed, mismatch, pubErr := publishStageDirAt(parentFD, parentDir, stateDir, stageName, stageSt, replaceEmpty)
	if !renamed {
		if mismatch {
			staged.Close()
			return InitResult{}, &LocalCommitError{
				Operation:     "publish workspace directory",
				WorkspacePath: stateDir,
				Published:     false,
				RetainedPath:  stagePath,
				Recovery:      fmt.Sprintf("inspect %s and %s before re-running \"bx init\"", stagePath, stateDir),
				Err:           pubErr,
			}
		}
		ret := cleanupStage(pubErr)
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

	// Rename succeeded: ALWAYS attempt the parent sync and keep the published
	// workspace even if post-rename verification returned an error.
	syncErr := fsyncParentDirFunc(parentFD)
	unlockParent()
	if syncErr != nil {
		return res, postPublishDurabilityError("sync parent directory", stateDir, loaded.ID, loaded.Record.Name, syncErr)
	}
	if pubErr != nil {
		if mismatch {
			return res, &postPublishError{err: pubErr}
		}
		return res, &postPublishError{
			err: &LocalCommitError{
				Operation:     "verify published workspace directory",
				WorkspacePath: stateDir,
				Published:     true,
				Recovery:      fmt.Sprintf("workspace generation %s (%s) is present on disk; verify with \"bx status\"", loaded.ID, SanitizeDisplayText(loaded.Record.Name)),
				Err:           pubErr,
			},
		}
	}

	if afterEnrollPublishHook != nil {
		afterEnrollPublishHook()
	}
	if err := verifyWorkspaceAfterInit(ctx, opts.Cwd, defaultGetenv(opts.Getenv), stateDir, loaded.ID, stageSt, true); err != nil {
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
			fmt.Sprintf("workspace was published at %s (generation %s), but verification failed (%s); verify with bx status",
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
	warnLegacyWorkspaceOnce(ws, opts.LegacyWarner, opts.Warnings)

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

	// Read-only check before contacting Bxtion: refuse if prior cleanup
	// still cannot remove retired generations, without deleting anything until
	// after Bxtion accepts and the new generation is published.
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
		recov := fmt.Sprintf("re-run \"bx init\" at the new path (or set %s)", EnvDir)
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
		fmt.Fprintf(opts.Warnings, "bx: warning: could not remove old workspace identities (%s)\n", FormatClientError(err))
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

// resolveInitTarget locates an already-enrolled workspace (returning ws, lock,
// and existing with createDir=="") or returns createDir!="" so initNewWorkspace
// handles missing, empty, or partial targets under the parent lock.
func resolveInitTarget(ctx context.Context, cwd string, getenv GetenvFunc) (*Workspace, *WorkspaceLock, *LoadedGeneration, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, "", err
	}
	inspectDirect := func(target string) (*Workspace, *WorkspaceLock, *LoadedGeneration, string, error) {
		dirFD, _, err := openDirNoFollow(target, true)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, target, nil
		}
		if err != nil {
			return nil, nil, nil, "", err
		}
		ws := &Workspace{Path: target, dirFD: dirFD}
		enrolled, enrollErr := ws.hasEnrolledLayout()
		if enrollErr != nil {
			_ = ws.Close()
			return nil, nil, nil, "", enrollErr
		}
		if !enrolled {
			// Empty directory or incomplete layout: always route through
			// initNewWorkspace under the parent lock (never skip parentLock
			// because a marker or lock is visible).
			_ = ws.Close()
			return nil, nil, nil, target, nil
		}
		lock, existing, err := lockAndLoadEnrollment(ctx, ws)
		if err != nil {
			_ = ws.Close()
			return nil, nil, nil, "", err
		}
		if existing == nil {
			_ = lock.Unlock()
			_ = ws.Close()
			return nil, nil, nil, target, nil
		}
		return ws, lock, existing, "", nil
	}

	if envDir := getenv(EnvDir); envDir != "" {
		if err := validateCleanAbsPath(envDir); err != nil {
			return nil, nil, nil, "", safeWrap(fmt.Sprintf("%s must be a clean absolute path", EnvDir), err)
		}
		ws, lock, existing, createDir, err := inspectDirect(envDir)
		if err == nil && createDir != "" {
			if isMissingOrEmptyDir(envDir) {
				if migratedErr := checkExplicitMigratedSibling(envDir); migratedErr != nil {
					return nil, nil, nil, "", migratedErr
				}
			}
		}
		return ws, lock, existing, createDir, err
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

	cand, legacy, found, err := walkForStateDir(startDir, ceilings)
	if err != nil {
		return nil, nil, nil, "", err
	}
	own := filepath.Join(startDir, DefaultStateDirName)
	const maxLegacyMigrationRetries = 3
	for attempt := 0; attempt < maxLegacyMigrationRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, "", err
		}
		if !found {
			return nil, nil, nil, own, nil
		}
		if cand == own {
			return inspectDirect(own)
		}

		// Candidate in a parent directory (or legacy .gw in cwd): inspect read-only
		// without modifying it. Empty directories are passed over so new enrollments
		// create <cwd>/.bx without touching a legacy .gw.
		ws, err := openInheritedWorkspace(cand)
		if errors.Is(err, errNoInheritedWorkspace) {
			if legacy && attempt+1 < maxLegacyMigrationRetries {
				nextCand, nextLegacy, nextFound, levelErr := inspectStateDirAtLevel(filepath.Dir(cand))
				if levelErr != nil {
					return nil, nil, nil, "", levelErr
				}
				if nextFound && nextCand != cand {
					cand, legacy = nextCand, nextLegacy
					continue
				}
			}
			return nil, nil, nil, own, nil
		}
		if err != nil {
			return nil, nil, nil, "", err
		}
		ws.Inherited = filepath.Dir(cand) != startDir
		ws.LegacyStateDir = legacy
		lock, existing, err := lockAndLoadEnrollment(ctx, ws)
		if err != nil {
			_ = ws.Close()
			return nil, nil, nil, "", err
		}
		if existing != nil {
			return ws, lock, existing, "", nil
		}
		rejectErr := ws.rejectNonWorkspaceDirError()
		_ = lock.Unlock()
		_ = ws.Close()
		return nil, nil, nil, "", rejectErr
	}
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

// identityStatus is what the configured Bxtion says about an existing
// same-origin identity: it accepts it, or it authoritatively rejects it
// (rejected wraps ErrIdentityRejected).
type identityStatus struct {
	accepted            bool
	enrollmentExpiresAt time.Time // accepted only
	rejected            error
	expectedIssuerSPKI  string // rejected after a client CA rotation
}

// checkExistingIdentityLocked asks Bxtion whether it still accepts an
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
		case apiErr.Status == http.StatusUnauthorized && (apiErr.Code == errcode.Unauthorized.String() || apiErr.Code == errcode.IssuerChanged.String()):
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
			return identityStatus{}, fmt.Errorf("cannot verify existing enrollment while Bxtion is unavailable (%w); keeping current workspace state", apiErr)
		default:
			return identityStatus{}, fmt.Errorf("cannot verify existing enrollment (%w); keeping current workspace state", apiErr)
		}
	}

	// Non-HTTP error: server-certificate verification failures, local proxy
	// configuration errors, and caller cancellation/timeouts never enter the
	// server-only issuer check. Any other mTLS failure queries Bxtion's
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
		return identityStatus{}, fmt.Errorf("cannot check whether Bxtion's client CA changed: %w; keeping current workspace state", tokenErr)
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
		return identityStatus{}, fmt.Errorf("workspace identity (%s) uses the current Bxtion issuer and cannot be replaced; keeping current workspace state", existing.Record.Name)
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
// workspace alone. It does not contact Bxtion otherwise, so a usable
// identity costs nothing. A rejection only Bxtion can report (client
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
// without Bxtion: a failure only prints a warning on opts.Notices
// (stderr by default). It returns whether an enrollment was attempted,
// whether enrollment failed without producing a usable workspace on disk
// (so callers fall back to offline wiring instead of mutating an expired
// generation), and only the context's error.
func enrollBeforeExecOrWarn(ctx context.Context, opts SessionOptions, whenNone bool) (attempted bool, failed bool, ctxErr error) {
	attempted, err := enrollBeforeExec(ctx, opts, whenNone)
	if err == nil {
		return attempted, false, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return attempted, true, cerr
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
		fmt.Fprintf(notices, "bx: warning: %s\n", FormatClientError(err))
		// When the new identity was published and only directory sync failed,
		// the published workspace is usable for wiring.
		return attempted, !errors.Is(err, ErrDurabilityUncertain), nil
	}
	fmt.Fprintf(notices, "bx: warning: could not enroll with Bxtion (%s)\n", FormatClientError(err))
	return attempted, true, nil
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

// discoverOrEnroll finds the workspace for a command that needs Bxtion,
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

// autoEnroll runs Init for a command that needs Bxtion and found no
// usable enrollment (cause): none at all, or one Bxtion rejects. It
// needs a bootstrap token; without one it returns cause unchanged. It
// prints one line on opts.Notices (stderr by default) naming the identity
// Bxtion assigned, and nothing when Init kept an identity (another gw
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
		LegacyWarner:     opts.LegacyWarner,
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
		return fmt.Sprintf("bx: enrolled with Bxtion as %s", name)
	case InitReplaced:
		prev := SanitizeDisplayText(res.PreviousName)
		if errors.Is(res.ReplacedBecause, ErrOriginMismatch) {
			return fmt.Sprintf("bx: replaced %s (enrolled with %s); enrolled with Bxtion as %s",
				prev, SanitizeDisplayText(res.PreviousOrigin), name)
		}
		return fmt.Sprintf("bx: Bxtion no longer accepts %s (%s); enrolled as %s",
			prev, rejectionText(res.ReplacedBecause), name)
	default:
		return ""
	}
}
