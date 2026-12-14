package gwclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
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
	Replace  bool
	Getenv   GetenvFunc
	Now      func() time.Time
	Warnings io.Writer // optional destination for cleanup warnings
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
func Init(ctx context.Context, opts InitOptions) (_ InitResult, err error) {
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
	ws, lock, existing, err := openInitWorkspace(ctx, opts.Cwd, getenv, tokenErr == nil)
	if errors.Is(err, ErrWorkspaceNotFound) && tokenErr != nil {
		return InitResult{}, tokenErr
	}
	if err != nil {
		return InitResult{}, err
	}
	defer ws.Close()
	defer lock.Unlock()
	defer func() {
		// A workspace created for this enrollment goes away when it fails,
		// so a failed first gw init (or automatic enrollment before git)
		// leaves no empty .gw behind.
		if err != nil {
			_ = ws.removeCreatedLocked()
		}
	}()

	// Leave room for only one new stage. Refuse before contacting the
	// gateway if prior cleanup still cannot remove retired generations.
	if err := ws.pruneGenerationsLocked(); err != nil {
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
			return InitResult{
				Outcome:       InitKept,
				WorkspacePath: ws.Path,
				Generation:    existing.ID,
				Origin:        existing.Record.Origin,
				Name:          existing.Record.Name,
				Client:        existing.Record.Client,
				PrincipalID:   existing.Record.PrincipalID,
				NotBefore:     existing.NotBefore,
				NotAfter:      existing.NotAfter,
			}, nil
		} else {
			status, err := checkExistingIdentityLocked(ctx, existing, endpoint, token, tokenErr, nowFn)
			if err != nil {
				return InitResult{}, err
			}
			if status.accepted {
				return InitResult{
					Outcome:             InitKept,
					WorkspacePath:       ws.Path,
					Generation:          existing.ID,
					Origin:              existing.Record.Origin,
					Name:                existing.Record.Name,
					Client:              existing.Record.Client,
					PrincipalID:         existing.Record.PrincipalID,
					NotBefore:           existing.NotBefore,
					NotAfter:            existing.NotAfter,
					EnrollmentExpiresAt: status.enrollmentExpiresAt,
				}, nil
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

	// Generate fresh ML-DSA-65 private key and PKCS#10 CSR.
	privKey, keyPEM, err := generateMLDSA65Key()
	if err != nil {
		return InitResult{}, err
	}
	csrPEM, err := agentpki.CreateCSR(privKey)
	if err != nil {
		return InitResult{}, fmt.Errorf("create enrollment CSR: %w", err)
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
		return InitResult{}, fmt.Errorf("create pinned gateway client: %w", err)
	}
	defer bootstrapClient.CloseIdleConnections()

	enrollResp, err := postEnroll(ctx, bootstrapClient, endpoint.Origin.Canonical, token, enrollproto.EnrollRequest{
		Origin:             endpoint.Origin.Canonical,
		CSR:                string(csrPEM),
		ExpectedIssuerSPKI: expectedIssuerSPKI,
	})
	if err != nil {
		return InitResult{}, err
	}

	rec, enrollmentExpiresAt, err := verifyAndBuildEnrollRecord(enrollResp, endpoint.Origin.Canonical, expectedIssuerSPKI, privKey.PublicKey(), nowFn().UTC())
	if err != nil {
		return InitResult{}, err
	}

	genID, err := newGenerationID()
	if err != nil {
		return InitResult{}, err
	}
	loaded, err := ws.stageAndPublishGenerationLocked(genID, keyPEM, rec)
	if err != nil {
		return InitResult{}, err
	}

	if err := ws.pruneGenerationsLocked(); err != nil && opts.Warnings != nil {
		fmt.Fprintf(opts.Warnings, "gw: warning: could not remove old workspace identities (%s)\n", FormatClientError(err))
	}

	res := InitResult{
		Outcome:             InitEnrolled,
		WorkspacePath:       ws.Path,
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
	return res, nil
}

// openInitWorkspace resolves and exclusively locks the workspace Init works
// on, and loads its enrollment (nil when it has none). New enrollments go
// only to GW_DIR or .gw in the working directory: a .gw found in a parent
// directory is used when it holds an enrollment, and otherwise left alone in
// favor of a new .gw in the working directory. With create false it never
// creates a directory and returns ErrWorkspaceNotFound when no existing
// workspace holds an enrollment.
func openInitWorkspace(ctx context.Context, cwd string, getenv GetenvFunc, create bool) (*Workspace, *WorkspaceLock, *LoadedGeneration, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		ws, lock, existing, err := openInitWorkspaceOnce(ctx, cwd, getenv, create)
		if errors.Is(err, errWorkspaceRemoved) {
			continue
		}
		return ws, lock, existing, err
	}
}

func openInitWorkspaceOnce(ctx context.Context, cwd string, getenv GetenvFunc, create bool) (*Workspace, *WorkspaceLock, *LoadedGeneration, error) {
	resolve := ResolveForInit
	if !create {
		resolve = DiscoverExisting
	}
	ws, err := resolve(ctx, cwd, getenv)
	if !create && errors.Is(err, ErrNotEnrolled) {
		return nil, nil, nil, ErrWorkspaceNotFound
	}
	if err != nil {
		return nil, nil, nil, err
	}
	lock, existing, err := lockAndLoadEnrollment(ctx, ws)
	if err != nil {
		_ = ws.Close()
		return nil, nil, nil, err
	}
	if existing != nil || (!ws.Inherited && create) {
		return ws, lock, existing, nil
	}
	_ = lock.Unlock()
	_ = ws.Close()
	if !create {
		return nil, nil, nil, ErrWorkspaceNotFound
	}
	startDir, err := resolveWorkingDir(cwd)
	if err != nil {
		return nil, nil, nil, err
	}
	if ws, err = openOrInitWorkspace(ctx, filepath.Join(startDir, DefaultStateDirName)); err != nil {
		return nil, nil, nil, err
	}
	if lock, existing, err = lockAndLoadEnrollment(ctx, ws); err != nil {
		_ = ws.Close()
		return nil, nil, nil, err
	}
	return ws, lock, existing, nil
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
	if errors.Is(err, ErrNotEnrolled) || errors.Is(err, errWorkspaceRemoved) {
		return ErrNotEnrolled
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
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if !(errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled)) || opts.ExpectedGeneration != "" || opts.nativeWhenNotEnrolled {
		return ws, err
	}
	if err := autoEnroll(ctx, opts, err); err != nil {
		return nil, err
	}
	return DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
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
	res, err := Init(ctx, InitOptions{
		Cwd:             opts.Cwd,
		Getenv:          opts.Getenv,
		Now:             opts.Now,
		Warnings:        opts.Warnings,
		keepLocalUsable: keepLocalUsable,
	})
	if err != nil {
		return err
	}
	notices := opts.Notices
	if notices == nil {
		notices = os.Stderr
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
