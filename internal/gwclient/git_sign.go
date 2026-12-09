package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

const (
	// envGitSignGen carries the active workspace generation ID from `gw git`
	// into `gw -Y sign ...` so a retired generation is never silently adopted.
	envGitSignGen = "GW_INTERNAL_SIGN_GENERATION"

	// uncachedSigningKeySentinel is placed in transient `user.signingKey`
	// (`key::<sentinel>`) when an enrolled workspace has no cached capabilities
	// signing snapshot yet, so Git still invokes `gw -Y sign` on a signing
	// attempt instead of aborting before reaching `gw` or falling back to a
	// local key. `RunSignHelper` recognizes it, refreshes capabilities, and
	// returns ErrSigningCacheStale (or ErrMissingSignCommitGrant /
	// ErrSigningNotConfigured).
	uncachedSigningKeySentinel = "gw-signing-cache-missing"

	maxSignKeyFileBytes  = 64 << 10
	maxSignStderrBytes   = 16 << 10
	signPreflightTimeout = 10 * time.Second
)

var (
	// ErrMissingSignCommitGrant indicates Git asked to sign a commit but the
	// active workspace does not hold a live sign:commit grant.
	ErrMissingSignCommitGrant = errors.New("missing sign:commit grant")

	// ErrPushCertUnsupported indicates Git asked to sign a push certificate
	// (push.gpgSign / git push --signed), which the gateway does not support.
	ErrPushCertUnsupported = errors.New("push certificate signing is not supported")

	// ErrTagSigningUnsupported indicates Git asked to sign a tag
	// (tag.gpgSign / git tag -s), which the gateway does not support.
	ErrTagSigningUnsupported = errors.New("tag signing is not supported")

	// ErrSigningCacheStale indicates locally cached signing settings were
	// missing or out of date relative to live gateway capabilities.
	ErrSigningCacheStale = errors.New("cached gateway signing configuration is stale")

	// ErrSigningKeyMismatch indicates the requested signing public key does
	// not match the gateway's active signing public key.
	ErrSigningKeyMismatch = errors.New("requested signing key does not match gateway signing key")

	// ErrSignatureFileExists indicates the target .sig file already exists.
	ErrSignatureFileExists = errors.New("signature file already exists (refusing to overwrite)")
)

// SignPayloadKind classifies a rejected Git signing payload.
type SignPayloadKind int

const (
	// SignPayloadInvalid is any non-commit payload not classified below
	// (such as mergetags, preexisting signatures, or malformed objects).
	SignPayloadInvalid SignPayloadKind = iota
	// SignPayloadPushCert is a Git signed push certificate (push.gpgSign).
	SignPayloadPushCert
	// SignPayloadTag is a Git tag object (tag.gpgSign / git tag -s).
	SignPayloadTag
)

// UnsupportedSignPayloadError is returned when Git invokes the signing helper
// with a payload type the gateway does not sign (push certificates, tags,
// mergetags, or preexisting signatures).
type UnsupportedSignPayloadError struct {
	Kind SignPayloadKind
}

func (e *UnsupportedSignPayloadError) Error() string {
	switch e.Kind {
	case SignPayloadPushCert:
		return "push certificate signing (push.gpgSign) is not supported by the gateway (only commits can be signed); push without signing with \"git push --no-signed\" or set push.gpgSign=false"
	case SignPayloadTag:
		return "tag signing is not supported by the gateway (only commits can be signed); create an unsigned tag with \"git tag --no-sign\" or set tag.gpgSign=false"
	default:
		return "commit signing refused: payload is not an unsigned git commit (mergetags and preexisting signatures are not supported)"
	}
}

func (e *UnsupportedSignPayloadError) Unwrap() []error {
	switch e.Kind {
	case SignPayloadPushCert:
		return []error{ErrPushCertUnsupported, sshpolicy.ErrInvalidCommit}
	case SignPayloadTag:
		return []error{ErrTagSigningUnsupported, sshpolicy.ErrInvalidCommit}
	default:
		return []error{sshpolicy.ErrInvalidCommit}
	}
}

func (e *UnsupportedSignPayloadError) hasRemediationHint() bool {
	return e.Kind == SignPayloadPushCert || e.Kind == SignPayloadTag
}

// MissingSignCommitGrantError is returned when Git requests commit signing and
// the workspace does not hold a live sign:commit grant.
type MissingSignCommitGrantError struct {
	Operation string
}

func (e *MissingSignCommitGrantError) Error() string {
	op := e.Operation
	if op == "" {
		op = "commit signing"
	}
	return fmt.Sprintf("%s failed: missing %s grant; run \"gw request %s\" to request it, or commit without signing with \"git commit --no-gpg-sign\" (or set commit.gpgSign=false)",
		op, sshpolicy.PermSignCommit, sshpolicy.PermSignCommit)
}

func (e *MissingSignCommitGrantError) Unwrap() error            { return ErrMissingSignCommitGrant }
func (e *MissingSignCommitGrantError) hasRemediationHint() bool { return true }

// SigningCacheStaleReason describes why the local signing cache was rejected.
type SigningCacheStaleReason int

const (
	// SigningCacheMissing means no cached signing snapshot existed locally.
	SigningCacheMissing SigningCacheStaleReason = iota
	// SigningCacheKeyRotated means the gateway's active signing public key
	// changed since the cache was written.
	SigningCacheKeyRotated
	// SigningCacheIdentityChanged means the gateway's active commit identity
	// changed since the cache was written.
	SigningCacheIdentityChanged
)

// SigningCacheStaleError is returned after refreshing the local signing cache
// when the signing invocation used missing or outdated cached values.
type SigningCacheStaleError struct {
	Reason    SigningCacheStaleReason
	WantName  string
	WantEmail string
}

func (e *SigningCacheStaleError) Error() string {
	switch e.Reason {
	case SigningCacheMissing:
		return "gateway signing configuration was not cached locally; cache has been refreshed, retry the git command"
	case SigningCacheKeyRotated:
		return "cached gateway signing key is stale (gateway signing key changed); cache has been refreshed, retry the git command"
	case SigningCacheIdentityChanged:
		return fmt.Sprintf("cached gateway commit identity is stale (gateway now uses %s <%s>); cache has been refreshed, retry the git command",
			SanitizeDisplayText(e.WantName),
			SanitizeDisplayText(e.WantEmail))
	default:
		return "cached gateway signing configuration is stale; cache has been refreshed, retry the git command"
	}
}

func (e *SigningCacheStaleError) Unwrap() error            { return ErrSigningCacheStale }
func (e *SigningCacheStaleError) hasRemediationHint() bool { return true }

// SigningKeyMismatchError is returned when the requested signing public key
// differs from the gateway's active signing key and did not come from a stale
// local cache.
type SigningKeyMismatchError struct{}

func (e *SigningKeyMismatchError) Error() string {
	return "requested signing key does not match gateway signing key; retry under gw git or ask the gateway operator about signing key rotation"
}

func (e *SigningKeyMismatchError) Unwrap() error            { return ErrSigningKeyMismatch }
func (e *SigningKeyMismatchError) hasRemediationHint() bool { return true }

// CommitIdentityMismatchError is returned when a commit's author or committer
// differs from the gateway's configured commit identity.
type CommitIdentityMismatchError struct {
	WantName  string
	WantEmail string
}

func (e *CommitIdentityMismatchError) Error() string {
	return fmt.Sprintf("commit author/committer does not match gateway commit identity (%s <%s>); check GIT_AUTHOR_*/GIT_COMMITTER_* or pass --no-gpg-sign",
		SanitizeDisplayText(e.WantName),
		SanitizeDisplayText(e.WantEmail))
}

func (e *CommitIdentityMismatchError) Unwrap() error            { return sshpolicy.ErrCommitIdentityMismatch }
func (e *CommitIdentityMismatchError) hasRemediationHint() bool { return true }

type signingNotConfiguredError struct{}

func (e *signingNotConfiguredError) Error() string {
	return "commit signing is not configured on this gateway; ask the gateway operator to configure signing.key"
}

func (e *signingNotConfiguredError) Unwrap() error            { return sshpolicy.ErrSigningNotConfigured }
func (e *signingNotConfiguredError) hasRemediationHint() bool { return true }

// SignHelperAction describes the outcome of ClassifySignHelperArgs / RunSignHelper.
type SignHelperAction int

const (
	// SignHelperActionDone means the signing helper finished locally or via sign@.
	SignHelperActionDone SignHelperAction = iota
	// SignHelperActionNative means the caller should exec native ssh-keygen
	// unchanged with the original arguments and stdio before any gateway discovery.
	SignHelperActionNative
	// SignHelperActionSign indicates an exact Git signing invocation routed to sign@.
	SignHelperActionSign
)

// SignHelperInvocation is the parsed classification of `gw -Y ...` signing arguments.
type SignHelperInvocation struct {
	Action   SignHelperAction
	KeyFile  string
	DataFile string
	UseAgent bool
}

// SignHelperOptions configures RunSignHelper.
type SignHelperOptions struct {
	Cwd     string
	Getenv  GetenvFunc
	Environ []string
	Now     func() time.Time
	Stderr  io.Writer
}

// SignHelperResult is returned by RunSignHelper.
type SignHelperResult struct {
	Action    SignHelperAction
	ExitCode  int
	NativeEnv []string
}

// PrependGitConfigEnv prepends entries at indices 0..len(entries)-1 of
// GIT_CONFIG_COUNT/KEY/VALUE in environ, shifting only caller entries that
// actually exist in environ so work and memory stay O(len(environ)+len(entries))
// even when GIT_CONFIG_COUNT is malformed or huge, while preserving holes for
// Git to diagnose and keeping caller GIT_CONFIG_COUNT and -c precedence.
func PrependGitConfigEnv(environ []string, entries []GitConfigEntry) ([]string, error) {
	if len(entries) == 0 {
		out := make([]string, len(environ))
		copy(out, environ)
		return out, nil
	}

	existing := 0
	if raw, ok := lookupEnvSlice(environ, "GIT_CONFIG_COUNT"); ok {
		n, err := parseGitConfigCount(raw)
		if err != nil {
			return nil, err
		}
		existing = n
	}
	if existing > math.MaxInt32-len(entries) {
		return nil, fmt.Errorf("GIT_CONFIG_COUNT %d overflows INT_MAX when prepending %d entries", existing, len(entries))
	}

	offset := len(entries)
	total := existing + offset
	out := make([]string, 0, len(environ)+2*offset+1)
	for _, kv := range environ {
		k, v, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			out = append(out, kv)
			continue
		}
		if k == "GIT_CONFIG_COUNT" {
			continue
		}
		if prefix, idx, ok := parseGitConfigIndexedVar(k); ok {
			if idx < existing {
				out = append(out, prefix+strconv.Itoa(idx+offset)+"="+v)
				continue
			}
			if idx < total {
				// Drop unreferenced entries beyond caller's GIT_CONFIG_COUNT that
				// would collide with shifted or prepended indices.
				continue
			}
		}
		out = append(out, kv)
	}

	for i, e := range entries {
		idx := strconv.Itoa(i)
		out = append(out, "GIT_CONFIG_KEY_"+idx+"="+e.Key)
		out = append(out, "GIT_CONFIG_VALUE_"+idx+"="+e.Value)
	}
	out = append(out, "GIT_CONFIG_COUNT="+strconv.Itoa(total))
	return out, nil
}

func parseGitConfigIndexedVar(key string) (prefix string, idx int, ok bool) {
	var raw string
	switch {
	case strings.HasPrefix(key, "GIT_CONFIG_KEY_"):
		prefix = "GIT_CONFIG_KEY_"
		raw = key[len(prefix):]
	case strings.HasPrefix(key, "GIT_CONFIG_VALUE_"):
		prefix = "GIT_CONFIG_VALUE_"
		raw = key[len(prefix):]
	default:
		return "", 0, false
	}
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return "", 0, false
	}
	var n uint64
	for i := range len(raw) {
		c := raw[i]
		if c < '0' || c > '9' {
			return "", 0, false
		}
		n = n*10 + uint64(c-'0')
		if n > math.MaxInt32 {
			return "", 0, false
		}
	}
	return prefix, int(n), true
}

// inspectSignCommitGrant validates caps.LiveGrants as proof of whether
// sign:commit is held. It rejects a missing/null live_grants field, any
// malformed entry (such as null, {}, or an empty/whitespace permission), and
// any sign:commit entry carrying a target (contradicting the targetless
// sign:commit protocol rule) so malformed or indeterminate capabilities
// responses never fall back to plain git. Well-formed unfamiliar permissions
// are accepted for forward compatibility.
func inspectSignCommitGrant(liveGrants []RequestPairResult) (bool, error) {
	if liveGrants == nil {
		return false, errors.New("gateway capabilities response omitted live_grants; check gateway version or contact the gateway operator")
	}
	hasSign := false
	for _, g := range liveGrants {
		if g.Permission == "" || strings.TrimSpace(g.Permission) != g.Permission {
			return false, errors.New("gateway capabilities response contained a malformed live_grants entry; check gateway version or contact the gateway operator")
		}
		if g.Permission == sshpolicy.PermSignCommit {
			if g.Target != "" {
				return false, errors.New("gateway capabilities response contained a malformed sign:commit live_grants entry with a target; check gateway version or contact the gateway operator")
			}
			hasSign = true
		}
	}
	return hasSign, nil
}

// lookupExplicitGWDir reports whether GW_DIR is present in the caller's
// environment (even when set to an empty string) and returns its value.
func lookupExplicitGWDir(opts GitExecOptions, getenv GetenvFunc) (val string, present bool) {
	if opts.Environ != nil {
		if v, ok := lookupEnvSlice(opts.Environ, EnvDir); ok {
			return v, true
		}
	} else if opts.Getenv == nil {
		if v, ok := os.LookupEnv(EnvDir); ok {
			return v, true
		}
	}
	if v := getenv(EnvDir); v != "" {
		return v, true
	}
	return "", false
}

// resolveTransientSigningConfig loads local workspace state and cached
// signing configuration (without contacting the gateway) and returns the
// transient Git signing routing entries (with gpg.ssh.program set to the
// absolute path of gw) and active generation ID.
//
// `gw git` never forces commit.gpgSign, tag.gpgSign, or push.gpgSign on or
// off; Git's own configuration and flags decide whether to sign.
//
// `gw git` runs without signing entries when:
//
//	(a) GW_DIR is unset (not present in the environment) and upward discovery
//	    finds no .gw anywhere up to the ceiling/root; or
//	(b) a valid local capabilities cache explicitly records that commit
//	    signing is not configured on the gateway.
//
// Local workspace errors (empty/missing/invalid explicit GW_DIR, a discovered
// .gw that disappears or cannot be opened/validated, an existing .gw with no
// active enrollment or damaged state) still stop before git starts, with zero
// network calls.
func resolveTransientSigningConfig(
	ctx context.Context,
	opts GitExecOptions,
) ([]GitConfigEntry, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	getenv := defaultGetenv(opts.Getenv)

	envDir, dirPresent := lookupExplicitGWDir(opts, getenv)
	if dirPresent && envDir == "" {
		return nil, "", fmt.Errorf("%s is empty; unset it or set it to the workspace path", EnvDir)
	}

	localCtx, cancel := context.WithTimeout(ctx, signPreflightTimeout)
	defer cancel()

	ws, err := DiscoverExisting(localCtx, opts.Cwd, getenv)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			if dirPresent {
				return nil, "", fmt.Errorf("%s path %q does not exist; unset %s or run \"gw init\" to enroll", EnvDir, envDir, EnvDir)
			}
			// (a) GW_DIR is unset and upward discovery found no .gw -> plain git.
			return nil, "", nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "", fmt.Errorf("timed out opening workspace (%w); wait for any concurrent gw command to finish and retry", err)
		}
		if errors.Is(err, context.Canceled) {
			return nil, "", err
		}
		if !hasRemediationHint(err) {
			if dirPresent {
				return nil, "", fmt.Errorf("%w; fix or unset %s", err, EnvDir)
			}
			return nil, "", fmt.Errorf("%w; fix workspace permissions or run \"gw init\" in a clean directory", err)
		}
		return nil, "", err
	}
	defer ws.Close()

	lock, err := ws.LockSharedContext(localCtx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "", fmt.Errorf("timed out loading workspace state (%w); wait for any concurrent gw command to finish and retry", err)
		}
		if errors.Is(err, context.Canceled) {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("workspace state is damaged (%w); run \"gw init\" to re-enroll", err)
	}
	gen, loadErr := ws.loadCurrentGenerationLocked()
	var cachedSigning CachedSigningConfig
	var hasSigningCache bool
	if loadErr == nil {
		cachedSigning, hasSigningCache = ws.loadCachedSigningConfigLocked(gen.ID)
	}
	_ = lock.Unlock()

	if loadErr != nil {
		if errors.Is(loadErr, ErrNotEnrolled) || hasRemediationHint(loadErr) {
			return nil, "", loadErr
		}
		if errors.Is(loadErr, context.DeadlineExceeded) {
			return nil, "", fmt.Errorf("timed out loading workspace state (%w); wait for any concurrent gw command to finish and retry", loadErr)
		}
		if errors.Is(loadErr, context.Canceled) {
			return nil, "", loadErr
		}
		return nil, "", fmt.Errorf("workspace state is damaged (%w); run \"gw init\" to re-enroll", loadErr)
	}

	if hasSigningCache && !cachedSigning.Configured {
		// (b) Gateway explicitly advertised no commit signing; leave user's
		// local signing configuration untouched.
		return nil, "", nil
	}

	exe, err := installedExecutable()
	if err != nil {
		return nil, "", fmt.Errorf("resolve gw executable for commit signing: %w; reinstall or invoke gw by an absolute path", err)
	}
	if err := validateGitShimPath(exe); err != nil {
		return nil, "", fmt.Errorf("invalid gw executable path for commit signing: %w; move gw to a clean path without control characters", err)
	}

	if hasSigningCache && cachedSigning.Configured {
		entries := []GitConfigEntry{
			{Key: "gpg.format", Value: "ssh"},
			{Key: "gpg.ssh.program", Value: exe},
			{Key: "user.signingKey", Value: "key::" + cachedSigning.PublicKey},
			{Key: "user.name", Value: cachedSigning.CommitIdentity.Name},
			{Key: "user.email", Value: cachedSigning.CommitIdentity.Email},
		}
		return entries, gen.ID, nil
	}

	// Enrolled workspace without a cached signing snapshot yet (e.g. cache
	// missing or from an older gw version). Route signing through gw using the
	// uncached sentinel so non-signing commands stay offline while any signing
	// attempt reaches RunSignHelper, refreshes the cache, and fails cleanly.
	entries := []GitConfigEntry{
		{Key: "gpg.format", Value: "ssh"},
		{Key: "gpg.ssh.program", Value: exe},
		{Key: "user.signingKey", Value: "key::" + uncachedSigningKeySentinel},
	}
	return entries, gen.ID, nil
}

// ClassifySignHelperArgs routes to the gateway ONLY when args exactly match one
// of the two argv shapes Git 2.47.3 uses for `gpg.ssh.program` signing:
//
//   - `-Y sign -n git -f <key> -U <file>`
//   - `-Y sign -n git -f <key> <file>`
//
// Every other invocation (including verify, find-principals, check-novalidate,
// match-principals, and any other ssh-keygen flags) execs native `ssh-keygen`
// unchanged before any workspace or gateway discovery.
func ClassifySignHelperArgs(args []string) SignHelperInvocation {
	var keyFile, dataFile string
	var useAgent bool

	switch len(args) {
	case 7:
		if args[0] == "-Y" && args[1] == "sign" &&
			args[2] == "-n" && args[3] == "git" &&
			args[4] == "-f" {
			keyFile = args[5]
			dataFile = args[6]
		}
	case 8:
		if args[0] == "-Y" && args[1] == "sign" &&
			args[2] == "-n" && args[3] == "git" &&
			args[4] == "-f" && args[6] == "-U" {
			keyFile = args[5]
			dataFile = args[7]
			useAgent = true
		}
	}

	if keyFile != "" && dataFile != "" && !strings.HasPrefix(dataFile, "-") {
		return SignHelperInvocation{
			Action:   SignHelperActionSign,
			KeyFile:  keyFile,
			DataFile: dataFile,
			UseAgent: useAgent,
		}
	}
	return SignHelperInvocation{Action: SignHelperActionNative}
}

func classifyRejectedSignPayload(payload []byte) SignPayloadKind {
	headers, _, hasBodySep := bytes.Cut(payload, []byte("\n\n"))
	if !hasBodySep {
		headers = payload
	}
	line1, rest, hasLine2 := bytes.Cut(headers, []byte("\n"))
	if bytes.HasPrefix(line1, []byte("certificate version ")) && len(line1) > len("certificate version ") {
		if hasLine2 && (bytes.HasPrefix(rest, []byte("pusher ")) || bytes.Contains(rest, []byte("\npusher ")) ||
			bytes.HasPrefix(rest, []byte("pushee ")) || bytes.Contains(rest, []byte("\npushee "))) {
			return SignPayloadPushCert
		}
	}
	if oid, ok := bytes.CutPrefix(line1, []byte("object ")); ok && isLowerHexOID(oid) && hasLine2 {
		line2, rest2, hasLine3 := bytes.Cut(rest, []byte("\n"))
		if objType, ok := bytes.CutPrefix(line2, []byte("type ")); ok && isGitObjectType(objType) && hasLine3 {
			line3, _, _ := bytes.Cut(rest2, []byte("\n"))
			if tagName, ok := bytes.CutPrefix(line3, []byte("tag ")); ok && len(tagName) > 0 {
				return SignPayloadTag
			}
		}
	}
	return SignPayloadInvalid
}

func isLowerHexOID(b []byte) bool {
	if len(b) != 40 && len(b) != 64 {
		return false
	}
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isGitObjectType(b []byte) bool {
	return bytes.Equal(b, []byte("commit")) ||
		bytes.Equal(b, []byte("tree")) ||
		bytes.Equal(b, []byte("blob")) ||
		bytes.Equal(b, []byte("tag"))
}

// RunSignHelper implements the `gw -Y ...` entry point invoked by Git via
// `gpg.ssh.program`.
func RunSignHelper(ctx context.Context, args []string, opts SignHelperOptions) (SignHelperResult, error) {
	inv := ClassifySignHelperArgs(args)
	if inv.Action == SignHelperActionNative {
		return SignHelperResult{
			Action:    SignHelperActionNative,
			NativeEnv: StripBootstrapEnv(opts.Environ),
		}, nil
	}

	sigPath := inv.DataFile + ".sig"
	if _, err := os.Lstat(sigPath); err == nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, ErrSignatureFileExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("inspect signature path: %w", err)
	}

	keyBytes, err := readRegularBoundedFile(inv.KeyFile, maxSignKeyFileBytes)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("read signing key file: %w", err)
	}
	isUncachedSentinel := bytes.Equal(bytes.TrimSpace(keyBytes), []byte(uncachedSigningKeySentinel))
	var requestedPub ssh.PublicKey
	if !isUncachedSentinel {
		requestedPub, err = parseValidatedSigningPublicKey(keyBytes)
		if err != nil {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				fmt.Errorf("invalid signing public key: %w", err)
		}
	}

	payload, err := readRegularBoundedFile(inv.DataFile, sshpolicy.MaxSignPayloadBytes)
	if err != nil {
		if errors.Is(err, sshpolicy.ErrPayloadTooLarge) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("read commit payload file: %w", err)
	}

	// Validate unsigned Git commit structure locally BEFORE opening the
	// workspace session or fetching capabilities over HTTPS.
	authorName, authorEmail, committerName, committerEmail, err := sshpolicy.ValidateCommitStructure(payload)
	if err != nil {
		if errors.Is(err, sshpolicy.ErrInvalidCommit) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				&UnsupportedSignPayloadError{Kind: classifyRejectedSignPayload(payload)}
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}

	sessOpts := resolveSignSessionOptions(opts)
	if sessOpts.Getenv(EnvOrigin) == "" {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(fmt.Errorf("%s is not set; set %s to the gateway HTTPS origin", EnvOrigin, EnvOrigin))
	}
	if sessOpts.Getenv(EnvServerCert) == "" {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(fmt.Errorf("%s is not set; set %s to the pinned server certificate path", EnvServerCert, EnvServerCert))
	}

	sess, err := OpenGatewaySession(ctx, sessOpts)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				fmt.Errorf("timed out opening gateway session (%w); wait for any concurrent gw command to finish or check gateway connectivity", err)
		}
		if !errors.Is(err, context.Canceled) && !hasRemediationHint(err) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				fmt.Errorf("%w; check %s, %s, or run \"gw status\"", err, EnvOrigin, EnvServerCert)
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	defer sess.Close()

	// Snapshot the previously cached signing settings before GetCapabilities
	// refreshes capabilities.json so stale-cache mismatches can be distinguished
	// from explicit caller overrides.
	var prevCached CachedSigningConfig
	var hasPrevCache bool
	if gen := sess.generation(); gen != nil {
		if shLock, lErr := sess.Workspace.LockSharedContext(ctx); lErr == nil {
			prevCached, hasPrevCache = sess.Workspace.loadCachedSigningConfigLocked(gen.ID)
			_ = shLock.Unlock()
		}
	}

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || hasRemediationHint(err) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("could not fetch gateway signing capabilities: %w; check gateway connectivity or run \"gw status\"", err)
	}
	if caps.SigningPublicKey == "" {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, &signingNotConfiguredError{}
	}
	if caps.CommitIdentity == nil || gitident.Valid(caps.CommitIdentity.Name, caps.CommitIdentity.Email) != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(errors.New("gateway did not advertise a valid commit identity; ask the gateway operator to configure github.identity"))
	}
	gatewayPub, err := parseValidatedSigningPublicKey([]byte(caps.SigningPublicKey))
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(errors.New("gateway advertised an unsupported signing public key; ask the gateway operator to configure a supported signing.key"))
	}

	hasSignCommit, err := inspectSignCommitGrant(caps.LiveGrants)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	if !hasSignCommit {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			&MissingSignCommitGrantError{Operation: "commit signing"}
	}

	if isUncachedSentinel {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			&SigningCacheStaleError{Reason: SigningCacheMissing}
	}

	if requestedPub.Type() != gatewayPub.Type() || !bytes.Equal(requestedPub.Marshal(), gatewayPub.Marshal()) {
		if hasPrevCache && prevCached.Configured && prevCached.PublicKey != "" {
			if prevPub, pErr := parseValidatedSigningPublicKey([]byte(prevCached.PublicKey)); pErr == nil &&
				requestedPub.Type() == prevPub.Type() && bytes.Equal(requestedPub.Marshal(), prevPub.Marshal()) {
				return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
					&SigningCacheStaleError{Reason: SigningCacheKeyRotated}
			}
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, &SigningKeyMismatchError{}
	}

	wantName := caps.CommitIdentity.Name
	wantEmail := caps.CommitIdentity.Email
	if authorName != wantName || authorEmail != wantEmail || committerName != wantName || committerEmail != wantEmail {
		if hasPrevCache && prevCached.Configured && prevCached.CommitIdentity != nil &&
			authorName == prevCached.CommitIdentity.Name && authorEmail == prevCached.CommitIdentity.Email &&
			committerName == prevCached.CommitIdentity.Name && committerEmail == prevCached.CommitIdentity.Email {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				&SigningCacheStaleError{
					Reason:    SigningCacheIdentityChanged,
					WantName:  wantName,
					WantEmail: wantEmail,
				}
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			&CommitIdentityMismatchError{WantName: wantName, WantEmail: wantEmail}
	}

	ep, err := ResolveSSHEndpoint(caps, "", 0, sessOpts.Getenv)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}

	client, err := DialGatewaySSH(ctx, sess, "sign", ep, "tcp", 0)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	stopClient := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer func() {
		stopClient()
		_ = client.Close()
	}()

	sigOut := &boundedBuffer{limit: sshpolicy.MaxSSHSIGArmorBytes}
	errOut := &boundedBuffer{limit: maxSignStderrBytes}
	code, err := RunSSHExec(ctx, client, SSHExecRequest{
		Command: "sign",
		Stdin:   bytes.NewReader(payload),
		Stdout:  sigOut,
		Stderr:  errOut,
	})
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	if code != 0 {
		if msg := strings.TrimSpace(errOut.String()); msg != "" && opts.Stderr != nil {
			for line := range strings.SplitSeq(msg, "\n") {
				fmt.Fprintln(opts.Stderr, SanitizeDisplayText(line))
			}
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: code}, nil
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			errors.New("gateway refused commit signing")
	}
	if sigOut.overflow {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			errors.New("gateway returned an oversized SSH signature")
	}

	armoredSig := sigOut.String()
	if err := sshpolicy.VerifySSHSIG(gatewayPub, "git", payload, armoredSig); err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("gateway returned an invalid SSH signature: %w", err)
	}

	if err := writeSignatureFileAtomicNoClobber(sigPath, []byte(armoredSig)); err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	return SignHelperResult{Action: SignHelperActionDone, ExitCode: 0}, nil
}

func resolveSignSessionOptions(opts SignHelperOptions) SessionOptions {
	getenv := defaultGetenv(opts.Getenv)
	sessCwd := opts.Cwd

	if getenv(EnvDir) == "" {
		if origCwd := getenv(envGitCwd); origCwd != "" {
			sessCwd = origCwd
		}
	}

	return SessionOptions{
		Cwd:                sessCwd,
		Getenv:             getenv,
		Now:                opts.Now,
		Mode:               CallModeWrapper,
		ExpectedGeneration: getenv(envGitSignGen),
	}
}

func parseValidatedSigningPublicKey(raw []byte) (ssh.PublicKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty signing public key")
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey(trimmed)
	if err != nil {
		return nil, errors.New("malformed SSH public key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("signing key file must contain a single SSH public key")
	}
	if err := sshpolicy.ValidateSigningPublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func readRegularBoundedFile(path string, maxBytes int64) ([]byte, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, errors.New("invalid file path")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		if maxBytes == sshpolicy.MaxSignPayloadBytes {
			return nil, sshpolicy.ErrPayloadTooLarge
		}
		return nil, fmt.Errorf("file exceeds maximum size (%d bytes)", maxBytes)
	}
	return data, nil
}

func writeSignatureFileAtomicNoClobber(sigPath string, data []byte) error {
	dir := filepath.Dir(sigPath)
	base := filepath.Base(sigPath)
	if err := validateSingleName(base); err != nil {
		return err
	}
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open signature directory: %w", err)
	}
	defer syscall.Close(dirFD)

	tmpName, err := writeExclusiveTempAt(dirFD, ".tmp.gw-sig.", data)
	if err != nil {
		return fmt.Errorf("stage signature file: %w", err)
	}
	if err := renameNoReplaceAt(dirFD, tmpName, dirFD, base); err != nil {
		_ = syscall.Unlinkat(dirFD, tmpName)
		if errors.Is(err, syscall.EEXIST) {
			return ErrSignatureFileExists
		}
		return fmt.Errorf("publish signature file: %w", err)
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return fmt.Errorf("fsync signature directory: %w", err)
	}
	return nil
}

type boundedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.overflow = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
		b.overflow = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	return b.buf.String()
}
