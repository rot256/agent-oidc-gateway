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
	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

const (
	// GitSigningKeySentinel is the sentinel user.signingKey value that routes
	// Git SSH commit signing to the gateway.
	GitSigningKeySentinel = "gw:gateway"

	// envGitSignGen carries the active workspace generation ID from `gw git`
	// into `gw -Y sign ...` so a retired generation is never silently adopted.
	envGitSignGen = "GW_INTERNAL_SIGN_GENERATION"

	// envGitSignProgramIndex records the GIT_CONFIG_* index where `gw git`
	// injected `gpg.ssh.program=<gw>` so `gw -Y ...` can strip only that entry
	// when reading the user's own `gpg.ssh.program` and execing it.
	envGitSignProgramIndex = "GW_INTERNAL_SIGN_PROGRAM_INDEX"

	maxSignKeyFileBytes  = 64 << 10
	maxSignStderrBytes   = 16 << 10
	signPreflightTimeout = 10 * time.Second
)

var (
	// ErrMissingSignCommitGrant indicates Git asked to sign a commit but the
	// active workspace does not hold a live sign:commit grant.
	ErrMissingSignCommitGrant = errors.New("missing sign:commit grant")

	// ErrTagSigningUnsupported indicates Git asked to sign a tag
	// (tag.gpgSign / git tag -s), which the gateway does not support.
	ErrTagSigningUnsupported = errors.New("tag signing is not supported")

	// ErrInvalidGatewaySigningKey indicates the gateway advertised a signing
	// public key that failed to parse or uses an unsupported algorithm.
	ErrInvalidGatewaySigningKey = errors.New("gateway advertised an invalid signing public key")

	// ErrSignatureFileExists indicates the target .sig file already exists.
	ErrSignatureFileExists = errors.New("signature file already exists (refusing to overwrite)")

	// ErrUnexpectedSignHelperArgs indicates the gw:gateway signing sentinel
	// appeared in a `gw -Y ...` invocation whose arguments do not match Git's
	// expected `-Y sign -n git -f <key> [-U] <file>` form.
	ErrUnexpectedSignHelperArgs = errors.New("unexpected signing helper arguments for gateway sentinel")
)

// UnexpectedSignHelperArgsError is returned when the gw:gateway signing
// sentinel is passed to the signing helper with arguments that do not match
// Git's expected `-Y sign -n git -f <key> [-U] <file>` invocation.
type UnexpectedSignHelperArgsError struct {
	Args []string
}

func (e *UnexpectedSignHelperArgsError) Error() string {
	sanitized := make([]string, len(e.Args))
	for i, a := range e.Args {
		sanitized[i] = SanitizeDisplayText(a)
	}
	return fmt.Sprintf(
		"gateway signing sentinel %q received unexpected arguments %q (expected -Y sign -n git -f <key> [-U] <file>)",
		GitSigningKeySentinel,
		strings.Join(sanitized, " "),
	)
}

func (e *UnexpectedSignHelperArgsError) Unwrap() error { return ErrUnexpectedSignHelperArgs }

// SignPayloadKind classifies a rejected Git signing payload.
type SignPayloadKind int

const (
	// SignPayloadInvalid is any non-commit payload not classified below
	// (such as mergetags, preexisting signatures, or malformed objects).
	SignPayloadInvalid SignPayloadKind = iota
	// SignPayloadTag is a Git tag object (tag.gpgSign / git tag -s).
	SignPayloadTag
)

// UnsupportedSignPayloadError is returned when Git invokes the signing helper
// with a payload type the gateway does not sign (tags, mergetags, or
// preexisting signatures).
type UnsupportedSignPayloadError struct {
	Kind SignPayloadKind
}

func (e *UnsupportedSignPayloadError) Error() string {
	switch e.Kind {
	case SignPayloadTag:
		return "tag signing is not supported by the gateway (only commits can be signed); create an unsigned tag with \"git tag --no-sign\" or set tag.gpgSign=false"
	default:
		return "commit signing refused: payload is not an unsigned git commit (mergetags and preexisting signatures are not supported)"
	}
}

func (e *UnsupportedSignPayloadError) Unwrap() []error {
	switch e.Kind {
	case SignPayloadTag:
		return []error{ErrTagSigningUnsupported, sshpolicy.ErrInvalidCommit}
	default:
		return []error{sshpolicy.ErrInvalidCommit}
	}
}

func (e *UnsupportedSignPayloadError) hasRemediationHint() bool {
	return e.Kind == SignPayloadTag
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

// CommitIdentityMismatchError is returned when a commit's author or committer
// differs from the gateway's configured commit identity.
type CommitIdentityMismatchError struct {
	WantName  string
	WantEmail string
}

func (e *CommitIdentityMismatchError) Error() string {
	name := SanitizeDisplayText(e.WantName)
	email := SanitizeDisplayText(e.WantEmail)
	return fmt.Sprintf(
		"commit author/committer does not match gateway commit identity: both author and committer must be %s <%s>; set git config user.name %q and git config user.email %q (or -c user.name=... -c user.email=..., remove --author / GIT_AUTHOR_* overrides, or pass --reset-author when cherry-picking/rebasing/amending others' commits), or commit unsigned with --no-gpg-sign",
		name, email, name, email,
	)
}

func (e *CommitIdentityMismatchError) Unwrap() error            { return sshpolicy.ErrCommitIdentityMismatch }
func (e *CommitIdentityMismatchError) hasRemediationHint() bool { return true }

// SigningNotConfiguredError is returned when Git asks gw to sign a commit
// but the gateway has no signing key configured.
type SigningNotConfiguredError struct{}

func (e *SigningNotConfiguredError) Error() string {
	return "commit signing is not configured on this gateway (no signing key); ask the gateway operator to configure signing.key, or commit without signing with --no-gpg-sign"
}

func (e *SigningNotConfiguredError) Unwrap() error            { return sshpolicy.ErrSigningNotConfigured }
func (e *SigningNotConfiguredError) hasRemediationHint() bool { return true }

// InvalidGatewaySigningKeyError is returned when the gateway advertises a
// signing public key that fails to parse or uses an unsupported algorithm.
type InvalidGatewaySigningKeyError struct {
	Cause error
}

func (e *InvalidGatewaySigningKeyError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("gateway advertised an invalid signing public key (%s); ask the gateway operator to configure a supported signing.key", e.Cause.Error())
	}
	return "gateway advertised an unsupported signing public key; ask the gateway operator to configure a supported signing.key"
}

func (e *InvalidGatewaySigningKeyError) Unwrap() []error {
	if e.Cause != nil {
		return []error{ErrInvalidGatewaySigningKey, e.Cause}
	}
	return []error{ErrInvalidGatewaySigningKey}
}

func (e *InvalidGatewaySigningKeyError) hasRemediationHint() bool { return true }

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
	Action        SignHelperAction
	ExitCode      int
	NativeProgram string
	NativeEnv     []string
}

type transientSigningConfig struct {
	program string
	genID   string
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

// isSelfSignProgram reports whether program resolves to the running gw
// executable so non-sentinel passthrough never recurses into gw.
func isSelfSignProgram(program, cwd string, getenv GetenvFunc) bool {
	if program == "" {
		return false
	}
	selfInfo := SelfExecutableInfo()
	if selfInfo == nil {
		return false
	}
	if strings.ContainsRune(program, '/') {
		candidate := program
		if !filepath.IsAbs(candidate) && cwd != "" {
			candidate = filepath.Join(cwd, candidate)
		}
		return IsSameFileAs(candidate, selfInfo)
	}
	getenv = defaultGetenv(getenv)
	for dir := range strings.SplitSeq(getenv("PATH"), ":") {
		candidate := program
		if dir != "" {
			candidate = dir + "/" + program
		} else if cwd != "" {
			candidate = filepath.Join(cwd, program)
		}
		st, err := os.Stat(candidate)
		if err != nil || !st.Mode().IsRegular() ||
			unix.Faccessat(unix.AT_FDCWD, candidate, unix.X_OK, unix.AT_EACCESS) != nil {
			continue
		}
		return IsSameFileAs(candidate, selfInfo)
	}
	return false
}

// stripInjectedSignProgramEnv returns a copy of environ with bootstrap
// credentials, internal signing markers, and gw's own injected
// `gpg.ssh.program` GIT_CONFIG_* entry (marked by GW_INTERNAL_SIGN_PROGRAM_INDEX)
// removed, shifting any higher GIT_CONFIG_* indices down by 1 and decrementing
// (or omitting when zero) GIT_CONFIG_COUNT.
func stripInjectedSignProgramEnv(environ []string) []string {
	rawIdx, hasIdx := lookupEnvSlice(environ, envGitSignProgramIndex)
	base := unsetEnvVars(StripBootstrapEnv(environ), envGitSignProgramIndex, envGitSignGen)
	if !hasIdx {
		return base
	}
	dropIdx, err := strconv.Atoi(rawIdx)
	if err != nil || dropIdx < 0 {
		return base
	}
	rawCount, hasCount := lookupEnvSlice(base, "GIT_CONFIG_COUNT")
	if !hasCount {
		return base
	}
	count, err := parseGitConfigCount(rawCount)
	if err != nil || dropIdx >= count {
		return base
	}
	keyAtIdx, hasKey := lookupEnvSlice(base, "GIT_CONFIG_KEY_"+strconv.Itoa(dropIdx))
	if !hasKey || !strings.EqualFold(keyAtIdx, "gpg.ssh.program") {
		return base
	}

	newCount := count - 1
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, v, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			out = append(out, kv)
			continue
		}
		if k == "GIT_CONFIG_COUNT" {
			continue
		}
		if prefix, idx, ok := parseGitConfigIndexedVar(k); ok && idx < count {
			if idx == dropIdx {
				continue
			}
			if idx > dropIdx {
				out = append(out, prefix+strconv.Itoa(idx-1)+"="+v)
				continue
			}
		}
		out = append(out, kv)
	}
	if newCount > 0 {
		out = append(out, "GIT_CONFIG_COUNT="+strconv.Itoa(newCount))
	}
	return out
}

// lookupUserSSHSignProgram queries the user's effective gpg.ssh.program from
// Git config in the sign helper's environment (already stripped of gw's own
// injected entry). Git launches gpg.ssh.program in the repo worktree and
// exports -c options via GIT_CONFIG_PARAMETERS, so git config sees the exact
// same config as the parent git.
func lookupUserSSHSignProgram(ctx context.Context, cwd string, getenv GetenvFunc, env []string) (string, error) {
	gitBin, err := lookPathExcludingSelf("git", getenv)
	if err != nil {
		return "", nil
	}
	out, _, err := runGitConfigCmd(ctx, gitBin, cwd, env, "config", "--get", "--null", "gpg.ssh.program")
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", nil
	}
	return strings.TrimSuffix(string(out), "\x00"), nil
}

// resolveTransientSigningConfig loads local workspace state without ever
// contacting the gateway and returns gw's executable path for `gpg.ssh.program`
// and active generation ID.
//
// `gw git` injects only `gpg.ssh.program=<gw>` (besides GitHub URL/SSH
// routing). It never injects gpg.format, gpg.ssh.defaultKeyCommand,
// user.signingKey, user.name, user.email, commit.gpgSign, tag.gpgSign, or
// push.gpgSign. Users opt into gateway signing in their own Git config with
// `gpg.format=ssh` and `user.signingKey=gw:gateway` (and `commit.gpgSign=true`
// if wanted).
//
// `gw git` runs without signing entries only when GW_DIR is unset (not present
// in the environment) and upward discovery finds no .gw anywhere up to the
// ceiling/root. Local workspace errors (empty/missing/invalid explicit GW_DIR,
// a discovered .gw that disappears or cannot be opened/validated, an existing
// .gw with no active enrollment or damaged state) stop before git starts, with
// zero network calls.
func resolveTransientSigningConfig(
	ctx context.Context,
	opts GitExecOptions,
) (transientSigningConfig, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return transientSigningConfig{}, err
	}
	getenv := defaultGetenv(opts.Getenv)

	envDir, dirPresent := lookupExplicitGWDir(opts, getenv)
	if dirPresent && envDir == "" {
		return transientSigningConfig{}, fmt.Errorf("%s is empty; unset it or set it to the workspace path", EnvDir)
	}

	localCtx, cancel := context.WithTimeout(ctx, signPreflightTimeout)
	defer cancel()

	ws, err := DiscoverExisting(localCtx, opts.Cwd, getenv)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			if dirPresent {
				return transientSigningConfig{}, fmt.Errorf("%s path %q does not exist; unset %s or run \"gw init\" to enroll", EnvDir, envDir, EnvDir)
			}
			// GW_DIR is unset and upward discovery found no .gw -> plain git.
			return transientSigningConfig{}, nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return transientSigningConfig{}, fmt.Errorf("timed out opening workspace (%w); wait for any concurrent gw command to finish and retry", err)
		}
		if errors.Is(err, context.Canceled) {
			return transientSigningConfig{}, err
		}
		if !hasRemediationHint(err) {
			if dirPresent {
				return transientSigningConfig{}, fmt.Errorf("%w; fix or unset %s", err, EnvDir)
			}
			return transientSigningConfig{}, fmt.Errorf("%w; fix workspace permissions or run \"gw init\" in a clean directory", err)
		}
		return transientSigningConfig{}, err
	}
	defer ws.Close()

	lock, err := ws.LockSharedContext(localCtx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return transientSigningConfig{}, fmt.Errorf("timed out loading workspace state (%w); wait for any concurrent gw command to finish and retry", err)
		}
		if errors.Is(err, context.Canceled) {
			return transientSigningConfig{}, err
		}
		return transientSigningConfig{}, fmt.Errorf("workspace state is damaged (%w); run \"gw init\" to re-enroll", err)
	}
	gen, loadErr := ws.loadCurrentGenerationLocked()
	_ = lock.Unlock()

	if loadErr != nil {
		if errors.Is(loadErr, ErrNotEnrolled) || hasRemediationHint(loadErr) {
			return transientSigningConfig{}, loadErr
		}
		if errors.Is(loadErr, context.DeadlineExceeded) {
			return transientSigningConfig{}, fmt.Errorf("timed out loading workspace state (%w); wait for any concurrent gw command to finish and retry", loadErr)
		}
		if errors.Is(loadErr, context.Canceled) {
			return transientSigningConfig{}, loadErr
		}
		return transientSigningConfig{}, fmt.Errorf("workspace state is damaged (%w); run \"gw init\" to re-enroll", loadErr)
	}

	exe, err := installedExecutable()
	if err != nil {
		return transientSigningConfig{}, fmt.Errorf("resolve gw executable for commit signing: %w; reinstall or invoke gw by an absolute path", err)
	}
	if err := validateGitShimPath(exe); err != nil {
		return transientSigningConfig{}, fmt.Errorf("invalid gw executable path for commit signing: %w; move gw to a clean path without control characters", err)
	}

	return transientSigningConfig{
		program: exe,
		genID:   gen.ID,
	}, nil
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

// isGatewaySigningKey reports whether keyFile selects gateway signing: either
// the -f argument literally equals GitSigningKeySentinel (from
// `user.signingKey=gw:gateway`), or keyFile is a regular file whose trimmed
// content equals GitSigningKeySentinel (from `user.signingKey=key::gw:gateway`).
// A real file named `gw:gateway` in cwd is shadowed by the sentinel (reference
// it as `./gw:gateway`). Any other key (such as a personal key file or
// ssh-agent public key) returns false so gw passes the invocation through
// unchanged to the user's configured gpg.ssh.program (or ssh-keygen) without
// contacting the gateway.
func isGatewaySigningKey(keyFile string) bool {
	if keyFile == GitSigningKeySentinel {
		return true
	}
	keyBytes, err := readRegularBoundedFile(keyFile, maxSignKeyFileBytes)
	if err != nil {
		return false
	}
	return bytes.Equal(bytes.TrimSpace(keyBytes), []byte(GitSigningKeySentinel))
}

// argsReferencesGatewaySentinel reports whether args mention GitSigningKeySentinel
// directly or via any `-f <key>` / `-f<key>` key file argument.
func argsReferencesGatewaySentinel(args []string) bool {
	const keyPrefixSentinel = "key::" + GitSigningKeySentinel
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == GitSigningKeySentinel || a == keyPrefixSentinel {
			return true
		}
		if a == "-f" && i+1 < len(args) {
			next := args[i+1]
			if next == keyPrefixSentinel || isGatewaySigningKey(next) {
				return true
			}
			i++
			continue
		}
		if val, ok := strings.CutPrefix(a, "-f"); ok && val != "" {
			if val == keyPrefixSentinel || isGatewaySigningKey(val) {
				return true
			}
		}
	}
	return false
}

func nativeSignHelperResult(ctx context.Context, opts SignHelperOptions) (SignHelperResult, error) {
	nativeEnv := stripInjectedSignProgramEnv(opts.Environ)
	getenv := opts.Getenv
	if getenv == nil {
		if opts.Environ != nil {
			getenv = func(k string) string { v, _ := lookupEnvSlice(nativeEnv, k); return v }
		} else {
			getenv = os.Getenv
		}
	}
	prog, err := lookupUserSSHSignProgram(ctx, opts.Cwd, getenv, nativeEnv)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	if prog != "" && isSelfSignProgram(prog, opts.Cwd, getenv) {
		prog = ""
	}
	return SignHelperResult{
		Action:        SignHelperActionNative,
		NativeProgram: prog,
		NativeEnv:     nativeEnv,
	}, nil
}

// RunSignHelper implements the `gw -Y ...` entry point invoked by Git via
// `gpg.ssh.program`.
func RunSignHelper(ctx context.Context, args []string, opts SignHelperOptions) (SignHelperResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	inv := ClassifySignHelperArgs(args)
	if inv.Action == SignHelperActionNative {
		if argsReferencesGatewaySentinel(args) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				&UnexpectedSignHelperArgsError{Args: append([]string(nil), args...)}
		}
		return nativeSignHelperResult(ctx, opts)
	}
	if !isGatewaySigningKey(inv.KeyFile) {
		return nativeSignHelperResult(ctx, opts)
	}

	sigPath := inv.DataFile + ".sig"
	if _, err := os.Lstat(sigPath); err == nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, ErrSignatureFileExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("inspect signature path: %w", err)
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

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || hasRemediationHint(err) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("could not fetch gateway signing capabilities: %w; check gateway connectivity or run \"gw status\"", err)
	}

	hasSignCommit, grantErr := inspectSignCommitGrant(caps.LiveGrants)
	if caps.SigningPublicKey == "" {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, &SigningNotConfiguredError{}
	}
	gatewayPub, err := parseValidatedSigningPublicKey([]byte(caps.SigningPublicKey))
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			&InvalidGatewaySigningKeyError{Cause: err}
	}
	if caps.CommitIdentity == nil || gitident.Valid(caps.CommitIdentity.Name, caps.CommitIdentity.Email) != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(errors.New("gateway did not advertise a valid commit identity; ask the gateway operator to configure github.identity"))
	}
	if grantErr != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, grantErr
	}
	if !hasSignCommit {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			&MissingSignCommitGrantError{Operation: "commit signing"}
	}

	wantName := caps.CommitIdentity.Name
	wantEmail := caps.CommitIdentity.Email
	if authorName != wantName || authorEmail != wantEmail || committerName != wantName || committerEmail != wantEmail {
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
