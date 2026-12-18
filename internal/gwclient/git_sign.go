package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

const (
	// GitSigningKeySentinel is the sentinel user.signingKey value that routes
	// Git SSH commit signing to Baxter.
	GitSigningKeySentinel = "bx:baxter"

	maxSignKeyFileBytes = 64 << 10
	maxSignStderrBytes  = 16 << 10
)

var (
	// ErrMissingSignCommitGrant indicates Git asked to sign a commit but the
	// active workspace does not hold a live sign:commit grant.
	ErrMissingSignCommitGrant = errors.New("missing sign:commit grant")

	// ErrMissingSignTagGrant indicates Git asked to sign a tag but the
	// active workspace does not hold a live sign:tag grant.
	ErrMissingSignTagGrant = errors.New("missing sign:tag grant")

	// ErrSignRateLimited indicates Baxter's automatic decider rate limit was
	// reached while evaluating a signing request.
	ErrSignRateLimited = errors.New("signing automatic decider rate limited")

	// ErrInvalidGatewaySigningKey indicates Baxter advertised a signing
	// public key that failed to parse.
	ErrInvalidGatewaySigningKey = errors.New("invalid signing public key advertised by Baxter")

	// ErrSignatureFileExists indicates the target .sig file already exists.
	ErrSignatureFileExists = errors.New("signature file already exists (refusing to overwrite)")

	// ErrUnexpectedSignHelperArgs indicates the bx:baxter signing sentinel
	// appeared in a `gw -Y sign ...` invocation whose arguments do not match Git's
	// expected `-Y sign -n git -f <key> [-U] <file>` form.
	ErrUnexpectedSignHelperArgs = errors.New("unexpected signing helper arguments for Baxter sentinel")

	// ErrSignProgramLookup indicates looking up the user's configured
	// gpg.ssh.program failed.
	ErrSignProgramLookup = errors.New("look up user gpg.ssh.program")
)

// SignProgramLookupError is returned when resolving the user's own
// gpg.ssh.program fails for a non-sentinel signing helper invocation.
type SignProgramLookupError struct {
	Cause    error
	ExitCode int
}

func (e *SignProgramLookupError) Error() string {
	var cause string
	switch {
	case errors.Is(e.Cause, context.DeadlineExceeded):
		cause = "timed out running git config"
	case errors.Is(e.Cause, context.Canceled):
		cause = "canceled while running git config"
	case errors.Is(e.Cause, exec.ErrNotFound):
		cause = "git binary not found in PATH"
	case e.ExitCode > 0:
		cause = fmt.Sprintf("git config exited with status %d", e.ExitCode)
	case e.Cause != nil:
		// Use the same fixed categories as other local process errors.
		cause = FormatClientError(e.Cause)
	default:
		cause = "unknown error"
	}
	return fmt.Sprintf("look up user gpg.ssh.program: %s", cause)
}

func (e *SignProgramLookupError) Unwrap() []error {
	if e.Cause != nil {
		return []error{ErrSignProgramLookup, e.Cause}
	}
	return []error{ErrSignProgramLookup}
}

// UnexpectedSignHelperArgsError is returned when the bx:baxter signing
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
		"Baxter signing sentinel %q received unexpected arguments %q (expected -Y sign -n git -f <key> [-U] <file>)",
		GitSigningKeySentinel,
		strings.Join(sanitized, " "),
	)
}

func (e *UnexpectedSignHelperArgsError) Unwrap() error { return ErrUnexpectedSignHelperArgs }

// SignPayloadKind classifies a rejected Git signing payload.
type SignPayloadKind int

const (
	// SignPayloadInvalid is any non-commit, non-tag payload (such as
	// mergetags, preexisting commit signatures, or malformed objects).
	SignPayloadInvalid SignPayloadKind = iota
	// SignPayloadInvalidTag is a malformed or already-signed Git tag payload.
	SignPayloadInvalidTag
)

// UnsupportedSignPayloadError is returned when Git invokes the signing helper
// with a payload Baxter does not sign (malformed objects, mergetags, or
// preexisting signatures).
type UnsupportedSignPayloadError struct {
	Kind SignPayloadKind
}

func (e *UnsupportedSignPayloadError) Error() string {
	switch e.Kind {
	case SignPayloadInvalidTag:
		return "tag signing refused: payload is not an unsigned git tag (preexisting signatures are not supported)"
	default:
		return "signing refused: payload is not an unsigned git commit or tag (mergetags and preexisting signatures are not supported)"
	}
}

func (e *UnsupportedSignPayloadError) Unwrap() []error {
	switch e.Kind {
	case SignPayloadInvalidTag:
		return []error{sshpolicy.ErrInvalidTag}
	default:
		return []error{sshpolicy.ErrInvalidCommit}
	}
}

func (e *UnsupportedSignPayloadError) hasRemediationHint() bool {
	return false
}

// MissingSignCommitGrantError is returned when Git requests commit signing and
// Baxter reports that the workspace lacks a live sign:commit grant.
type MissingSignCommitGrantError struct {
	Operation string
	// Refused is set when Baxter policy refuses the agent sign:commit, so
	// the message says to ask the human instead of naming bx add.
	Refused bool
	// RequiresIntent is set when sign:commit is reachable only through an
	// approvers: decider rule and the session has no live approved intent.
	RequiresIntent bool
}

func (e *MissingSignCommitGrantError) Error() string {
	op := e.Operation
	if op == "" {
		op = "commit signing"
	}
	request := fmt.Sprintf("run \"bx add %s\" to request it", sshpolicy.PermSignCommit)
	switch {
	case e.Refused:
		request = "Baxter policy does not allow it: ask the human"
	case e.RequiresIntent:
		request = grantval.IntentHint
	}
	return fmt.Sprintf("%s failed: missing %s grant; %s, or commit without signing with \"git commit --no-gpg-sign\" (or set commit.gpgSign=false)",
		op, sshpolicy.PermSignCommit, request)
}

func (e *MissingSignCommitGrantError) Unwrap() error            { return ErrMissingSignCommitGrant }
func (e *MissingSignCommitGrantError) hasRemediationHint() bool { return true }

// MissingSignTagGrantError is returned when Git requests tag signing and
// Baxter reports that the workspace lacks a live sign:tag grant.
type MissingSignTagGrantError struct {
	Operation string
	// Refused is set when Baxter policy refuses the agent sign:tag, so
	// the message says to ask the human instead of naming bx add.
	Refused bool
	// RequiresIntent is set when sign:tag is reachable only through an
	// approvers: decider rule and the session has no live approved intent.
	RequiresIntent bool
}

func (e *MissingSignTagGrantError) Error() string {
	op := e.Operation
	if op == "" {
		op = "tag signing"
	}
	request := fmt.Sprintf("run \"bx add %s\" to request it", sshpolicy.PermSignTag)
	switch {
	case e.Refused:
		request = "Baxter policy does not allow it: ask the human"
	case e.RequiresIntent:
		request = grantval.IntentHint
	}
	return fmt.Sprintf("%s failed: missing %s grant; %s, or tag without signing with \"git tag --no-sign\" (or set tag.gpgSign=false)",
		op, sshpolicy.PermSignTag, request)
}

func (e *MissingSignTagGrantError) Unwrap() error            { return ErrMissingSignTagGrant }
func (e *MissingSignTagGrantError) hasRemediationHint() bool { return true }

// SignRateLimitedError is returned when Baxter's sign@ endpoint reports that
// automatic decision rate limits prevented evaluating a signing request.
type SignRateLimitedError struct {
	Tag bool
	// Detail carries optional sanitized server stderr for display only.
	Detail string
}

func (e *SignRateLimitedError) Error() string {
	detail := strings.TrimRight(strings.TrimSpace(SanitizeDisplayText(e.Detail)), ".")
	op := "commit signing"
	unsignedHint := `commit without signing with "git commit --no-gpg-sign" (or set commit.gpgSign=false)`
	if e.Tag {
		op = "tag signing"
		unsignedHint = `tag without signing with "git tag --no-sign" (or set tag.gpgSign=false)`
	}
	if detail != "" {
		return fmt.Sprintf("%s failed: %s; retry later or %s", op, detail, unsignedHint)
	}
	return fmt.Sprintf("%s failed: automatic decider is rate limited; retry later or %s", op, unsignedHint)
}

func (e *SignRateLimitedError) Unwrap() error            { return ErrSignRateLimited }
func (e *SignRateLimitedError) hasRemediationHint() bool { return true }

// CommitIdentityMismatchError is returned when a commit's author or committer
// differs from Baxter's configured commit identity.
type CommitIdentityMismatchError struct {
	WantName  string
	WantEmail string
}

func (e *CommitIdentityMismatchError) Error() string {
	name := SanitizeDisplayText(e.WantName)
	email := SanitizeDisplayText(e.WantEmail)
	if name == "" && email == "" {
		return "commit author/committer does not match Baxter commit identity; set git config user.name and git config user.email to Baxter commit identity, or commit unsigned with --no-gpg-sign"
	}
	return fmt.Sprintf(
		"commit author/committer does not match Baxter commit identity: both author and committer must be %s <%s>; set git config user.name %q and git config user.email %q (or -c user.name=... -c user.email=..., remove --author / GIT_AUTHOR_* overrides, or pass --reset-author when cherry-picking/rebasing/amending others' commits), or commit unsigned with --no-gpg-sign",
		name, email, name, email,
	)
}

func (e *CommitIdentityMismatchError) Unwrap() error            { return sshpolicy.ErrCommitIdentityMismatch }
func (e *CommitIdentityMismatchError) hasRemediationHint() bool { return true }

// TagIdentityMismatchError is returned when a tag's tagger differs from the
// Baxter's configured commit identity.
type TagIdentityMismatchError struct {
	WantName  string
	WantEmail string
}

func (e *TagIdentityMismatchError) Error() string {
	name := SanitizeDisplayText(e.WantName)
	email := SanitizeDisplayText(e.WantEmail)
	if name == "" && email == "" {
		return "tagger does not match Baxter commit identity; set git config user.name and git config user.email to Baxter commit identity, or tag unsigned with --no-sign"
	}
	return fmt.Sprintf(
		"tagger does not match Baxter commit identity: tagger must be %s <%s>; set git config user.name %q and git config user.email %q (or -c user.name=... -c user.email=..., remove GIT_COMMITTER_* overrides), or tag unsigned with --no-sign",
		name, email, name, email,
	)
}

func (e *TagIdentityMismatchError) Unwrap() error            { return sshpolicy.ErrTagIdentityMismatch }
func (e *TagIdentityMismatchError) hasRemediationHint() bool { return true }

// SigningNotConfiguredError is returned when Git asks gw to sign a commit or
// tag but Baxter has no signing key configured.
type SigningNotConfiguredError struct {
	Tag bool
}

func (e *SigningNotConfiguredError) Error() string {
	if e.Tag {
		return "tag signing is not configured on this Baxter (no signing key); ask the Baxter operator to configure signing.key, or tag without signing with --no-sign"
	}
	return "commit signing is not configured on this Baxter (no signing key); ask the Baxter operator to configure signing.key, or commit without signing with --no-gpg-sign"
}

func (e *SigningNotConfiguredError) Unwrap() error            { return sshpolicy.ErrSigningNotConfigured }
func (e *SigningNotConfiguredError) hasRemediationHint() bool { return true }

// InvalidGatewaySigningKeyError is returned when Baxter advertises a
// signing public key that fails to parse.
type InvalidGatewaySigningKeyError struct {
	Cause error
}

func (e *InvalidGatewaySigningKeyError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("Baxter advertised an invalid signing public key (%s); ask the Baxter operator to check signing.key", e.Cause.Error())
	}
	return "Baxter advertised an invalid signing public key; ask the Baxter operator to check signing.key"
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
	// unchanged with the original arguments and stdio before any Baxter discovery.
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

// inspectSignGrant checks caps.LiveGrants for a live signing grant matching
// permission (sign:commit or sign:tag). It rejects a missing/null live_grants
// field, any malformed entry (such as null, {}, or an empty/whitespace
// permission), and any signing entry carrying a target (contradicting the
// targetless signing protocol rule) so malformed or indeterminate capabilities
// responses are reported as Baxter protocol errors rather than a missing
// grant. Well-formed unfamiliar permissions are accepted for forward
// compatibility.
func inspectSignGrant(liveGrants []RequestPairResult, permission string) (bool, error) {
	if liveGrants == nil {
		return false, withHint(errors.New("the capabilities response from Baxter omitted live_grants; check the Baxter version or contact the Baxter operator"))
	}
	hasSign := false
	for _, g := range liveGrants {
		if g.Permission == "" || strings.TrimSpace(g.Permission) != g.Permission {
			return false, withHint(errors.New("malformed live_grants entry in the capabilities response from Baxter; check the Baxter version or contact the Baxter operator"))
		}
		if sshpolicy.IsSignPermission(g.Permission) && g.Target != "" {
			return false, withHint(fmt.Errorf("malformed %s live_grants entry with a target in the capabilities response from Baxter; check the Baxter version or contact the Baxter operator", g.Permission))
		}
		if g.Permission == permission {
			hasSign = true
		}
	}
	return hasSign, nil
}

// lookupExplicitGWDir reports whether BX_DIR is present in
// the caller's environment (even when set to an empty string) and returns its
// value.
func lookupExplicitGWDir(environ []string, rawGetenv, getenv GetenvFunc) (val string, present bool) {
	if environ != nil {
		if v, ok := lookupEnvSlice(environ, EnvDir); ok {
			return v, true
		}
	} else if rawGetenv == nil {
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

// isSelfExecutablePath reports whether val is the path to the running gw
// executable (matching os.Executable, its symlink-resolved path, or the same
// underlying file when val is an absolute path).
func isSelfExecutablePath(val string) bool {
	if val == "" {
		return false
	}
	if exe, err := os.Executable(); err == nil {
		if val == exe {
			return true
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && val == resolved {
			return true
		}
	}
	if selfInfo := SelfExecutableInfo(); selfInfo != nil && filepath.IsAbs(val) {
		return IsSameFileAs(val, selfInfo)
	}
	return false
}

// stripInjectedSignProgramEnv returns a copy of environ with bootstrap
// credentials removed and every GIT_CONFIG_* entry whose key is
// gpg.ssh.program (section and variable name case-insensitive, subsection
// exact, as git reads it) and whose value is the gw executable path
// removed, renumbering remaining GIT_CONFIG_* entries sequentially and
// updating (or omitting when zero) GIT_CONFIG_COUNT.
func stripInjectedSignProgramEnv(environ []string) []string {
	return stripInjectedSignProgramEnvMatch(environ, isSelfExecutablePath)
}

// isGPGSSHProgramKey reports whether key names gpg.ssh.program the way git
// matches config keys: section and variable name case-insensitively, the
// subsection ("ssh") exactly.
func isGPGSSHProgramKey(key string) bool {
	first := strings.IndexByte(key, '.')
	last := strings.LastIndexByte(key, '.')
	if first < 0 || first == last {
		return false
	}
	return strings.EqualFold(key[:first], "gpg") && key[first+1:last] == "ssh" && strings.EqualFold(key[last+1:], "program")
}

func stripInjectedSignProgramEnvMatch(environ []string, isSelf func(string) bool) []string {
	base := unsetEnvVars(StripBootstrapEnv(environ), envGitBin)
	rawCount, hasCount := lookupEnvSlice(base, "GIT_CONFIG_COUNT")
	if !hasCount {
		return base
	}
	count, err := parseGitConfigCount(rawCount)
	if err != nil || count == 0 {
		return base
	}

	remap := make([]int, count)
	newCount := 0
	dropped := false
	for i := range count {
		idxStr := strconv.Itoa(i)
		key, hasKey := lookupEnvSlice(base, "GIT_CONFIG_KEY_"+idxStr)
		val, hasVal := lookupEnvSlice(base, "GIT_CONFIG_VALUE_"+idxStr)
		if hasKey && hasVal && isGPGSSHProgramKey(key) && isSelf(val) {
			remap[i] = -1
			dropped = true
			continue
		}
		remap[i] = newCount
		newCount++
	}
	if !dropped {
		return base
	}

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
			nextIdx := remap[idx]
			if nextIdx < 0 {
				continue
			}
			out = append(out, prefix+strconv.Itoa(nextIdx)+"="+v)
			continue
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
// same config as the parent git. Only exit status 1 from `git config --get`
// means unset; any other failure returns a typed *SignProgramLookupError.
func lookupUserSSHSignProgram(ctx context.Context, cwd string, callerEnv []string, getenv GetenvFunc, env []string) (string, error) {
	gitBin, err := resolveHelperGitBinary(callerEnv, getenv)
	if err != nil {
		return "", &SignProgramLookupError{Cause: err}
	}
	out, _, err := runGitConfigCmd(ctx, gitBin, cwd, env, "config", "--get", "--null", "gpg.ssh.program")
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return "", &SignProgramLookupError{Cause: err}
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code := exitErr.ExitCode()
			if code == 1 {
				return "", nil
			}
			if code > 0 {
				return "", &SignProgramLookupError{Cause: err, ExitCode: code}
			}
		}
		return "", &SignProgramLookupError{Cause: err}
	}
	return strings.TrimSuffix(string(out), "\x00"), nil
}

// ClassifySignHelperArgs routes to Baxter ONLY when args exactly match one
// of the two argv shapes Git 2.56.1 uses for `gpg.ssh.program` signing:
//
//   - `-Y sign -n git -f <key> -U <file>`
//   - `-Y sign -n git -f <key> <file>`
//
// Every other invocation (including verify, find-principals, check-novalidate,
// match-principals, and any other ssh-keygen flags) execs native `ssh-keygen`
// unchanged before any workspace or Baxter discovery.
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

type parsedSignPayload struct {
	isTag          bool
	authorName     string
	authorEmail    string
	committerName  string
	committerEmail string
	taggerName     string
	taggerEmail    string
}

func validateLocalSignPayload(payload []byte) (parsedSignPayload, error) {
	if bytes.HasPrefix(payload, []byte("object ")) {
		taggerName, taggerEmail, err := sshpolicy.ValidateTagStructure(payload)
		if err != nil {
			if errors.Is(err, sshpolicy.ErrInvalidTag) {
				return parsedSignPayload{}, &UnsupportedSignPayloadError{Kind: SignPayloadInvalidTag}
			}
			return parsedSignPayload{}, err
		}
		return parsedSignPayload{
			isTag:       true,
			taggerName:  taggerName,
			taggerEmail: taggerEmail,
		}, nil
	}
	authorName, authorEmail, committerName, committerEmail, err := sshpolicy.ValidateCommitStructure(payload)
	if err != nil {
		if errors.Is(err, sshpolicy.ErrInvalidCommit) {
			return parsedSignPayload{}, &UnsupportedSignPayloadError{Kind: SignPayloadInvalid}
		}
		return parsedSignPayload{}, err
	}
	return parsedSignPayload{
		authorName:     authorName,
		authorEmail:    authorEmail,
		committerName:  committerName,
		committerEmail: committerEmail,
	}, nil
}

// isGatewaySigningKey recognizes the literal sentinel and the key file
// written by Git for key::bx:baxter.
func isGatewaySigningKey(keyFile string) bool {
	if keyFile == GitSigningKeySentinel {
		return true
	}
	keyBytes, err := readRegularBoundedFile(keyFile, maxSignKeyFileBytes)
	return err == nil && string(bytes.TrimSpace(keyBytes)) == GitSigningKeySentinel
}

// isSignActionArgs reports whether args invoke ssh-keygen's `-Y sign` action.
// Only `-Y sign` invocations are scanned for Baxter signing sentinel;
// verify, find-principals, check-novalidate, match-principals, and other
// actions pass through without inspecting or reading `-f` files.
func isSignActionArgs(args []string) bool {
	if len(args) >= 2 && args[0] == "-Y" && args[1] == "sign" {
		return true
	}
	return len(args) >= 1 && args[0] == "-Ysign"
}

// argsReferencesGatewaySentinel reports whether args mention GitSigningKeySentinel
// directly or via any `-f <key>` / `-f<key>` key file argument.
func argsReferencesGatewaySentinel(args []string) bool {
	const keyPrefixSentinel = "key::" + GitSigningKeySentinel
	isSentinelArg := func(s string) bool {
		return s == GitSigningKeySentinel || s == keyPrefixSentinel
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if isSentinelArg(a) {
			return true
		}
		if a == "-f" && i+1 < len(args) {
			next := args[i+1]
			if isSentinelArg(next) || isGatewaySigningKey(next) {
				return true
			}
			i++
			continue
		}
		if val, ok := strings.CutPrefix(a, "-f"); ok && val != "" {
			if isSentinelArg(val) || isGatewaySigningKey(val) {
				return true
			}
		}
	}
	return false
}

func nativeSignHelperResult(ctx context.Context, opts SignHelperOptions) (SignHelperResult, error) {
	getenv := opts.Getenv
	if getenv == nil {
		if opts.Environ != nil {
			getenv = func(k string) string { v, _ := lookupEnvSlice(opts.Environ, k); return v }
		} else {
			getenv = os.Getenv
		}
	}
	nativeEnv := stripInjectedSignProgramEnv(opts.Environ)
	prog, err := lookupUserSSHSignProgram(ctx, opts.Cwd, opts.Environ, getenv, nativeEnv)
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
		if isSignActionArgs(args) && argsReferencesGatewaySentinel(args) {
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
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, safeWrap(err.Error(), err)
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("read commit payload file: %w", err)
	}

	// Validate unsigned Git commit or annotated tag structure locally BEFORE
	// opening the workspace session or fetching capabilities over HTTPS.
	parsed, err := validateLocalSignPayload(payload)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}

	sessOpts := resolveSignSessionOptions(opts)
	envDir, dirPresent := lookupExplicitGWDir(opts.Environ, opts.Getenv, sessOpts.Getenv)
	sessCtx, cancelSess := context.WithTimeout(ctx, defaultControlTimeout)
	defer cancelSess()

	ws, err := discoverOrEnroll(sessCtx, sessOpts)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				fmt.Errorf("timed out opening workspace (%w); wait for any concurrent bx command to finish and retry", err)
		}
		if errors.Is(err, context.Canceled) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
		}
		if dirPresent && errors.Is(err, ErrWorkspaceNotFound) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				withHint(fmt.Errorf("%w: %s path %q does not exist; unset %s or run \"bx init\" to enroll", ErrWorkspaceNotFound, EnvDir, envDir, EnvDir))
		}
		if !hasRemediationHint(err) {
			if dirPresent {
				return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
					withHint(fmt.Errorf("%w; fix or unset %s", err, EnvDir))
			}
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				withHint(fmt.Errorf("%w; fix workspace permissions or run \"bx init\" in a clean directory", err))
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}

	if sessOpts.Getenv(EnvOrigin) == "" {
		_ = ws.Close()
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(fmt.Errorf("%s is not set; set %s to Baxter HTTPS origin", EnvOrigin, EnvOrigin))
	}
	if sessOpts.Getenv(EnvServerCert) == "" {
		_ = ws.Close()
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(fmt.Errorf("%s is not set; set %s to the pinned server certificate path", EnvServerCert, EnvServerCert))
	}

	sess, err := openGatewaySession(sessCtx, sessOpts, ws)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				fmt.Errorf("timed out opening Baxter session (%w); wait for any concurrent bx command to finish or check Baxter connectivity", err)
		}
		if !errors.Is(err, context.Canceled) && !hasRemediationHint(err) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				fmt.Errorf("%w; check %s, %s, or run \"bx status\"", err, EnvOrigin, EnvServerCert)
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
			withHint(safeWrap(fmt.Sprintf("could not fetch Baxter signing capabilities: %s; check Baxter connectivity or run \"bx status\"", FormatClientError(err)), err))
	}

	signPerm := sshpolicy.PermSignCommit
	signCmd := "sign"
	signRefused := caps.SignCommitRefused
	signRequiresIntent := caps.SignCommitRequiresIntent
	if parsed.isTag {
		signPerm = sshpolicy.PermSignTag
		signCmd = "sign-tag"
		signRefused = caps.SignTagRefused
		signRequiresIntent = caps.SignTagRequiresIntent
	}

	_, grantErr := inspectSignGrant(caps.LiveGrants, signPerm)
	if caps.SigningPublicKey == "" {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, &SigningNotConfiguredError{Tag: parsed.isTag}
	}
	gatewayPub, err := parseSigningPublicKey([]byte(caps.SigningPublicKey))
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			&InvalidGatewaySigningKeyError{Cause: err}
	}
	if caps.CommitIdentity == nil || gitident.Valid(caps.CommitIdentity.Name, caps.CommitIdentity.Email) != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			withHint(errors.New("no valid commit identity advertised by Baxter; ask the Baxter operator to configure github.identity"))
	}
	if grantErr != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, grantErr
	}

	wantName := caps.CommitIdentity.Name
	wantEmail := caps.CommitIdentity.Email
	if parsed.isTag {
		if parsed.taggerName != wantName || parsed.taggerEmail != wantEmail {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				&TagIdentityMismatchError{WantName: wantName, WantEmail: wantEmail}
		}
	} else {
		if parsed.authorName != wantName || parsed.authorEmail != wantEmail || parsed.committerName != wantName || parsed.committerEmail != wantEmail {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				&CommitIdentityMismatchError{WantName: wantName, WantEmail: wantEmail}
		}
	}

	sigOut := &boundedBuffer{limit: sshpolicy.MaxSSHSIGArmorBytes}
	errOut := &boundedBuffer{limit: maxSignStderrBytes}
	code, err := sess.RunSignCommand(ctx, signCmd, bytes.NewReader(payload), sigOut, errOut)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	if code != int(sshpolicy.SignExitOK) {
		return mapSignServerFailure(code, signFailureContext{
			isTag:          parsed.isTag,
			refused:        signRefused,
			requiresIntent: signRequiresIntent,
			wantName:       wantName,
			wantEmail:      wantEmail,
		}, errOut.String(), opts.Stderr)
	}
	if sigOut.overflow {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			safeError("Baxter returned an oversized SSH signature")
	}

	armoredSig := sigOut.String()
	if err := sshpolicy.VerifySSHSIG(gatewayPub, "git", payload, armoredSig); err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			safeWrap("Baxter returned an invalid SSH signature", err)
	}

	if err := writeSignatureFileAtomicNoClobber(sigPath, []byte(armoredSig)); err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	return SignHelperResult{Action: SignHelperActionDone, ExitCode: 0}, nil
}

// RunSignCommand sends just the unsigned Git object on the enrolled HTTP/3
// connection. Both the Git helper and an explicit sign@ invocation use it.
func (s *GatewaySession) RunSignCommand(ctx context.Context, command string, payload io.Reader, stdout, stderr io.Writer) (int, error) {
	var route string
	switch command {
	case "sign":
		route = sshpolicy.RouteSignCommit
	case "sign-tag":
		route = sshpolicy.RouteSignTag
	default:
		fmt.Fprintln(stderr, "Baxter: expected sign or sign-tag")
		return int(sshpolicy.SignExitRefused), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint.Origin.Canonical+route, io.LimitReader(payload, sshpolicy.MaxSignPayloadBytes+1))
	if err != nil {
		return 1, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := s.doRequest(s.HTTPClient, req)
	if err != nil {
		return 1, err
	}
	defer resp.Body.Close()
	data, err := readBoundedGatewayResponse(resp, sshpolicy.MaxSSHSIGArmorBytes)
	if err == nil {
		_, err = stdout.Write(data)
		return 0, err
	}
	var remote *RemoteAPIError
	if !errors.As(err, &remote) {
		return 1, err
	}
	var code sshpolicy.SignExit
	var message string
	switch remote.Code {
	case errcode.GrantMissing:
		code = sshpolicy.SignExitGrantMissing
		permission := sshpolicy.PermSignCommit
		if command == "sign-tag" {
			permission = sshpolicy.PermSignTag
		}
		message = fmt.Sprintf("missing %s. Run bx add '%s'", permission, permission)
	case errcode.LimitReached, errcode.RateLimited:
		code = sshpolicy.SignExitRateLimited
		if remote.RetryAfter > 0 {
			message = fmt.Sprintf("rate limited, retry after %d s", remote.RetryAfter)
		}
	case errcode.SigningIdentityMismatch:
		code = sshpolicy.SignExitIdentityMismatch
		message = "Git object does not match configured commit identity"
	case errcode.SigningNotConfigured:
		code = sshpolicy.SignExitNotConfigured
	case errcode.InvalidInput, errcode.BodyTooLarge:
		code = sshpolicy.SignExitInvalidPayload
	default:
		return 1, err
	}
	if message == "" {
		message = FormatClientError(remote)
	}
	fmt.Fprintln(stderr, "Baxter:", message)
	return int(code), nil
}

type signFailureContext struct {
	isTag          bool
	refused        bool
	requiresIntent bool
	wantName       string
	wantEmail      string
}

func mapSignServerFailure(code int, fctx signFailureContext, rawStderr string, stderr io.Writer) (SignHelperResult, error) {
	if code < 0 {
		return fallbackSignServerFailure(code, fctx.isTag, rawStderr, stderr)
	}
	switch sshpolicy.SignExit(uint32(code)) {
	case sshpolicy.SignExitGrantMissing:
		if fctx.isTag {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
				&MissingSignTagGrantError{
					Operation:      "tag signing",
					Refused:        fctx.refused,
					RequiresIntent: fctx.requiresIntent,
				}
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			&MissingSignCommitGrantError{
				Operation:      "commit signing",
				Refused:        fctx.refused,
				RequiresIntent: fctx.requiresIntent,
			}
	case sshpolicy.SignExitRateLimited:
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			&SignRateLimitedError{
				Tag:    fctx.isTag,
				Detail: rawStderr,
			}
	case sshpolicy.SignExitIdentityMismatch:
		if fctx.isTag {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
				&TagIdentityMismatchError{WantName: fctx.wantName, WantEmail: fctx.wantEmail}
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			&CommitIdentityMismatchError{WantName: fctx.wantName, WantEmail: fctx.wantEmail}
	case sshpolicy.SignExitNotConfigured:
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			&SigningNotConfiguredError{Tag: fctx.isTag}
	case sshpolicy.SignExitInvalidPayload:
		kind := SignPayloadInvalid
		if fctx.isTag {
			kind = SignPayloadInvalidTag
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			&UnsupportedSignPayloadError{Kind: kind}
	case sshpolicy.SignExitRefused:
		return fallbackSignServerFailure(code, fctx.isTag, rawStderr, stderr)
	default:
		// Unknown exit status (older or newer server): fall back to displaying sanitized stderr.
		return fallbackSignServerFailure(code, fctx.isTag, rawStderr, stderr)
	}
}

func fallbackSignServerFailure(code int, isTag bool, rawStderr string, stderr io.Writer) (SignHelperResult, error) {
	msg := strings.TrimSpace(rawStderr)
	if msg != "" {
		if stderr != nil {
			for line := range strings.SplitSeq(msg, "\n") {
				fmt.Fprintln(stderr, SanitizeDisplayText(line))
			}
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: code}, nil
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			safeError(SanitizeDisplayText(msg))
	}
	if isTag {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			safeError("Baxter refused tag signing")
	}
	return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
		safeError("Baxter refused commit signing")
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
		Cwd:     sessCwd,
		Getenv:  getenv,
		Now:     opts.Now,
		Mode:    CallModeWrapper,
		Notices: opts.Stderr,
	}
}

func parseSigningPublicKey(raw []byte) (ssh.PublicKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty signing public key")
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey(trimmed)
	if err != nil {
		return nil, errors.New("malformed SSH public key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("signing public key must be a single SSH public key")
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

	tmpName, err := writeExclusiveTempAt(dirFD, ".tmp.bx-sig.", data)
	if err != nil {
		return fmt.Errorf("stage signature file: %w", err)
	}
	if err := renameNoReplaceAt(dirFD, tmpName, dirFD, base); err != nil {
		_ = unix.Unlinkat(dirFD, tmpName, 0)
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
