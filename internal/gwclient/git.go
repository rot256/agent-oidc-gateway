package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const (
	// GitSSHInternalFlag is the internal flag used when bx invokes itself as
	// the Git SSH transport command (`'<abs path to bx>' --bx-ssh`).
	GitSSHInternalFlag = "--bx-ssh"

	// GitGatewayAliasHost is the RFC 2606 .invalid placeholder host used by
	// Git URL rewrites so gateway-bound GitHub URLs enter bx --bx-ssh.
	GitGatewayAliasHost = "bx.invalid"
	// GitGatewayAliasPrefix is the ssh:// URL base for GitHub URL rewrites.
	GitGatewayAliasPrefix = "ssh://git@" + GitGatewayAliasHost + "/"

	// Process-only internal env vars carrying the caller's displaced SSH
	// settings, selected git path, and invocation cwd from bx git into its
	// child helpers (bx --bx-ssh and bx -Y).
	envGitRouted         = "BX_INTERNAL_GIT_ROUTED"
	envGitCwd            = "BX_INTERNAL_GIT_CWD"
	envGitBin            = "BX_INTERNAL_GIT_BIN"
	envGitHasSSHCmd      = "BX_INTERNAL_HAS_GIT_SSH_COMMAND"
	envGitOrigSSHCmd     = "BX_INTERNAL_ORIG_GIT_SSH_COMMAND"
	envGitHasSSH         = "BX_INTERNAL_HAS_GIT_SSH"
	envGitOrigSSH        = "BX_INTERNAL_ORIG_GIT_SSH"
	envGitHasSSHVariant  = "BX_INTERNAL_HAS_GIT_SSH_VARIANT"
	envGitOrigSSHVariant = "BX_INTERNAL_ORIG_GIT_SSH_VARIANT"

	gitConfigTimeout = 10 * time.Second
)

// GitHubHostPrefixes are the canonical GitHub URL prefixes mapped to
// GitGatewayAliasPrefix for fetch, push, and explicit pushurl operations.
var GitHubHostPrefixes = []string{
	"https://github.com/",
	"git@github.com:",
	"ssh://git@github.com/",
	"ssh://git@github.com:22/",
}

// GitConfigEntry is one Git config key/value pair.
type GitConfigEntry struct {
	Key   string
	Value string
}

// GitExecOptions configures PrepareGitExec.
type GitExecOptions struct {
	Cwd     string
	Getenv  GetenvFunc
	Environ []string
	Now     func() time.Time
	GitBin  string
	// Notices receives the line gw prints when it enrolls before starting
	// git, and a warning when that enrollment fails; nil means os.Stderr.
	Notices io.Writer
}

// GitExecPlan is the resulting argv and environment for execing git.
type GitExecPlan struct {
	Args []string
	Env  []string
}

// TransientHostConfigEntries returns the GitHub -> gw.invalid insteadOf entries
// applied by gw git. Ordinary insteadOf rewrites both fetch URLs and explicit
// pushurl entries without discarding foreign push URLs on multi-URL remotes or
// overriding longer caller insteadOf mirror rules on push.
func TransientHostConfigEntries() []GitConfigEntry {
	entries := make([]GitConfigEntry, 0, len(GitHubHostPrefixes))
	for _, prefix := range GitHubHostPrefixes {
		entries = append(entries, GitConfigEntry{
			Key:   "url." + GitGatewayAliasPrefix + ".insteadOf",
			Value: prefix,
		})
	}
	return entries
}

// IsCompatibleSSHVariant reports whether v accepts OpenSSH-style arguments.
func IsCompatibleSSHVariant(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "auto", "ssh":
		return true
	default:
		return false
	}
}

// validateGitShimPath rejects non-clean paths and control characters while
// supporting spaces and apostrophes.
func validateGitShimPath(p string) error {
	if err := validateCleanAbsPath(p); err != nil {
		return err
	}
	if strings.ContainsFunc(p, unicode.IsControl) {
		return rejectPath("path contains control characters")
	}
	return nil
}

// resolveGitShimExecutable returns the validated absolute path to gw for
// transient GIT_SSH_COMMAND and gpg.ssh.program routing.
func resolveGitShimExecutable() (string, error) {
	exe, err := installedExecutable()
	if err != nil {
		return "", err
	}
	if err := validateGitShimPath(exe); err != nil {
		return "", fmt.Errorf("invalid bx path: %w", err)
	}
	return exe, nil
}

// resolveGitSSHCommand returns `'<abs path to bx>' --bx-ssh` for transient
// GIT_SSH_COMMAND routing.
func resolveGitSSHCommand() (string, error) {
	exe, err := resolveGitShimExecutable()
	if err != nil {
		return "", err
	}
	return shellQuote(exe) + " " + GitSSHInternalFlag, nil
}

// ErrInvalidGitBin indicates BX_INTERNAL_GIT_BIN is missing, empty, not an
// absolute path, or resolves to the gw executable itself.
var ErrInvalidGitBin = errors.New("invalid " + envGitBin)

// GitBinErrorReason classifies why BX_INTERNAL_GIT_BIN was rejected.
type GitBinErrorReason int

const (
	// GitBinReasonMissing indicates BX_INTERNAL_GIT_BIN was absent in a routed git environment.
	GitBinReasonMissing GitBinErrorReason = iota
	// GitBinReasonEmpty indicates BX_INTERNAL_GIT_BIN was empty in a routed git environment.
	GitBinReasonEmpty
	// GitBinReasonNotAbsolute indicates BX_INTERNAL_GIT_BIN was not an absolute path.
	GitBinReasonNotAbsolute
	// GitBinReasonResolvesToSelf indicates BX_INTERNAL_GIT_BIN resolves to bx itself.
	GitBinReasonResolvesToSelf
)

// InvalidGitBinError is returned when a git helper cannot accept BX_INTERNAL_GIT_BIN.
type InvalidGitBinError struct {
	Reason GitBinErrorReason
}

func (e *InvalidGitBinError) Error() string {
	switch e.Reason {
	case GitBinReasonMissing:
		return fmt.Sprintf("missing %s in routed git environment", envGitBin)
	case GitBinReasonEmpty:
		return fmt.Sprintf("empty %s in routed git environment", envGitBin)
	case GitBinReasonNotAbsolute:
		return fmt.Sprintf("invalid %s: must be an absolute path", envGitBin)
	case GitBinReasonResolvesToSelf:
		return fmt.Sprintf("invalid %s: resolves to bx itself", envGitBin)
	default:
		return ErrInvalidGitBin.Error()
	}
}

func (e *InvalidGitBinError) Unwrap() error { return ErrInvalidGitBin }

// PrepareGitExec builds the transient GitHub and commit-signing routing
// environment for `gw git <args>` without parsing Git arguments or writing
// into repository config. It contacts Baxter only to enroll once, when
// BX_ORIGIN and a bootstrap token are set and the workspace has no usable
// enrollment (see enrollBeforeExec); a usable identity costs no request.
// Whether to sign is left to Git's own configuration (commit.gpgSign,
// tag.gpgSign, push.gpgSign, -S, --no-gpg-sign).
// When BX_INTERNAL_GIT_ROUTED is already present in the environment (with any
// value, including empty), it passes through to native git with bootstrap
// credentials scrubbed and BX_INTERNAL_GIT_BIN updated to the git binary
// selected by this invocation; a child that unsets the marker while keeping
// gw's transient settings gets whatever git does with that environment, the
// same as plain git.
func PrepareGitExec(ctx context.Context, args []string, opts GitExecOptions) (GitExecPlan, error) {
	if _, ok := lookupEnvSlice(opts.Environ, envGitRouted); ok {
		env := StripBootstrapEnv(opts.Environ)
		if absGit := resolveAbsoluteGitBin(opts.GitBin, opts.Cwd); absGit != "" {
			env = setEnvVar(env, envGitBin, absGit)
		} else {
			env = unsetEnvVars(env, envGitBin)
		}
		return GitExecPlan{
			Args: append([]string(nil), args...),
			Env:  env,
		}, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return GitExecPlan{}, err
		}
	}
	exe, err := resolveGitShimExecutable()
	if err != nil {
		return GitExecPlan{}, err
	}
	// git's bx helpers (bx --bx-ssh, bx -Y sign) run without the bootstrap
	// token, so enroll here, before git starts, when the workspace has no
	// usable enrollment. A failure only warns: git commands that never reach
	// Baxter still work, and a helper that needs it reports the problem.
	enrollCtx := ctx
	if enrollCtx == nil {
		enrollCtx = context.Background()
	}
	if _, _, err := enrollBeforeExecOrWarn(enrollCtx, SessionOptions{Cwd: opts.Cwd, Getenv: opts.Getenv, Now: opts.Now, Warnings: opts.Notices, Notices: opts.Notices}, true); err != nil {
		return GitExecPlan{}, err
	}
	shimCmd := shellQuote(exe) + " " + GitSSHInternalFlag
	env := buildRoutedGitEnv(opts.Environ, opts.Cwd, opts.Getenv, shimCmd, exe, opts.GitBin)
	return GitExecPlan{
		Args: append([]string(nil), args...),
		Env:  env,
	}, nil
}

// resolveAbsoluteGitBin makes a relative gitBin absolute by prefixing cwd (or
// os.Getwd) WITHOUT filepath.Clean, and returns already-absolute paths
// verbatim, so ".." components after symlinks keep their filesystem meaning.
func resolveAbsoluteGitBin(gitBin, cwd string) string {
	if gitBin == "" {
		return ""
	}
	if filepath.IsAbs(gitBin) {
		return gitBin
	}
	base := cwd
	if base == "" || !filepath.IsAbs(base) {
		wd, err := os.Getwd()
		if err != nil || !filepath.IsAbs(wd) {
			return ""
		}
		base = wd
	}
	if strings.HasSuffix(base, "/") {
		return base + gitBin
	}
	return base + "/" + gitBin
}

// lookupHelperEnv reports whether key is set in environ (when non-nil) or via
// getenv, preserving empty-but-present entries when environ is supplied.
func lookupHelperEnv(environ []string, getenv GetenvFunc, key string) (string, bool) {
	if environ != nil {
		if v, ok := lookupEnvSlice(environ, key); ok {
			return v, true
		}
	}
	if getenv != nil {
		if v := getenv(key); v != "" {
			return v, true
		}
		return "", false
	}
	if environ == nil {
		return os.LookupEnv(key)
	}
	return "", false
}

// resolveHelperGitBinary returns the absolute git path selected by `gw git`
// when invoked as its child (via envGitBin). When BX_INTERNAL_GIT_ROUTED is
// present, a missing, empty, non-absolute, or self-resolving value fails with
// *InvalidGitBinError instead of re-searching PATH. Outside `gw git`, it falls
// back to a PATH lookup excluding self when envGitBin is unset.
func resolveHelperGitBinary(environ []string, getenv GetenvFunc) (string, error) {
	_, routed := lookupHelperEnv(environ, getenv, envGitRouted)
	gitBin, hasGitBin := lookupHelperEnv(environ, getenv, envGitBin)
	if routed {
		if !hasGitBin {
			return "", &InvalidGitBinError{Reason: GitBinReasonMissing}
		}
		if gitBin == "" {
			return "", &InvalidGitBinError{Reason: GitBinReasonEmpty}
		}
	}
	if gitBin != "" {
		if !filepath.IsAbs(gitBin) {
			return "", &InvalidGitBinError{Reason: GitBinReasonNotAbsolute}
		}
		if isSelfExecutablePath(gitBin) {
			return "", &InvalidGitBinError{Reason: GitBinReasonResolvesToSelf}
		}
		return gitBin, nil
	}
	if getenv == nil && environ != nil {
		if _, hasPATH := lookupEnvSlice(environ, "PATH"); hasPATH {
			getenv = func(k string) string { v, _ := lookupEnvSlice(environ, k); return v }
		} else {
			getenv = func(k string) string {
				if k == "PATH" {
					return "/bin:/usr/bin"
				}
				v, _ := lookupEnvSlice(environ, k)
				return v
			}
		}
	}
	return lookPathExcludingSelf("git", getenv)
}

func buildRoutedGitEnv(
	environ []string,
	cwd string,
	getenv GetenvFunc,
	shimCmd string,
	signProgram string,
	gitBin string,
) []string {
	getenv = defaultGetenv(getenv)
	env := StripBootstrapEnv(environ)

	// Append host-wide GitHub rewrites (after caller insteadOf rules so caller
	// equal-length ties keep precedence) and gpg.ssh.program=<gw> so gw
	// intercepts bx:baxter while forwarding everything else to the user's
	// configured gpg.ssh.program (or ssh-keygen).
	// If the caller supplied an invalid or overflowing GIT_CONFIG_COUNT, leave
	// it untouched without adding any config entries so native git reports its
	// own error (or runs commands that ignore config).
	entries := TransientHostConfigEntries()
	if signProgram != "" {
		entries = append(entries, GitConfigEntry{Key: "gpg.ssh.program", Value: signProgram})
	}
	if appended, err := AppendGitConfigEnv(env, entries); err == nil {
		env = appended
	}

	// Preserve displaced caller SSH settings in process-only env vars (never on
	// disk, never in argv) so bx --bx-ssh can restore them for foreign hosts.
	if origCmd, ok := lookupEnvSlice(environ, "GIT_SSH_COMMAND"); ok {
		env = setEnvVar(env, envGitHasSSHCmd, "1")
		env = setEnvVar(env, envGitOrigSSHCmd, origCmd)
	} else {
		env = unsetEnvVars(env, envGitHasSSHCmd, envGitOrigSSHCmd)
	}
	if origSSH, ok := lookupEnvSlice(environ, "GIT_SSH"); ok {
		env = setEnvVar(env, envGitHasSSH, "1")
		env = setEnvVar(env, envGitOrigSSH, origSSH)
	} else {
		env = unsetEnvVars(env, envGitHasSSH, envGitOrigSSH)
	}
	if origVar, ok := lookupEnvSlice(environ, "GIT_SSH_VARIANT"); ok {
		env = setEnvVar(env, envGitHasSSHVariant, "1")
		env = setEnvVar(env, envGitOrigSSHVariant, origVar)
	} else {
		env = unsetEnvVars(env, envGitHasSSHVariant, envGitOrigSSHVariant)
	}

	// Record the invocation's cwd when BX_DIR is unset so Git's later chdir
	// (-C, clone) cannot cause bx --bx-ssh to discover a different workspace.
	if getenv(EnvDir) == "" {
		if cwd == "" {
			cwd, _ = os.Getwd()
		}
		if cwd != "" {
			env = setEnvVar(env, envGitCwd, cwd)
		}
	} else {
		env = unsetEnvVars(env, envGitCwd)
	}

	if absGit := resolveAbsoluteGitBin(gitBin, cwd); absGit != "" {
		env = setEnvVar(env, envGitBin, absGit)
	} else {
		env = unsetEnvVars(env, envGitBin)
	}

	env = setEnvVar(env, envGitRouted, "1")
	env = setEnvVar(env, "GIT_SSH_COMMAND", shimCmd)
	env = setEnvVar(env, "GIT_SSH_VARIANT", "ssh")
	return env
}

func runGitConfigCmd(ctx context.Context, gitBin, dir string, environ []string, args ...string) ([]byte, []byte, error) {
	runCtx, cancel := context.WithTimeout(ctx, gitConfigTimeout)
	defer cancel()

	full := make([]string, 0, len(args)+7)
	full = append(full, "--no-pager")
	if dir != "" {
		full = append(full, "-C", dir)
	}
	full = append(full, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false")
	full = append(full, args...)

	cmd := exec.CommandContext(runCtx, gitBin, full...)
	env := StripBootstrapEnv(environ)
	env = setEnvVar(env, "GIT_TERMINAL_PROMPT", "0")
	env = setEnvVar(env, "GIT_OPTIONAL_LOCKS", "0")
	env = setEnvVar(env, "LC_ALL", "C")
	cmd.Env = env

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil && runCtx.Err() != nil {
		return outBuf.Bytes(), errBuf.Bytes(), runCtx.Err()
	}
	return outBuf.Bytes(), errBuf.Bytes(), err
}

// parseGitConfigCount parses GIT_CONFIG_COUNT using Git's exact
// strtoul(env, &endp, 10) + <= INT_MAX semantics:
//   - empty string -> 0
//   - leading ASCII C whitespace (' ', '\t', '\n', '\v', '\f', '\r') is skipped
//   - optional '+' or '-' sign (with '-' accepted only for zero, matching
//     strtoul wrapping -0 to 0UL and non-zero negatives to > INT_MAX)
//   - remaining bytes must be one or more base-10 ASCII digits with no trailing
//     whitespace or suffixes, and value <= math.MaxInt32.
func parseGitConfigCount(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	i := 0
	for i < len(raw) {
		switch raw[i] {
		case ' ', '\t', '\n', '\v', '\f', '\r':
			i++
		default:
			goto doneWS
		}
	}
doneWS:
	s := raw[i:]
	if s == "" {
		return 0, fmt.Errorf("invalid GIT_CONFIG_COUNT value %q", raw)
	}
	neg := false
	switch s[0] {
	case '+':
		s = s[1:]
	case '-':
		neg = true
		s = s[1:]
	}
	if s == "" {
		return 0, fmt.Errorf("invalid GIT_CONFIG_COUNT value %q", raw)
	}
	var n uint64
	for j := 0; j < len(s); j++ {
		c := s[j]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid GIT_CONFIG_COUNT value %q", raw)
		}
		n = n*10 + uint64(c-'0')
		if n > math.MaxInt32 {
			return 0, fmt.Errorf("GIT_CONFIG_COUNT %q exceeds INT_MAX", raw)
		}
	}
	if neg && n != 0 {
		return 0, fmt.Errorf("negative GIT_CONFIG_COUNT value %q", raw)
	}
	return int(n), nil
}

// AppendGitConfigEnv appends entries to GIT_CONFIG_COUNT/KEY/VALUE in environ,
// preserving all existing caller entries verbatim.
func AppendGitConfigEnv(environ []string, entries []GitConfigEntry) ([]string, error) {
	out := make([]string, len(environ))
	copy(out, environ)
	if len(entries) == 0 {
		return out, nil
	}

	existing := 0
	if raw, ok := lookupEnvSlice(out, "GIT_CONFIG_COUNT"); ok {
		n, err := parseGitConfigCount(raw)
		if err != nil {
			return nil, err
		}
		existing = n
	}
	if existing > math.MaxInt32-len(entries) {
		return nil, fmt.Errorf("GIT_CONFIG_COUNT %d overflows INT_MAX when appending %d entries", existing, len(entries))
	}

	for i, e := range entries {
		idx := existing + i
		out = setEnvVar(out, "GIT_CONFIG_KEY_"+strconv.Itoa(idx), e.Key)
		out = setEnvVar(out, "GIT_CONFIG_VALUE_"+strconv.Itoa(idx), e.Value)
	}
	out = setEnvVar(out, "GIT_CONFIG_COUNT", strconv.Itoa(existing+len(entries)))
	return out, nil
}

func lookupEnvSlice(environ []string, key string) (string, bool) {
	prefix := key + "="
	val := ""
	found := false
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			val = kv[len(prefix):]
			found = true
		}
	}
	return val, found
}

func setEnvVar(environ []string, key, value string) []string {
	prefix := key + "="
	replaced := false
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+value)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}

func unsetEnvVars(environ []string, keys ...string) []string {
	drop := make(map[string]bool, len(keys))
	for _, k := range keys {
		drop[k] = true
	}
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if drop[k] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func installedExecutable() (string, error) {
	path, err := os.Executable()
	if err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if err != nil || !filepath.IsAbs(path) {
		return "", fmt.Errorf("could not find the installed bx executable")
	}
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Mode&0o111 == 0 || st.Mode&0o022 != 0 || (!rootOwned(st.Uid) && st.Uid != uint32(os.Geteuid())) {
		return "", fmt.Errorf("installed bx executable is not a trusted file")
	}
	dirFD, _, err := openDirPathNoFollow(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("installed bx executable is not in a trusted directory")
	}
	_ = syscall.Close(dirFD)
	return path, nil
}
