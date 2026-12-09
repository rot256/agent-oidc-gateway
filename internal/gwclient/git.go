package gwclient

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// GitSSHInternalFlag is the internal flag used when gw invokes itself as
	// the Git SSH transport command (`'<abs path to gw>' --gw-ssh`).
	GitSSHInternalFlag = "--gw-ssh"

	// GitGatewayAliasHost is the RFC 2606 .invalid placeholder host used by
	// Git URL rewrites so gateway-bound GitHub URLs enter gw --gw-ssh.
	GitGatewayAliasHost = "gw.invalid"
	// GitGatewayAliasPrefix is the ssh:// URL base for GitHub URL rewrites.
	GitGatewayAliasPrefix = "ssh://git@" + GitGatewayAliasHost + "/"

	// Process-only internal env vars carrying the caller's displaced SSH
	// settings, selected git path, and invocation cwd from gw git into its
	// child helpers (gw --gw-ssh and gw -Y).
	envGitRouted         = "GW_INTERNAL_GIT_ROUTED"
	envGitCwd            = "GW_INTERNAL_GIT_CWD"
	envGitBin            = "GW_INTERNAL_GIT_BIN"
	envGitHasSSHCmd      = "GW_INTERNAL_HAS_GIT_SSH_COMMAND"
	envGitOrigSSHCmd     = "GW_INTERNAL_ORIG_GIT_SSH_COMMAND"
	envGitHasSSH         = "GW_INTERNAL_HAS_GIT_SSH"
	envGitOrigSSH        = "GW_INTERNAL_ORIG_GIT_SSH"
	envGitHasSSHVariant  = "GW_INTERNAL_HAS_GIT_SSH_VARIANT"
	envGitOrigSSHVariant = "GW_INTERNAL_ORIG_GIT_SSH_VARIANT"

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
		return "", fmt.Errorf("invalid gw path: %w", err)
	}
	return exe, nil
}

// resolveGitSSHCommand returns `'<abs path to gw>' --gw-ssh` for transient
// GIT_SSH_COMMAND routing.
func resolveGitSSHCommand() (string, error) {
	exe, err := resolveGitShimExecutable()
	if err != nil {
		return "", err
	}
	return shellQuote(exe) + " " + GitSSHInternalFlag, nil
}

// PrepareGitExec builds the transient GitHub and commit-signing routing
// environment for `gw git <args>` without contacting the gateway, opening the
// workspace, parsing Git arguments, or writing into repository config.
// Whether to sign is left to Git's own configuration (commit.gpgSign,
// tag.gpgSign, push.gpgSign, -S, --no-gpg-sign).
// When GW_INTERNAL_GIT_ROUTED is already present in the environment (with any
// value, including empty), it passes through to native git unchanged (bootstrap
// credentials still scrubbed); a child that unsets the marker while keeping
// gw's transient settings gets whatever git does with that environment, the
// same as plain git.
func PrepareGitExec(ctx context.Context, args []string, opts GitExecOptions) (GitExecPlan, error) {
	if _, ok := lookupEnvSlice(opts.Environ, envGitRouted); ok {
		return GitExecPlan{
			Args: append([]string(nil), args...),
			Env:  StripBootstrapEnv(opts.Environ),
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
	shimCmd := shellQuote(exe) + " " + GitSSHInternalFlag
	env := buildRoutedGitEnv(opts.Environ, opts.Cwd, opts.Getenv, shimCmd, exe, opts.GitBin)
	return GitExecPlan{
		Args: append([]string(nil), args...),
		Env:  env,
	}, nil
}

func resolveAbsoluteGitBin(gitBin, cwd string) string {
	if gitBin == "" {
		return ""
	}
	if filepath.IsAbs(gitBin) {
		return filepath.Clean(gitBin)
	}
	if cwd != "" && filepath.IsAbs(cwd) {
		return filepath.Join(cwd, gitBin)
	}
	if abs, err := filepath.Abs(gitBin); err == nil {
		return abs
	}
	return ""
}

// resolveHelperGitBinary returns the absolute git path selected by `gw git`
// when invoked as its child (via envGitBin), falling back to a PATH lookup
// excluding self only when invoked outside `gw git`.
func resolveHelperGitBinary(getenv GetenvFunc) (string, error) {
	getenv = defaultGetenv(getenv)
	if gitBin := getenv(envGitBin); gitBin != "" {
		if !filepath.IsAbs(gitBin) {
			return "", fmt.Errorf("invalid %s: must be an absolute path", envGitBin)
		}
		return filepath.Clean(gitBin), nil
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
	// intercepts gw:gateway while forwarding everything else to the user's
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
	// disk, never in argv) so gw --gw-ssh can restore them for foreign hosts.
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

	// Record the invocation's cwd when GW_DIR is unset so Git's later chdir
	// (-C, clone) cannot cause gw --gw-ssh to discover a different workspace.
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
