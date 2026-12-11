package gwclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
)

// GitForeignSSHLauncher describes the caller's effective SSH launcher for
// non-gateway hosts.
type GitForeignSSHLauncher struct {
	Kind    string // "command" (shell command string), "exec" (GIT_SSH executable), or "default" (ssh)
	Command string
}

// GitSSHShimAction describes the outcome of RunGitSSHShim.
type GitSSHShimAction int

const (
	// GitSSHActionDone means the gateway SSH command finished (check ExitCode).
	GitSSHActionDone GitSSHShimAction = iota
	// GitSSHActionForeignExec means the caller should exec ForeignLauncher with
	// ForeignArgs and ForeignEnv.
	GitSSHActionForeignExec
)

// GitSSHShimResult is returned by RunGitSSHShim.
type GitSSHShimResult struct {
	Action          GitSSHShimAction
	ExitCode        int
	ForeignLauncher GitForeignSSHLauncher
	ForeignArgs     []string
	ForeignEnv      []string
}

// GitSSHShimOptions configures RunGitSSHShim.
type GitSSHShimOptions struct {
	Cwd     string
	Getenv  GetenvFunc
	Environ []string
	Now     func() time.Time
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
}

// isReservedAliasToken reports whether raw names the reserved gw.invalid host
// either as a URL or as a bare OpenSSH destination token (e.g. git@gw.invalid).
func isReservedAliasToken(raw string) bool {
	if raw == "" {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "://") {
		_, afterScheme, _ := strings.Cut(lower, "://")
		authority, _, _ := strings.Cut(afterScheme, "/")
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			authority = authority[at+1:]
		}
		host, _, _ := strings.Cut(authority, ":")
		return strings.TrimSuffix(host, ".") == GitGatewayAliasHost
	}
	if colon := strings.IndexByte(lower, ':'); colon > 0 && !strings.Contains(lower[:colon], "/") {
		hostPart := lower[:colon]
		if at := strings.LastIndexByte(hostPart, '@'); at >= 0 {
			hostPart = hostPart[at+1:]
		}
		return strings.TrimSuffix(hostPart, ".") == GitGatewayAliasHost
	}
	host := lower
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	return strings.TrimSuffix(host, ".") == GitGatewayAliasHost
}

// isOwnGitSSHCommand reports whether a file-scope core.sshCommand invokes
// gw as its internal Git SSH transport (`'<path to gw>' --gw-ssh`).
func isOwnGitSSHCommand(raw string) bool {
	tokens, ok := splitPOSIXSingleQuotedWords(strings.TrimSpace(raw))
	if !ok || len(tokens) < 2 {
		return false
	}
	return tokens[1] == GitSSHInternalFlag
}

func splitPOSIXSingleQuotedWords(s string) ([]string, bool) {
	var words []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		var b strings.Builder
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			switch s[i] {
			case '\'':
				i++
				for i < len(s) && s[i] != '\'' {
					b.WriteByte(s[i])
					i++
				}
				if i >= len(s) {
					return nil, false
				}
				i++
			case '"':
				i++
				for i < len(s) && s[i] != '"' {
					if s[i] == '\\' && i+1 < len(s) {
						i++
					}
					b.WriteByte(s[i])
					i++
				}
				if i >= len(s) {
					return nil, false
				}
				i++
			default:
				b.WriteByte(s[i])
				i++
			}
		}
		words = append(words, b.String())
	}
	return words, true
}

func resolveGitSSHGetenv(opts GitSSHShimOptions) GetenvFunc {
	if opts.Getenv != nil {
		return opts.Getenv
	}
	if opts.Environ != nil {
		return func(k string) string { v, _ := lookupEnvSlice(opts.Environ, k); return v }
	}
	return defaultGetenv(nil)
}

// RunGitSSHShim implements the `'<abs path to gw>' --gw-ssh` transport entry
// point invoked by Git via `GIT_SSH_COMMAND` under `gw git`.
func RunGitSSHShim(ctx context.Context, sshArgs []string, opts GitSSHShimOptions) (GitSSHShimResult, error) {
	getenv := resolveGitSSHGetenv(opts)
	isTransient := getenv(envGitRouted) == "1"

	foreignResult := func() (GitSSHShimResult, error) {
		return resolveForeignGitSSH(ctx, sshArgs, isTransient, opts)
	}

	// Parse Git's SSH argv with the pinned OpenSSH 10.6p2 option grammar.
	preOpts, idx, sawEndOfOpts, preQuery, preErr := parseSSHOptLoop(sshArgs, 0, false)
	if preQuery || preErr || idx >= len(sshArgs) {
		if slices.ContainsFunc(sshArgs, isReservedAliasToken) {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				errors.New("unsupported SSH query against gateway alias host")
		}
		return foreignResult()
	}

	destRaw := sshArgs[idx]
	idx++
	var postOpts []sshParsedOption
	var postQuery, postErr bool
	if !sawEndOfOpts && idx < len(sshArgs) {
		postOpts, idx, _, postQuery, postErr = parseSSHOptLoop(sshArgs, idx, true)
	}
	dest := parseSSHDestination(destRaw)

	isReservedAlias := dest.ok && dest.host == GitGatewayAliasHost
	isGitHubHost := dest.ok && dest.host == "github.com"

	if !isReservedAlias && !isGitHubHost {
		if isReservedAliasToken(destRaw) {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				errors.New("malformed gateway alias destination")
		}
		return foreignResult()
	}

	// Destination is either gw.invalid or github.com.
	if postQuery {
		if isReservedAlias {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				errors.New("unsupported SSH query against gateway alias host")
		}
		return foreignResult()
	}

	user := dest.user
	for _, opt := range preOpts {
		if opt.flag == 'l' && user == "" {
			user = opt.arg
		}
	}
	for _, opt := range postOpts {
		if opt.flag == 'l' && user == "" {
			user = opt.arg
		}
	}

	var (
		network         = "tcp"
		effectivePort   int
		sendGitProtocol bool
		optErr          error
	)
	checkOpt := func(opt sshParsedOption) error {
		switch opt.flag {
		case '4':
			network = "tcp4"
		case '6':
			network = "tcp6"
		case 'T':
		case 'p':
			if effectivePort == 0 {
				p, err := parseSSHPort(opt.arg)
				if err != nil {
					return errors.New("invalid SSH port")
				}
				effectivePort = p
			}
		case 'o':
			if !isSendEnvGitProtocol(opt.arg) {
				return errors.New("unsupported SSH -o option for gateway Git transport")
			}
			sendGitProtocol = true
		default:
			return fmt.Errorf("unsupported SSH flag -%c for gateway Git transport", opt.flag)
		}
		return nil
	}

	for _, opt := range preOpts {
		if optErr = checkOpt(opt); optErr != nil {
			break
		}
	}
	if optErr == nil && dest.port != 0 && effectivePort == 0 {
		effectivePort = dest.port
	}
	if optErr == nil {
		for _, opt := range postOpts {
			if optErr = checkOpt(opt); optErr != nil {
				break
			}
		}
	}

	cmdArgs := sshArgs[idx:]
	cmd := strings.Join(cmdArgs, " ")
	_, parseCmdErr := gitgw.ParseExecCommand(cmd)

	if isGitHubHost {
		nonCanonical := dest.badPort || dest.hasURIParams || postErr ||
			user != "git" || (effectivePort != 0 && effectivePort != 22) ||
			parseCmdErr != nil
		if nonCanonical {
			return foreignResult()
		}
		if optErr != nil {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError}, optErr
		}
	} else {
		// git-lfs runs its own SSH commands against the remote, with
		// options of its own (connection multiplexing); name the real
		// reason rather than the first option the gateway refuses.
		if errors.Is(parseCmdErr, gitgw.ErrLFSUnsupported) {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError}, parseCmdErr
		}
		if dest.badPort || dest.hasURIParams || postErr {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				errors.New("invalid SSH arguments for gateway Git transport")
		}
		if user != "git" {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				errors.New("gateway Git transport requires user git")
		}
		if effectivePort != 0 && effectivePort != 22 {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				errors.New("gateway Git transport does not accept a custom port on the alias host")
		}
		if optErr != nil {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError}, optErr
		}
		if parseCmdErr != nil {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				fmt.Errorf("unsupported gateway Git command: %w", parseCmdErr)
		}
	}

	var sendEnv map[string]string
	if sendGitProtocol {
		if val := getenv("GIT_PROTOCOL"); val != "" {
			sendEnv = map[string]string{"GIT_PROTOCOL": val}
		}
	}

	// Resolve workspace locator: use GW_DIR if set, else the gw git
	// invocation's original cwd so Git's later chdir (-C, clone) cannot switch
	// workspaces.
	sessCwd := opts.Cwd
	if isTransient && getenv(EnvDir) == "" {
		if origCwd := getenv(envGitCwd); origCwd != "" {
			sessCwd = origCwd
		}
	}

	code, err := ExecGatewaySSH(ctx, SSHExecOptions{
		SessionOptions: SessionOptions{
			Cwd:    sessCwd,
			Getenv: getenv,
			Now:    opts.Now,
			Mode:   CallModeWrapper,
		},
		User:    "git",
		Host:    "", // explicit gateway endpoint from authenticated capabilities
		Port:    0,
		Network: network,
		SendEnv: sendEnv,
		Command: cmd,
		Stdin:   opts.Stdin,
		Stdout:  opts.Stdout,
		Stderr:  opts.Stderr,
	})
	return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: code}, err
}

func resolveForeignGitSSH(
	ctx context.Context,
	sshArgs []string,
	isTransient bool,
	opts GitSSHShimOptions,
) (GitSSHShimResult, error) {
	getenv := resolveGitSSHGetenv(opts)
	env := unsetEnvVars(StripBootstrapEnv(opts.Environ), envGitBin)

	var launcher GitForeignSSHLauncher
	if isTransient {
		// Restore caller's original SSH env vars and remove internal markers.
		origVariant := ""
		if getenv(envGitHasSSHVariant) == "1" {
			origVariant = getenv(envGitOrigSSHVariant)
			env = setEnvVar(env, "GIT_SSH_VARIANT", origVariant)
		} else {
			env = unsetEnvVars(env, "GIT_SSH_VARIANT")
		}
		origCmd := ""
		if getenv(envGitHasSSHCmd) == "1" {
			origCmd = getenv(envGitOrigSSHCmd)
			env = setEnvVar(env, "GIT_SSH_COMMAND", origCmd)
		} else {
			env = unsetEnvVars(env, "GIT_SSH_COMMAND")
		}
		origSSH := ""
		if getenv(envGitHasSSH) == "1" {
			origSSH = getenv(envGitOrigSSH)
			env = setEnvVar(env, "GIT_SSH", origSSH)
		} else {
			env = unsetEnvVars(env, "GIT_SSH")
		}
		env = unsetEnvVars(env,
			envGitRouted, envGitCwd,
			envGitHasSSHCmd, envGitOrigSSHCmd,
			envGitHasSSH, envGitOrigSSH,
			envGitHasSSHVariant, envGitOrigSSHVariant,
		)

		if !IsCompatibleSSHVariant(origVariant) {
			return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError},
				safeError(fmt.Sprintf("non-OpenSSH GIT_SSH_VARIANT=%q is not supported with gw git; use plain git for non-OpenSSH SSH transports", origVariant))
		}

		// Resolve foreign launcher in exact Git precedence order:
		// GIT_SSH_COMMAND > file-scope core.sshCommand > GIT_SSH > ssh.
		switch {
		case origCmd != "" && !isOwnGitSSHCommand(origCmd):
			launcher = GitForeignSSHLauncher{Kind: "command", Command: origCmd}
		default:
			coreCmd, err := lookupFileCoreSSHCommand(ctx, opts.Cwd, opts.Environ, getenv, env)
			if err != nil {
				return GitSSHShimResult{Action: GitSSHActionDone, ExitCode: sshExitTransportError}, err
			}
			if coreCmd != "" && !isOwnGitSSHCommand(coreCmd) {
				launcher = GitForeignSSHLauncher{Kind: "command", Command: coreCmd}
			} else if origSSH != "" {
				launcher = GitForeignSSHLauncher{Kind: "exec", Command: origSSH}
			} else {
				launcher = GitForeignSSHLauncher{Kind: "default"}
			}
		}
	} else {
		if gitSSH := getenv("GIT_SSH"); gitSSH != "" {
			launcher = GitForeignSSHLauncher{Kind: "exec", Command: gitSSH}
		} else {
			launcher = GitForeignSSHLauncher{Kind: "default"}
		}
	}

	return GitSSHShimResult{
		Action:          GitSSHActionForeignExec,
		ForeignLauncher: launcher,
		ForeignArgs:     sshArgs,
		ForeignEnv:      env,
	}, nil
}

func lookupFileCoreSSHCommand(ctx context.Context, cwd string, callerEnv []string, getenv GetenvFunc, env []string) (string, error) {
	gitBin, err := resolveHelperGitBinary(callerEnv, getenv)
	if err != nil {
		if errors.Is(err, ErrInvalidGitBin) {
			return "", err
		}
		return "", nil
	}
	out, _, err := runGitConfigCmd(ctx, gitBin, cwd, env, "config", "--get", "--null", "core.sshCommand")
	if err != nil {
		return "", nil
	}
	return strings.TrimSuffix(string(out), "\x00"), nil
}
