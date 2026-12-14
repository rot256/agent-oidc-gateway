package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func printGitUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw git [<git args>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run git with transient gateway routing for GitHub remotes over SSH.")
	fmt.Fprintln(w, "Use `gw git` for gateway repositories; nothing is written to repository")
	fmt.Fprintln(w, "config, and invoking the native `git` binary outside a wrapped `gw git`")
	fmt.Fprintln(w, "environment uses its normal transport and your own credentials (never")
	fmt.Fprintln(w, "gateway credentials). When a `git -> gw` wrapper symlink is earlier in")
	fmt.Fprintln(w, "PATH, bare `git` invokes `gw git`; call the native binary path or omit the")
	fmt.Fprintln(w, "wrapper directory from PATH to bypass it.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Longer caller URL rewrites take precedence over gw. On an equal-length")
	fmt.Fprintln(w, "tie, config-file and GIT_CONFIG_COUNT rules win over gw, while gw wins")
	fmt.Fprintln(w, "over command-line -c rules (use a longer prefix with -c to override gw).")
	fmt.Fprintln(w, "Non-GitHub hosts use your existing SSH command or ssh. While routing is")
	fmt.Fprintln(w, "active, GitHub remote URLs show the routed ssh://git@gw.invalid/ alias in")
	fmt.Fprintln(w, "commands such as \"git remote -v\" and \"git remote get-url\" (read")
	fmt.Fprintln(w, "\"git config --get remote.<name>.url\" or call the native git binary path")
	fmt.Fprintln(w, "for the unexpanded URL). Workspace discovery starts from the current")
	fmt.Fprintln(w, "directory when GW_DIR is unset, including for \"git -C <dir>\"; run from")
	fmt.Fprintln(w, "inside the enrolled workspace or set GW_DIR. Use plain git for non-OpenSSH")
	fmt.Fprintln(w, "SSH variants or local commands that inspect unmodified git config.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "gw git adds transient environment settings without writing any git")
	fmt.Fprintln(w, "config file: url.*.insteadOf for GitHub, GIT_SSH_COMMAND, and")
	fmt.Fprintln(w, "gpg.ssh.program. Once enrolled (or without GW_ORIGIN and a bootstrap")
	fmt.Fprintln(w, "token) this contacts nothing; otherwise gw enrolls once before starting")
	fmt.Fprintln(w, "git (warning and continuing if enrollment fails).")
	fmt.Fprintln(w, "gw never sets gpg.format, gpg.ssh.defaultKeyCommand, user.signingKey,")
	fmt.Fprintln(w, "user.name, user.email, commit.gpgSign, tag.gpgSign, or push.gpgSign.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Gateway commit and tag signing is a one-time opt-in in your own git config:")
	fmt.Fprintln(w, "  git config --global gpg.format ssh")
	fmt.Fprintln(w, "  git config --global user.signingKey gw:gateway")
	fmt.Fprintln(w, "Add \"git config --global commit.gpgSign true\" or \"tag.gpgSign true\" to sign")
	fmt.Fprintln(w, "automatically (commits need sign:commit; tags need sign:tag).")
	fmt.Fprintln(w, "Without that setup, gw git signs like plain git (or not at all), and")
	fmt.Fprintln(w, "your own ssh key, gpg.ssh.program, openpgp, and x509 setups work")
	fmt.Fprintln(w, "unchanged with zero gateway calls. Run \"gw caps --full\" for the setup line")
	fmt.Fprintln(w, "and signing_public_key. A real file named gw:gateway in cwd is shadowed")
	fmt.Fprintln(w, "by the sentinel (use ./gw:gateway). Signed pushes are not supported.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run \"gw docs git\" for full Git and signing documentation.")
}

func runGit(ctx context.Context, args []string, opts cliOptions) int {
	getenv := opts.getenv
	if getenv == nil {
		getenv = commandGetenv
	}
	if err := checkWrapDepth(getenv); err != nil {
		fmt.Fprintf(opts.stderr, "gw git: %s\n", err)
		return exitError
	}
	gitBin, code := resolveNativeTool("git", getenv, opts.stderr)
	if code != exitOK {
		return code
	}
	absGitBin := gitBin
	if !filepath.IsAbs(absGitBin) {
		wd, err := os.Getwd()
		if err != nil {
			return launchFailure(opts.stderr, "gw git", err)
		}
		// Prefix cwd without filepath.Clean so ".." components after symlinks
		// retain their kernel/shell path meaning, and use the exact same string
		// for both exec and GW_INTERNAL_GIT_BIN.
		if strings.HasSuffix(wd, "/") {
			absGitBin = wd + absGitBin
		} else {
			absGitBin = wd + "/" + absGitBin
		}
	}

	// A bare git started by native gh already has the outer invocation's
	// HTTPS settings. The marker changes local dispatch only. The outer
	// proxy still authenticates and authorizes every request.
	if opts.invokedAs == "git" && getenv(envNativeGHGit) == "1" {
		if err := ctx.Err(); err != nil {
			return launchFailure(opts.stderr, "gw git", err)
		}
		return execNativeTool(absGitBin, "git", args, gwclient.StripBootstrapEnv(os.Environ()), opts.stderr)
	}

	plan, err := gwclient.PrepareGitExec(ctx, args, gwclient.GitExecOptions{
		Cwd:     opts.cwd,
		Getenv:  getenv,
		Environ: os.Environ(),
		Now:     opts.nowFn,
		GitBin:  absGitBin,
		Notices: opts.stderr,
	})
	if err != nil {
		return launchFailure(opts.stderr, "gw git", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "gw git", err)
	}

	// Exec the single selected regular executable file directly; do not try to
	// emulate shell ENOEXEC/bad-interpreter fallback across later PATH entries
	// so the launched binary always matches GW_INTERNAL_GIT_BIN.
	return execNativeTool(absGitBin, "git", plan.Args, plan.Env, opts.stderr)
}

func runGitSSHHelper(ctx context.Context, sshArgs []string, opts cliOptions) int {
	res, err := gwclient.RunGitSSHShim(ctx, sshArgs, gwclient.GitSSHShimOptions{
		Cwd:     opts.cwd,
		Getenv:  opts.getenv,
		Environ: os.Environ(),
		Now:     opts.nowFn,
		Stdin:   opts.stdin,
		Stdout:  opts.stdout,
		Stderr:  opts.stderr,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, syscall.EPIPE) {
			return exitSSHError
		}
		if errors.Is(err, gwclient.ErrSSHConnectionClosed) {
			// The gateway dropped the connection (the grant or session
			// ended mid-operation): OpenSSH's wording and status, as git
			// over ssh to GitHub shows it. The gateway relays only GitHub.
			fmt.Fprint(opts.stderr, "Connection to github.com closed by remote host.\r\n")
			return res.ExitCode
		}
		fmt.Fprintf(opts.stderr, "gw git: %s\n", gwclient.FormatClientError(err))
		return exitSSHError
	}
	if res.Action == gwclient.GitSSHActionForeignExec {
		return execForeignGitSSH(res, opts.getenv, opts.stderr)
	}
	return res.ExitCode
}

// hasShellMeta matches Git's run-command.c shell metacharacter check so a
// simple command without shell syntax is exec'd directly without /bin/sh.
func hasShellMeta(cmd string) bool {
	return strings.ContainsAny(cmd, " \t\n\"'\\|&;<>()$`~*?[]{}#!")
}

const envForeignSSHCommand = "GW_INTERNAL_FOREIGN_SSH_CMD"

// buildForeignShellExec constructs /bin/sh argv and env for a foreign SSH
// command containing shell syntax. Passing the command through the environment
// (and unsetting it before eval) ensures caller credentials in GIT_SSH_COMMAND
// or core.sshCommand never appear in shell process argv, while forwarding SSH
// arguments verbatim as "$@".
func buildForeignShellExec(cmd string, sshArgs, env []string) (shArgs []string, shEnv []string) {
	shArgs = make([]string, 0, 4+len(sshArgs))
	shArgs = append(shArgs,
		"sh", "-c",
		`_gw_ssh_cmd="$`+envForeignSSHCommand+`"; unset `+envForeignSSHCommand+`; eval "$_gw_ssh_cmd \"\$@\""`,
		"sh",
	)
	shArgs = append(shArgs, sshArgs...)

	prefix := envForeignSSHCommand + "="
	shEnv = make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			shEnv = append(shEnv, kv)
		}
	}
	shEnv = append(shEnv, prefix+cmd)
	return shArgs, shEnv
}

func execForeignGitSSH(res gwclient.GitSSHShimResult, getenv gwclient.GetenvFunc, stderr io.Writer) int {
	env := res.ForeignEnv
	switch res.ForeignLauncher.Kind {
	case "command":
		cmd := res.ForeignLauncher.Command
		if !hasShellMeta(cmd) {
			if !isSameExecutable(cmd, getenv) {
				return execBinaryOrPATH(cmd, res.ForeignArgs, getenv, env, stderr)
			}
			return execBinaryOrPATH("ssh", res.ForeignArgs, getenv, env, stderr)
		}
		shArgs, shEnv := buildForeignShellExec(cmd, res.ForeignArgs, env)
		nextEnv, err := withIncrementedWrapDepth(shEnv)
		if err != nil {
			fmt.Fprintf(stderr, "gw git: %s\n", err)
			return exitSSHError
		}
		if code := execProgram("/bin/sh", shArgs, nextEnv); code == 127 {
			fmt.Fprintln(stderr, "gw git: /bin/sh not found")
			return 127
		}
		fmt.Fprintln(stderr, "gw git: could not execute foreign SSH command")
		return 126

	case "exec":
		if !isSameExecutable(res.ForeignLauncher.Command, getenv) {
			return execBinaryOrPATH(res.ForeignLauncher.Command, res.ForeignArgs, getenv, env, stderr)
		}
		return execBinaryOrPATH("ssh", res.ForeignArgs, getenv, env, stderr)

	default:
		return execBinaryOrPATH("ssh", res.ForeignArgs, getenv, env, stderr)
	}
}

func execBinaryOrPATH(name string, args []string, getenv gwclient.GetenvFunc, env []string, stderr io.Writer) int {
	nextEnv, err := withIncrementedWrapDepth(env)
	if err != nil {
		fmt.Fprintf(stderr, "gw git: %s\n", err)
		return exitSSHError
	}
	paths, status := findNativeExecutablePaths(name, getenv)
	if len(paths) == 0 {
		if status == 126 {
			fmt.Fprintf(stderr, "gw git: %s is not executable\n", gwclient.SanitizeDisplayText(name))
		} else if strings.ContainsRune(name, '/') {
			fmt.Fprintf(stderr, "gw git: %s not found\n", gwclient.SanitizeDisplayText(name))
		} else {
			fmt.Fprintf(stderr, "gw git: %s not found in PATH\n", gwclient.SanitizeDisplayText(name))
		}
		return status
	}
	code := execProgramPaths(paths, status, append([]string{name}, args...), nextEnv)
	if code == 127 {
		fmt.Fprintf(stderr, "gw git: %s not found\n", gwclient.SanitizeDisplayText(name))
		return 127
	}
	fmt.Fprintf(stderr, "gw git: could not execute %s\n", gwclient.SanitizeDisplayText(name))
	return 126
}

func isSameExecutable(name string, getenv gwclient.GetenvFunc) bool {
	selfInfo := gwclient.SelfExecutableInfo()
	if selfInfo == nil {
		return false
	}
	candidate := name
	if !strings.Contains(name, "/") {
		var code int
		candidate, code = findExecutable(name, getenv)
		if code != exitOK {
			return false
		}
	}
	return gwclient.IsSameFileAs(candidate, selfInfo)
}
