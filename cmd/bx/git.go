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
	fmt.Fprintln(w, "Usage: bx git [<git args>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run git with transient Baxter routing for GitHub remotes over SSH.")
	fmt.Fprintln(w, "Use `bx git` for Baxter repositories; nothing is written to repository")
	fmt.Fprintln(w, "config, and invoking the native `git` binary outside a wrapped `bx git`")
	fmt.Fprintln(w, "environment uses its normal transport and your own credentials (never")
	fmt.Fprintln(w, "Baxter credentials). When a `git -> bx` wrapper symlink is earlier in")
	fmt.Fprintln(w, "PATH, bare `git` invokes `bx git`; call the native binary path or omit the")
	fmt.Fprintln(w, "wrapper directory from PATH to bypass it.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Longer caller URL rewrites take precedence over bx. On an equal-length")
	fmt.Fprintln(w, "tie, config-file and GIT_CONFIG_COUNT rules win over bx, while bx wins")
	fmt.Fprintln(w, "over command-line -c rules (use a longer prefix with -c to override bx).")
	fmt.Fprintln(w, "Non-GitHub hosts use your existing SSH command or ssh. While routing is")
	fmt.Fprintln(w, "active, GitHub remote URLs show the routed ssh://git@bx.invalid/ alias in")
	fmt.Fprintln(w, "commands such as \"git remote -v\" and \"git remote get-url\" (read")
	fmt.Fprintln(w, "\"git config --get remote.<name>.url\" or call the native git binary path")
	fmt.Fprintln(w, "for the unexpanded URL). Workspace discovery starts from the current")
	fmt.Fprintln(w, "directory when BX_DIR is unset, including for \"git -C <dir>\"; run from")
	fmt.Fprintln(w, "inside the enrolled workspace or set BX_DIR. Use plain git for non-OpenSSH")
	fmt.Fprintln(w, "SSH variants or local commands that inspect unmodified git config.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "bx git adds transient environment settings without writing any git")
	fmt.Fprintln(w, "config file: url.*.insteadOf for GitHub, GIT_SSH_COMMAND, and")
	fmt.Fprintln(w, "gpg.ssh.program. Once enrolled (or without BX_ORIGIN and a bootstrap")
	fmt.Fprintln(w, "token) this contacts nothing; otherwise bx enrolls once before starting")
	fmt.Fprintln(w, "git (warning and continuing if enrollment fails).")
	fmt.Fprintln(w, "bx never sets gpg.format, gpg.ssh.defaultKeyCommand, user.signingKey,")
	fmt.Fprintln(w, "user.name, user.email, commit.gpgSign, tag.gpgSign, or push.gpgSign.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Baxter commit and tag signing is a one-time opt-in in your own git config:")
	fmt.Fprintln(w, "  git config --global gpg.format ssh")
	fmt.Fprintln(w, "  git config --global user.signingKey bx:baxter")
	fmt.Fprintln(w, "Add \"git config --global commit.gpgSign true\" or \"tag.gpgSign true\" to sign")
	fmt.Fprintln(w, "automatically (commits need sign:commit; tags need sign:tag).")
	fmt.Fprintln(w, "Without that setup, bx git signs like plain git (or not at all), and")
	fmt.Fprintln(w, "your own ssh key, gpg.ssh.program, openpgp, and x509 setups work")
	fmt.Fprintln(w, "unchanged with zero Baxter calls. Run \"bx caps --full\" for the setup line")
	fmt.Fprintln(w, "and signing_public_key. A real file named bx:baxter in cwd is shadowed")
	fmt.Fprintln(w, "by the sentinel (use ./bx:baxter). Signed pushes are not supported.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run \"bx docs git\" for full Git and signing documentation.")
}

func runGit(ctx context.Context, args []string, opts cliOptions) exitCode {
	getenv := opts.getenv
	if getenv == nil {
		getenv = commandGetenv
	}
	if err := checkWrapDepth(getenv); err != nil {
		fmt.Fprintf(opts.stderr, "bx git: %s\n", err)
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
			return launchFailure(opts.stderr, "bx git", err)
		}
		// Prefix cwd without filepath.Clean so ".." components after symlinks
		// retain their kernel/shell path meaning, and use the exact same string
		// for both exec and BX_INTERNAL_GIT_BIN.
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
			return launchFailure(opts.stderr, "bx git", err)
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
		return launchFailure(opts.stderr, "bx git", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "bx git", err)
	}

	// Exec the single selected regular executable file directly; do not try to
	// emulate shell ENOEXEC/bad-interpreter fallback across later PATH entries
	// so the launched binary always matches BX_INTERNAL_GIT_BIN.
	return runNativeWithRelay(absGitBin, "git", plan.Args, plan.Env, opts.stderr, nil, gwclient.MaintainExisting(ctx, opts.sessionOptions()))
}

func runGitSSHHelper(ctx context.Context, sshArgs []string, opts cliOptions) exitCode {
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
			// Baxter dropped the connection (the grant or session
			// ended mid-operation): OpenSSH's wording and status, as git
			// over ssh to GitHub shows it. Baxter relays only GitHub.
			fmt.Fprint(opts.stderr, "Connection to github.com closed by remote host.\r\n")
			return exitCode(res.ExitCode)
		}
		fmt.Fprintf(opts.stderr, "bx git: %s\n", gwclient.FormatClientError(err))
		return exitSSHError
	}
	if res.Action == gwclient.GitSSHActionForeignExec {
		return execForeignGitSSH(res, opts.getenv, opts.stderr)
	}
	return exitCode(res.ExitCode)
}

// hasShellMeta matches Git's run-command.c shell metacharacter check so a
// simple command without shell syntax is exec'd directly without /bin/sh.
func hasShellMeta(cmd string) bool {
	return strings.ContainsAny(cmd, " \t\n\"'\\|&;<>()$`~*?[]{}#!")
}

const envForeignSSHCommand = "BX_INTERNAL_FOREIGN_SSH_CMD"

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

func execForeignGitSSH(res gwclient.GitSSHShimResult, getenv gwclient.GetenvFunc, stderr io.Writer) exitCode {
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
			fmt.Fprintf(stderr, "bx git: %s\n", err)
			return exitSSHError
		}
		if code := execProgram("/bin/sh", shArgs, nextEnv); code == exitNotFound {
			fmt.Fprintln(stderr, "bx git: /bin/sh not found")
			return exitNotFound
		}
		fmt.Fprintln(stderr, "bx git: could not execute foreign SSH command")
		return exitNotExecutable

	case "exec":
		if !isSameExecutable(res.ForeignLauncher.Command, getenv) {
			return execBinaryOrPATH(res.ForeignLauncher.Command, res.ForeignArgs, getenv, env, stderr)
		}
		return execBinaryOrPATH("ssh", res.ForeignArgs, getenv, env, stderr)

	default:
		return execBinaryOrPATH("ssh", res.ForeignArgs, getenv, env, stderr)
	}
}

func execBinaryOrPATH(name string, args []string, getenv gwclient.GetenvFunc, env []string, stderr io.Writer) exitCode {
	nextEnv, err := withIncrementedWrapDepth(env)
	if err != nil {
		fmt.Fprintf(stderr, "bx git: %s\n", err)
		return exitSSHError
	}
	paths, status := findNativeExecutablePaths(name, getenv)
	if len(paths) == 0 {
		if status == exitNotExecutable {
			fmt.Fprintf(stderr, "bx git: %s is not executable\n", gwclient.SanitizeDisplayText(name))
		} else if strings.ContainsRune(name, '/') {
			fmt.Fprintf(stderr, "bx git: %s not found\n", gwclient.SanitizeDisplayText(name))
		} else {
			fmt.Fprintf(stderr, "bx git: %s not found in PATH\n", gwclient.SanitizeDisplayText(name))
		}
		return status
	}
	code := execProgramPaths(paths, status, append([]string{name}, args...), nextEnv)
	if code == exitNotFound {
		fmt.Fprintf(stderr, "bx git: %s not found\n", gwclient.SanitizeDisplayText(name))
		return exitNotFound
	}
	fmt.Fprintf(stderr, "bx git: could not execute %s\n", gwclient.SanitizeDisplayText(name))
	return exitNotExecutable
}

func isSameExecutable(name string, getenv gwclient.GetenvFunc) bool {
	selfInfo := gwclient.SelfExecutableInfo()
	if selfInfo == nil {
		return false
	}
	candidate := name
	if !strings.Contains(name, "/") {
		var code exitCode
		candidate, code = findExecutable(name, getenv)
		if code != exitOK {
			return false
		}
	}
	return gwclient.IsSameFileAs(candidate, selfInfo)
}
