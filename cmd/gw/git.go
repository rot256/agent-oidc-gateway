package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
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
	fmt.Fprintln(w, "In an enrolled workspace, gw git configures transient SSH signing routing")
	fmt.Fprintln(w, "(gpg.format=ssh, gpg.ssh.program=gw, user.signingKey, user.name, and")
	fmt.Fprintln(w, "user.email) from locally cached gateway capabilities without contacting")
	fmt.Fprintln(w, "the gateway. Local commands that neither sign nor talk to a remote")
	fmt.Fprintln(w, "(such as status, diff, log, or unsigned commits) never contact the")
	fmt.Fprintln(w, "gateway and work while the gateway is locked or unreachable.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Whether to sign follows your git configuration and flags (commit.gpgSign,")
	fmt.Fprintln(w, "tag.gpgSign, push.gpgSign, -S, --no-gpg-sign); gw never forces signing on")
	fmt.Fprintln(w, "or off. When git invokes signing, gw contacts the gateway to verify")
	fmt.Fprintln(w, "capabilities and sign commits under sign:commit. Signing without a")
	fmt.Fprintln(w, "sign:commit grant fails with instructions to run \"gw request sign:commit\"")
	fmt.Fprintln(w, "or commit without signing (--no-gpg-sign / commit.gpgSign=false). Tag")
	fmt.Fprintln(w, "signing and signed push certificates (push.gpgSign) are not supported and")
	fmt.Fprintln(w, "fail with an error instead of being silently disabled. If the cached")
	fmt.Fprintln(w, "signing key or commit identity is missing or stale, gw refreshes the")
	fmt.Fprintln(w, "cache and asks you to retry.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "gw git adds no signing config when GW_DIR is unset and no .gw exists, or")
	fmt.Fprintln(w, "when cached capabilities report that commit signing is not configured on")
	fmt.Fprintln(w, "the gateway. Local workspace errors (empty/missing/invalid explicit")
	fmt.Fprintln(w, "GW_DIR, a discovered .gw that cannot be opened, an unenrolled or damaged")
	fmt.Fprintln(w, ".gw, or invalid GIT_CONFIG_COUNT when signing routing is installed) stop")
	fmt.Fprintln(w, "before git starts. Inherited GIT_AUTHOR_* and GIT_COMMITTER_* variables")
	fmt.Fprintln(w, "override user.name and user.email in git; if they differ from")
	fmt.Fprintln(w, "commit_identity, commit signing is refused (unset them or pass")
	fmt.Fprintln(w, "--no-gpg-sign for an unsigned commit).")
}

func runGit(ctx context.Context, args []string, opts cliOptions) int {
	if err := checkWrapDepth(opts.getenv); err != nil {
		fmt.Fprintf(opts.stderr, "gw git: %s\n", err)
		return exitError
	}
	gitBin, code := resolveNativeTool("git", opts.getenv, opts.stderr)
	if code != exitOK {
		return code
	}

	plan, err := gwclient.PrepareGitExec(ctx, args, gwclient.GitExecOptions{
		Cwd:     opts.cwd,
		Getenv:  opts.getenv,
		Environ: os.Environ(),
		Now:     opts.nowFn,
	})
	if err != nil {
		return launchFailure(opts.stderr, "gw git", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "gw git", err)
	}

	return execNativeTool(gitBin, "git", plan.Args, plan.Env, opts.stderr)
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
		fmt.Fprintf(opts.stderr, "gw git: %s\n", gwclient.SanitizeDisplayText(err.Error()))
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
