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
	fmt.Fprintln(w, "config, and plain `git` uses its normal transport and your own credentials")
	fmt.Fprintln(w, "(never gateway credentials).")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Longer caller URL rewrites take precedence over gw. On an equal-length")
	fmt.Fprintln(w, "tie, config-file and GIT_CONFIG_COUNT rules win over gw, while gw wins")
	fmt.Fprintln(w, "over command-line -c rules (use a longer prefix with -c to override gw).")
	fmt.Fprintln(w, "Non-GitHub hosts use your existing SSH command or ssh. Use plain git for")
	fmt.Fprintln(w, "non-OpenSSH SSH variants or local commands that inspect git config.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "When the workspace holds a sign:commit grant and the gateway has commit")
	fmt.Fprintln(w, "signing configured, gw git adds transient SSH signing config using the")
	fmt.Fprintln(w, "gateway's commit_identity (git itself decides when to sign, including")
	fmt.Fprintln(w, "aliases). gw git runs as plain git (nothing signing-related added) only")
	fmt.Fprintln(w, "when GW_DIR is unset (not present in the environment) and no .gw exists,")
	fmt.Fprintln(w, "or when an authenticated capabilities response confirms sign:commit is")
	fmt.Fprintln(w, "not held. Every other state (empty/missing/invalid explicit GW_DIR, a")
	fmt.Fprintln(w, "discovered .gw that cannot be opened, an existing .gw with no active")
	fmt.Fprintln(w, "enrollment or damaged state, expired certificate, missing")
	fmt.Fprintln(w, "GW_ORIGIN/GW_SERVER_CERT, capabilities errors, or invalid")
	fmt.Fprintln(w, "GIT_CONFIG_COUNT when signing is required) stops before git starts,")
	fmt.Fprintln(w, "including for read-only commands such as status.")
	fmt.Fprintln(w, "Inherited GIT_AUTHOR_* and GIT_COMMITTER_* variables override user.name and")
	fmt.Fprintln(w, "user.email in git; if they differ from commit_identity, signing is refused")
	fmt.Fprintln(w, "(unset them or pass --no-gpg-sign for an unsigned commit).")
}

func runGit(ctx context.Context, args []string, opts cliOptions) int {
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
		if code := execProgram("/bin/sh", shArgs, shEnv); code == 127 {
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
	paths, status := findExecutablePaths(name, getenv)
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
	code := execProgramPaths(paths, status, append([]string{name}, args...), env)
	if code == 127 {
		fmt.Fprintf(stderr, "gw git: %s not found\n", gwclient.SanitizeDisplayText(name))
		return 127
	}
	fmt.Fprintf(stderr, "gw git: could not execute %s\n", gwclient.SanitizeDisplayText(name))
	return 126
}

func isSameExecutable(name string, getenv gwclient.GetenvFunc) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	selfInfo, err := os.Stat(self)
	if err != nil {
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
	candInfo, err := os.Stat(candidate)
	if err != nil {
		return false
	}
	return os.SameFile(selfInfo, candInfo)
}
