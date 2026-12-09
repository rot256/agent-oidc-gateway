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
	fmt.Fprintln(w, "In an enrolled workspace, gw git adds only transient routing settings")
	fmt.Fprintln(w, "to the child git process environment (url.*.insteadOf for GitHub,")
	fmt.Fprintln(w, "GIT_SSH_COMMAND, gpg.format=ssh, gpg.ssh.program, and")
	fmt.Fprintln(w, "gpg.ssh.defaultKeyCommand) locally without contacting the gateway or")
	fmt.Fprintln(w, "writing any git config file. Local commands that neither sign nor talk")
	fmt.Fprintln(w, "to a remote (such as status, diff, log, or unsigned commits) never")
	fmt.Fprintln(w, "contact the gateway and work while the gateway is locked or unreachable.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "gw never sets user.signingKey, user.name, user.email, commit.gpgSign,")
	fmt.Fprintln(w, "tag.gpgSign, or push.gpgSign. Commit identity, signing key, and whether")
	fmt.Fprintln(w, "to sign follow your git configuration and flags. To sign commits with")
	fmt.Fprintln(w, "the gateway key (and prevent plain git from signing locally), run:")
	fmt.Fprintln(w, "  git config --global gpg.format ssh")
	fmt.Fprintln(w, "  git config --global user.signingKey gw:gateway")
	fmt.Fprintln(w, "  git config --global commit.gpgSign true")
	fmt.Fprintln(w, "When user.signingKey is unset, gpg.ssh.defaultKeyCommand supplies")
	fmt.Fprintln(w, "key::gw:gateway only when git signs. Any other user.signingKey (a")
	fmt.Fprintln(w, "personal key file or ssh-agent key) is passed through unchanged to")
	fmt.Fprintln(w, "ssh-keygen without contacting the gateway.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "When signing with gw:gateway, gw contacts the gateway to sign commits")
	fmt.Fprintln(w, "under sign:commit. Signing without a sign:commit grant fails with")
	fmt.Fprintln(w, "instructions to run \"gw request sign:commit\" or commit unsigned")
	fmt.Fprintln(w, "(--no-gpg-sign / commit.gpgSign=false). If the gateway has no signing")
	fmt.Fprintln(w, "key configured, signing fails suggesting --no-gpg-sign. If the commit")
	fmt.Fprintln(w, "author or committer differs from the gateway's commit_identity, signing")
	fmt.Fprintln(w, "is refused with the identity to set via git config user.name/user.email")
	fmt.Fprintln(w, "(or -c flags), --reset-author, or --no-gpg-sign. Tag signing and push")
	fmt.Fprintln(w, "certificates are not supported by the gateway and fail with an error.")
	fmt.Fprintln(w, "Run \"gw caps\" to inspect the gateway's signing_public_key for commit")
	fmt.Fprintln(w, "verification (allowed_signers) and GitHub registration.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "gw git adds no signing routing when GW_DIR is unset and no .gw exists.")
	fmt.Fprintln(w, "Local workspace errors (empty/missing/invalid explicit GW_DIR, a")
	fmt.Fprintln(w, "discovered .gw that cannot be opened, or an unenrolled or damaged .gw)")
	fmt.Fprintln(w, "stop before git starts. Invalid GIT_CONFIG_COUNT values are passed")
	fmt.Fprintln(w, "through untouched for native git to handle.")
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
		GitBin:  gitBin,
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
