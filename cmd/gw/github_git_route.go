package main

import (
	"context"
	"net/url"
	"os/exec"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
)

// routesGitHubGit uses Git's local URL expansion for direct URLs and named
// remotes. No credential gateway is contacted until the destination is known.
func routesGitHubGit(ctx context.Context, args []string, opts cliOptions) bool {
	if len(args) == 0 {
		return false
	}
	verb := args[0]
	switch verb {
	case "clone", "fetch", "ls-remote", "push":
	default:
		return false
	}
	destination, inspect := gitRepositoryArgument(verb, args[1:])
	if !inspect || (destination == "" && verb == "clone") {
		return false
	}
	path, _ := findNativeExecutable("git", opts.getenv)
	if path == "" {
		return false
	}
	local := func(args ...string) string {
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Dir = opts.cwd
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimRight(string(out), "\r\n")
	}
	if destination == "" {
		destination = defaultGitRemote(verb, local)
	}
	if verb == "push" {
		if remotes := local("remote", "get-url", "--push", "--all", "--", destination); remotes != "" {
			for _, remote := range strings.Split(remotes, "\n") {
				if !githubHTTPSRemote(remote) {
					return false
				}
			}
			return true
		}
	}
	return githubHTTPSRemote(local("ls-remote", "--get-url", "--", destination))
}

func defaultGitRemote(verb string, git func(...string) string) string {
	branch := git("symbolic-ref", "--quiet", "--short", "HEAD")
	if verb == "push" {
		if branch != "" {
			if remote := git("config", "--get", "branch."+branch+".pushRemote"); remote != "" {
				return remote
			}
		}
		if remote := git("config", "--get", "remote.pushDefault"); remote != "" {
			return remote
		}
	}
	if branch != "" {
		if remote := git("config", "--get", "branch."+branch+".remote"); remote != "" {
			return remote
		}
	}
	if remotes := git("remote"); remotes != "" && !strings.Contains(remotes, "\n") {
		return remotes
	}
	return "origin"
}

func githubHTTPSRemote(remote string) bool {
	u, err := url.Parse(remote)
	return err == nil && u.Scheme == "https" && u.Opaque == "" &&
		strings.EqualFold(u.Hostname(), wire.GitHost) && (u.Port() == "" || u.Port() == "443") && u.Path != ""
}

// gitRepositoryArgument skips options that take their value in a separate
// argument. Offline URL inspection and help do not need a GitHub grant.
func gitRepositoryArgument(verb string, args []string) (string, bool) {
	var pushRepo string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return arg, true
		}
		name, value, assigned := strings.Cut(arg, "=")
		switch name {
		case "-h", "--help", "--get-url":
			return "", false
		case "--repo":
			if verb != "push" {
				return "", false
			}
			if !assigned {
				i++
				if i == len(args) {
					return "", false
				}
				value = args[i]
			}
			pushRepo = value
		case "--branch", "--origin", "--upload-pack", "--receive-pack", "--exec", "--depth", "--shallow-since", "--shallow-exclude", "--deepen", "--filter", "--reference", "--reference-if-able", "--separate-git-dir", "--config", "--server-option", "--sort", "--jobs", "--bundle-uri", "--template", "--push-option", "-b", "-o", "-u", "-c", "-j":
			// Git uses -u as an option with a value for clone and as a
			// switch for push. -o takes a value in both commands.
			if !assigned && (name != "-u" || verb == "clone") {
				i++
				if i == len(args) {
					return "", false
				}
			}
		}
	}
	return pushRepo, true
}
