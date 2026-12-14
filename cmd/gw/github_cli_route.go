package main

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// planGitHubCLI keeps gh's native option semantics while ensuring an explicit
// repository selection cannot be lost when proxy isolation is installed.
func planGitHubCLI(ctx context.Context, args []string, opts cliOptions) ([]string, bool, error) {
	args = slices.Clone(args)
	command := 0
	for command < len(args) {
		next, isRepo, err := normalizeRepoFlag(args, command)
		if err != nil {
			return nil, false, err
		}
		if !isRepo {
			break
		}
		command = next
	}
	if command == len(args) || args[command] == "help" || (command+1 == len(args) && slices.Contains([]string{"--version", "version", "--help", "-h"}, args[command])) {
		return args, false, nil
	}
	if strings.HasPrefix(args[command], "-") {
		return nil, false, gwclient.ErrGitHubProxyCommand
	}
	if _, err := gwclient.NormalizeGitHubRepository(opts.getenv("GH_REPO")); err != nil {
		return nil, false, fmt.Errorf("GH_REPO: %w", err)
	}

	if hasGitHubRoutingFlags(args[command+1:]) {
		flags := githubCLIFlags(ctx, args[command:], opts)
		help := false
		for i := command + 1; i < len(args) && args[i] != "--"; {
			next, isRepo, err := normalizeRepoFlag(args, i)
			if err != nil {
				return nil, false, err
			}
			if isRepo {
				i = next
				continue
			}
			name, value, assigned := strings.Cut(args[i], "=")
			switch {
			case name == "--help" || (name == "-h" && !flags[name]):
				if assigned {
					help, _ = strconv.ParseBool(value)
				} else {
					help = true
				}
			case strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "--"):
				next, shortHelp, err := normalizeGitHubShortFlags(args, i, flags)
				if err != nil {
					return nil, false, err
				}
				i = next - 1
				if shortHelp {
					help = true
				}
			case !assigned && flags[name]:
				i++
			}
			i++
		}
		if help {
			// Use a leading boolean help flag so the local invocation is
			// explicitly a help request even when its options are combined.
			return append([]string{"--help=true"}, args...), false, nil
		}
	}
	switch args[command] {
	case "api", "repo", "issue", "pr", "run", "release", "workflow", "label", "search", "project":
		return args, true, nil
	default:
		return nil, false, gwclient.ErrGitHubProxyCommand
	}
}

func normalizeRepoFlag(args []string, i int) (int, bool, error) {
	arg := args[i]
	var raw string
	next := i + 1
	switch {
	case arg == "-R" || arg == "--repo":
		if next < len(args) {
			raw = args[next]
			next++
		}
	case strings.HasPrefix(arg, "--repo="):
		raw = strings.TrimPrefix(arg, "--repo=")
	case strings.HasPrefix(arg, "-R"):
		raw = strings.TrimPrefix(strings.TrimPrefix(arg, "-R"), "=")
	default:
		return i, false, nil
	}
	repo, err := gwclient.NormalizeGitHubRepository(raw)
	if err != nil {
		return i, true, fmt.Errorf("--repo: %w", err)
	}
	if repo == "" {
		return i, true, fmt.Errorf("--repo requires a GitHub.com repository")
	}
	if next == i+2 {
		args[i+1] = repo
	} else {
		args[i] = "--repo=" + repo
	}
	return next, true, nil
}

func hasGitHubRoutingFlags(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if strings.HasPrefix(arg, "--help") || arg == "--repo" || strings.HasPrefix(arg, "--repo=") ||
			(strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsAny(arg, "Rh")) {
			return true
		}
	}
	return false
}

func normalizeGitHubShortFlags(args []string, i int, flags map[string]bool) (int, bool, error) {
	arg := args[i]
	help := false
	for j := 1; j < len(arg); j++ {
		name := "-" + arg[j:j+1]
		if name == "-R" {
			next := i + 1
			raw := strings.TrimPrefix(arg[j+1:], "=")
			separate := j == len(arg)-1
			if separate && next < len(args) {
				raw = args[next]
				next++
			}
			repo, err := gwclient.NormalizeGitHubRepository(raw)
			if err != nil {
				return i, false, fmt.Errorf("--repo: %w", err)
			}
			if repo == "" {
				return i, false, fmt.Errorf("--repo requires a GitHub.com repository")
			}
			if separate {
				args[i+1] = repo
			} else {
				args[i] = arg[:j+1] + repo
			}
			return next, help, nil
		}
		if flags[name] {
			if j == len(arg)-1 {
				return i + 2, help, nil
			}
			break
		}
		if name == "-h" {
			help = true
		}
	}
	return i + 1, help, nil
}

var githubHelpFlag = regexp.MustCompile(`^\s*(?:(-[[:alnum:]]),\s+)?(--[[:alnum:]-]+)(\[=[^]]+\])?\s+`)

// GitHub CLI help lists command-specific flag arities. Read only the native
// help for a built-in, never run the user's operation to determine its flags.
func githubCLIFlags(ctx context.Context, args []string, opts cliOptions) map[string]bool {
	flags := map[string]bool{"--repo": true, "-R": true, "--help": false, "-h": false, "--json": true}
	path, _ := findNativeExecutable("gh", opts.getenv)
	if path == "" {
		return flags
	}
	words := []string{args[0]}
	for i := 1; i < len(args) && len(words) < 3; {
		arg := args[i]
		if arg == "-R" || arg == "--repo" {
			i += 2
			continue
		}
		if strings.HasPrefix(arg, "-R") || strings.HasPrefix(arg, "--repo=") {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "/:\t\r\n ") {
			break
		}
		words = append(words, arg)
		i++
	}
	for len(words) != 0 {
		cmd := exec.CommandContext(ctx, path, append([]string{"help"}, words...)...)
		cmd.Dir = opts.cwd
		out, err := cmd.Output()
		if err != nil {
			words = words[:len(words)-1]
			continue
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			if m := githubHelpFlag.FindStringSubmatch(line); m != nil {
				flags[m[2]] = m[3] == ""
				if m[1] != "" {
					flags[m[1]] = m[3] == ""
				}
			}
		}
		return flags
	}
	return flags
}
