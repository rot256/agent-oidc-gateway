package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

var errMixedGitHubRemotes = errors.New("mixed GitHub HTTPS and other remotes must be fetched or pushed in separate commands")

type githubGitPlan struct {
	args   []string
	config []gwclient.GitConfigEntry
}

type gitRemoteDestination struct {
	name string
	urls []string
}

type gitTransportArgs struct {
	operands               []int
	all, multiple, offline bool
	allSet                 bool
	repoIndex              int
	repoEquals             bool
	terminator             int
}

// planGitHubGit classifies Git with read-only configuration commands. The
// isolated process receives the resolved URLs and preserves named remotes.
func planGitHubGit(ctx context.Context, args []string, opts cliOptions) (*githubGitPlan, error) {
	verbAt, dir, childGlobals, blocked := gitGlobalOptions(args, opts.cwd, opts.getenv)
	if verbAt < 0 {
		return nil, nil
	}
	verb := args[verbAt]
	parsed := parseGitTransport(verb, args[verbAt+1:])
	if parsed.offline {
		return nil, nil
	}
	path, _ := findNativeExecutable("git", opts.getenv)
	if path == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	git := func(cmdArgs ...string) string {
		full := append(slices.Clone(args[:verbAt]), "--no-pager")
		cmd := exec.CommandContext(ctx, path, append(full, cmdArgs...)...)
		cmd.Dir = opts.cwd
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimRight(string(out), "\r\n")
	}
	child := append(slices.Clone(childGlobals), "--no-pager", verb)
	childVerbAt := len(child) - 1
	child = append(child, args[verbAt+1:]...)
	plan := &githubGitPlan{args: child}
	if verb == "clone" {
		if len(parsed.operands) == 0 {
			return nil, nil
		}
		source := args[verbAt+1+parsed.operands[0]]
		if isLocalCloneSource(dir, source) {
			return nil, nil
		}
		resolved := cloneGitURL(git("config", "--show-scope", "--null", "--get-regexp", `^url\..*\.insteadof$`), source)
		if !githubHTTPSRemote(resolved) {
			return nil, nil
		}
		if blocked {
			return nil, unsupportedGitGlobals()
		}
		if source != resolved {
			// Git derives the default checkout directory from the original
			// clone operand, so keep it and carry this one applicable rewrite.
			plan.config = append(plan.config, gwclient.GitConfigEntry{Key: "url." + resolved + ".insteadOf", Value: source})
		}
		return plan, nil
	}

	var operand string
	operandIndex := -1
	if len(parsed.operands) > 0 {
		operandIndex = parsed.operands[0]
	} else if parsed.repoIndex >= 0 {
		operandIndex = parsed.repoIndex
	}
	if operandIndex >= 0 {
		operand = args[verbAt+1+operandIndex]
		if parsed.repoEquals && operandIndex == parsed.repoIndex {
			_, operand, _ = strings.Cut(operand, "=")
		}
	}
	var remotes []gitRemoteDestination
	var fetchNames []string
	multiFetch := false
	if verb == "fetch" {
		all := parsed.all || (!parsed.allSet && operand == "" && git("config", "--bool", "--get", "fetch.all") == "true")
		switch {
		case all:
			if len(parsed.operands) != 0 {
				return nil, nil
			}
			for _, name := range gitLines(git("remote")) {
				if git("config", "--bool", "--get", "remote."+name+".skipFetchAll") == "true" || git("config", "--bool", "--get", "remote."+name+".skipDefaultUpdate") == "true" {
					continue
				}
				fetchNames = append(fetchNames, name)
			}
		case parsed.multiple:
			for _, i := range parsed.operands {
				fetchNames = append(fetchNames, expandGitRemoteGroup(git, args[verbAt+1+i])...)
			}
		case len(parsed.operands) == 1:
			fetchNames = strings.Fields(git("config", "--get-all", "remotes."+operand))
		}
		multiFetch = all || parsed.multiple || len(fetchNames) != 0
		if multiFetch {
			for _, name := range fetchNames {
				remotes = append(remotes, resolveGitRemote(git, verb, name))
			}
			// Multi-remote Git children keep their existing remote names;
			// an unresolved name must never start only part of the fetch.
			for i := range remotes {
				if remotes[i].name == "" {
					remotes[i].urls = nil
				}
			}
		} else {
			if operand == "" {
				operand = defaultGitRemote(verb, git)
			}
			remotes = append(remotes, resolveGitRemote(git, verb, operand))
		}
	} else {
		if operand == "" {
			operand = defaultGitRemote(verb, git)
		}
		remotes = append(remotes, resolveGitRemote(git, verb, operand))
	}
	github, other := classifyGitRemotes(remotes)
	if !github {
		return nil, nil
	}
	if other {
		return nil, errMixedGitHubRemotes
	}
	if blocked {
		return nil, unsupportedGitGlobals()
	}

	for _, remote := range remotes {
		if remote.name == "" {
			if operandIndex < 0 {
				return nil, errors.New("set an explicit GitHub HTTPS remote for this Git command")
			}
			arg := plan.routedURL(remote.urls[0])
			if parsed.repoEquals && operandIndex == parsed.repoIndex {
				arg = "--repo=" + arg
			}
			plan.args[childVerbAt+1+operandIndex] = arg
			continue
		}
		key := "remote." + remote.name + ".url"
		if verb == "push" {
			key = "remote." + remote.name + ".pushurl"
		}
		// An empty value resets Git's multi-valued remote URL list. Re-add
		// only the effective destination(s), retaining refspecs and tracking.
		plan.config = append(plan.config, gwclient.GitConfigEntry{Key: key})
		for _, remoteURL := range remote.urls {
			encoded := plan.routedURL(remoteURL)
			plan.config = append(plan.config, gwclient.GitConfigEntry{Key: key, Value: encoded})
		}
	}
	if multiFetch {
		// Freeze the set inspected above. In particular, a skipFetchAll
		// rule or remote group in the caller's global config may disappear
		// in the isolated process.
		child = slices.Clone(plan.args[:childVerbAt+1])
		for i, arg := range plan.args[childVerbAt+1:] {
			if i != parsed.terminator && !slices.Contains(parsed.operands, i) {
				child = append(child, arg)
			}
		}
		child = append(child, "--no-all", "--multiple", "--")
		plan.args = append(child, fetchNames...)
	} else if operandIndex < 0 && len(remotes) == 1 {
		if parsed.terminator < 0 {
			plan.args = append(plan.args, "--")
		}
		plan.args = append(plan.args, remotes[0].name)
	}
	return plan, nil
}

func (p *githubGitPlan) routedURL(resolved string) string {
	// Git expands an insteadOf once. A unique input lets it reach the
	// chosen URL without expanding that URL a second time in local config.
	alias := "https://gw.invalid/" + rand.Text()
	p.config = append(p.config, gwclient.GitConfigEntry{Key: "url." + resolved + ".insteadOf", Value: alias})
	return alias
}

func unsupportedGitGlobals() error {
	return errors.New("this Git option changes settings isolated by the GitHub proxy")
}

func gitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func expandGitRemoteGroup(git func(...string) string, name string) []string {
	if members := strings.Fields(git("config", "--get-all", "remotes."+name)); len(members) != 0 {
		return members
	}
	return []string{name}
}

func resolveGitRemote(git func(...string) string, verb, name string) gitRemoteDestination {
	query := []string{"remote", "get-url"}
	if verb == "push" {
		query = append(query, "--push", "--all")
	}
	query = append(query, "--", name)
	if resolved := git(query...); resolved != "" {
		return gitRemoteDestination{name: name, urls: gitLines(resolved)}
	}
	if verb == "push" {
		probe := "gw-proxy-" + rand.Text()
		if resolved := git("-c", "remote."+probe+".url="+name, "remote", "get-url", "--push", "--", probe); resolved != "" {
			return gitRemoteDestination{urls: []string{resolved}}
		}
	}
	if resolved := git("ls-remote", "--get-url", "--", name); resolved != "" {
		return gitRemoteDestination{urls: []string{resolved}}
	}
	return gitRemoteDestination{}
}

func classifyGitRemotes(remotes []gitRemoteDestination) (github, other bool) {
	for _, remote := range remotes {
		if len(remote.urls) == 0 {
			other = true
		}
		for _, raw := range remote.urls {
			if githubHTTPSRemote(raw) {
				github = true
			} else {
				other = true
			}
		}
	}
	return github, other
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
	if remotes := gitLines(git("remote")); len(remotes) == 1 {
		return remotes[0]
	}
	return "origin"
}

func githubHTTPSRemote(remote string) bool {
	u, err := url.Parse(remote)
	return err == nil && u.Scheme == "https" && u.Opaque == "" &&
		strings.EqualFold(u.Hostname(), wire.GitHost) && (u.Port() == "" || u.Port() == "443") && u.Path != ""
}

func isLocalCloneSource(dir, source string) bool {
	if !strings.Contains(source, ":") {
		return true
	}
	if strings.Contains(source, "://") {
		return false
	}
	if !filepath.IsAbs(source) {
		source = filepath.Join(dir, source)
	}
	for _, path := range []string{source, source + ".git", source + ".bundle"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

// Clone interprets a source path itself, without consulting named remotes
// or the current repository's local config. Git uses the longest insteadOf.
func cloneGitURL(config, source string) string {
	records := strings.Split(config, "\x00")
	resolved, best := source, 0
	for i := 0; i+1 < len(records); i += 2 {
		scope := records[i]
		if scope == "local" || scope == "worktree" {
			continue
		}
		key, prefix, ok := strings.Cut(records[i+1], "\n")
		if !ok || len(prefix) <= best || !strings.HasPrefix(source, prefix) {
			continue
		}
		base := strings.TrimSuffix(strings.TrimPrefix(key, "url."), ".insteadof")
		resolved, best = base+strings.TrimPrefix(source, prefix), len(prefix)
	}
	return resolved
}
