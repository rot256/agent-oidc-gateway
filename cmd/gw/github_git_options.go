package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func gitGlobalOptions(args []string, cwd string, getenv func(string) string) (int, string, []string, bool) {
	var child []string
	blocked := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, value, assigned := strings.Cut(arg, "=")
		switch name {
		case "clone", "fetch", "ls-remote", "push":
			return i, cwd, child, blocked
		case "-C", "-c", "--config-env", "--git-dir", "--work-tree", "--namespace":
			start := i
			if !assigned || name == "-C" || name == "-c" {
				i++
				if i == len(args) {
					return -1, cwd, nil, false
				}
				value = args[i]
			}
			if name == "-C" {
				if value != "" {
					if !filepath.IsAbs(value) {
						value = cwd + string(os.PathSeparator) + value
					}
					resolved, err := filepath.EvalSymlinks(value)
					if err != nil {
						return -1, cwd, nil, false
					}
					cwd = resolved
				}
			}
			if name == "-c" || name == "--config-env" {
				key, setting, present := strings.Cut(value, "=")
				if name == "--config-env" && present {
					setting = getenv(setting)
				}
				switch gitProxyConfigChoice(key, setting) {
				case gitKeepConfig:
					child = append(child, args[start:i+1]...)
				case gitBlockConfig:
					blocked = true
				}
			} else {
				child = append(child, args[start:i+1]...)
			}
		case "-p", "--paginate", "-P", "--no-pager", "--bare", "--no-replace-objects", "--no-lazy-fetch", "--no-optional-locks", "--no-advice", "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs":
			child = append(child, arg)
		case "--exec-path":
			if !assigned {
				return -1, cwd, nil, false
			}
			blocked = true
		default:
			return -1, cwd, nil, false
		}
	}
	return -1, cwd, nil, false
}

type gitConfigChoice int

const (
	gitResolveConfig gitConfigChoice = iota
	gitKeepConfig
	gitBlockConfig
)

func gitProxyConfigChoice(key, value string) gitConfigChoice {
	key = strings.ToLower(key)
	switch {
	case strings.HasPrefix(key, "url.") && (strings.HasSuffix(key, ".insteadof") || strings.HasSuffix(key, ".pushinsteadof")):
		return gitResolveConfig
	case strings.HasPrefix(key, "remote.") && (strings.HasSuffix(key, ".url") || strings.HasSuffix(key, ".pushurl")):
		return gitResolveConfig
	case strings.HasPrefix(key, "color."), strings.HasPrefix(key, "advice."):
		return gitKeepConfig
	case strings.HasPrefix(key, "branch.") && (strings.HasSuffix(key, ".remote") || strings.HasSuffix(key, ".pushremote") || strings.HasSuffix(key, ".merge")):
		return gitKeepConfig
	case strings.HasPrefix(key, "remote.") && (strings.HasSuffix(key, ".fetch") || strings.HasSuffix(key, ".push") || strings.HasSuffix(key, ".tagopt") || strings.HasSuffix(key, ".skipfetchall") || strings.HasSuffix(key, ".skipdefaultupdate")):
		return gitKeepConfig
	case key == "fetch.all", key == "fetch.prune", key == "fetch.prunetags", key == "push.default", key == "push.followtags", key == "remote.pushdefault":
		return gitKeepConfig
	case key == "core.fsmonitor" && value == "false":
		return gitKeepConfig
	default:
		return gitBlockConfig
	}
}

type gitValueOptions struct {
	short string
	long  []string
}

// Only options requiring a separate value are listed. Options with optional
// values, such as --recurse-submodules, take those values in the same argument.
var transportOptions = map[string]gitValueOptions{
	"clone": {short: "obujc", long: []string{
		"--template", "--reference", "--reference-if-able", "--origin", "--branch", "--upload-pack", "--depth", "--shallow-since", "--shallow-exclude", "--separate-git-dir", "--ref-format", "--config", "--server-option", "--filter", "--bundle-uri", "--jobs", "--revision", "--ref-storage"}},
	"fetch": {short: "jo", long: []string{
		"--upload-pack", "--jobs", "--depth", "--shallow-since", "--shallow-exclude", "--deepen", "--refmap", "--server-option", "--negotiation-tip", "--filter", "--submodule-prefix"}},
	"ls-remote": {short: "o", long: []string{"--upload-pack", "--exec", "--sort", "--server-option"}},
	"push":      {short: "o", long: []string{"--repo", "--receive-pack", "--exec", "--recurse-submodules", "--push-option"}},
}

func parseGitTransport(verb string, args []string) gitTransportArgs {
	out := gitTransportArgs{repoIndex: -1, terminator: -1}
	flags := transportOptions[verb]
	options := true
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if options && arg == "--" {
			options = false
			out.terminator = i
			continue
		}
		if !options || !strings.HasPrefix(arg, "-") || arg == "-" {
			out.operands = append(out.operands, i)
			continue
		}
		name, _, assigned := strings.Cut(arg, "=")
		if name == "--help" || (arg == "-h" && (verb != "ls-remote" || len(args) == 1)) {
			out.offline = true
			return out
		}
		switch verb {
		case "fetch":
			switch name {
			case "--all", "--no-all":
				out.all, out.allSet = name == "--all", true
			case "--multiple", "--no-multiple":
				out.multiple = name == "--multiple"
			}
		case "ls-remote":
			if name == "--get-url" || name == "--no-get-url" {
				out.offline = name == "--get-url"
			}
		}
		if strings.HasPrefix(name, "--") {
			if name == "--repo" && verb == "push" {
				out.repoIndex, out.repoEquals = i, assigned
				if !assigned {
					out.repoIndex++
				}
			}
			if !assigned && slices.Contains(flags.long, name) {
				i++
			}
		} else {
			for j := 1; j < len(arg); j++ {
				if verb == "fetch" && arg[j] == 'm' {
					out.multiple = true
				}
				if strings.ContainsRune(flags.short, rune(arg[j])) {
					if j == len(arg)-1 {
						i++
					}
					break
				}
			}
		}
		if i >= len(args) {
			out.offline = true
			return out
		}
	}
	return out
}
