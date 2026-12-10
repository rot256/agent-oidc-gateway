// Package cfcli knows which invocations of Cloudflare's cf CLI call the
// Cloudflare API. The command table (commands_gen.go) is generated from the
// metadata the pinned cf release bundles; e2e tests compare it with that
// release.
package cfcli

import (
	"slices"
	"strings"
	"sync"
	"unicode"
)

// otherCommandUsesAPI says, for each of cf's own commands (those without an
// API operation in cf's metadata), whether it calls the Cloudflare API base
// URL. Every command in otherCommands must be listed; a test enforces it, so
// a new cf release cannot add a command without a decision here.
var otherCommandUsesAPI = map[string]bool{
	// Cloudflare Access applications through cloudflared, not the API.
	"access curl":       false,
	"access login":      false,
	"access ssh-config": false,
	"access ssh-gen":    false,
	"access tcp":        false,
	"access token":      false,
	// Local auth profiles and OAuth login on dash.cloudflare.com.
	"auth activate":   false,
	"auth create":     false,
	"auth deactivate": false,
	"auth delete":     false,
	"auth list":       false,
	"auth login":      false,
	"auth logout":     false,
	"auth scopes":     false,
	"auth whoami":     true,
	"build":           false,
	// Command search, telemetry settings and completions are local.
	"cli search":               false,
	"cli telemetry disable":    false,
	"cli telemetry enable":     false,
	"cli telemetry status":     false,
	"complete":                 false,
	"containers build":         false,
	"containers images delete": true,
	"containers images list":   true,
	"containers push":          true,
	"containers ssh":           true,
	"d1 migrations apply":      true,
	"d1 migrations create":     false,
	"d1 migrations list":       true,
	"deploy":                   true,
	"dev":                      false,
	"docs search":              false,
	"durable-objects export":   true,
	"init":                     false,
	"migrate":                  false,
	"observability tail":       true,
	"pages deploy":             true,
	"previews deploy":          true,
	"schema":                   false,
	"self-update":              false,
	"tools":                    false,
	// cloudflared: diagnostics and quick tunnels are local or reach
	// trycloudflare.com; named tunnels and remote logs get their token
	// through the API.
	"tunnels diag":            false,
	"tunnels login":           false,
	"tunnels quick-start":     false,
	"tunnels ready":           false,
	"tunnels run":             true,
	"tunnels tail":            true,
	"workers check":           false,
	"workers triggers deploy": true,
	"workers types":           false,
	"workers versions create": true,
}

type commandKind uint8

const (
	kindGroup commandKind = iota + 1
	kindAPI
	kindLocal
)

var commandTree = sync.OnceValue(func() map[string]commandKind {
	tree := map[string]commandKind{}
	addGroups := func(path string) {
		for i := strings.LastIndexByte(path, ' '); i > 0; i = strings.LastIndexByte(path[:i], ' ') {
			if _, ok := tree[path[:i]]; !ok {
				tree[path[:i]] = kindGroup
			}
		}
		first, _, _ := strings.Cut(path, " ")
		if _, ok := tree[first]; !ok {
			tree[first] = kindGroup
		}
	}
	for _, path := range apiCommands {
		tree[path] = kindAPI
	}
	for _, path := range otherCommands {
		if otherCommandUsesAPI[path] {
			tree[path] = kindAPI
		} else {
			tree[path] = kindLocal
		}
	}
	for _, path := range apiCommands {
		addGroups(path)
	}
	for _, path := range otherCommands {
		addGroups(path)
	}
	return tree
})

// globalValueOptions are cf's global options that take a value (from cf's
// global option definitions, hidden ones included), by long name and alias.
var globalValueOptions = map[string]bool{
	"zone": true, "z": true,
	"profile": true,
	"mode":    true, "m": true,
	"event-code": true,
	"persist-to": true,
}

// GlobalValueOptions returns the long names of cf's global options that take
// a value.
func GlobalValueOptions() []string {
	var out []string
	for name := range globalValueOptions {
		if len(name) > 1 {
			out = append(out, name)
		}
	}
	return out
}

// NeedsGateway reports whether a cf invocation calls the Cloudflare API: an
// API command of the pinned cf release, or one of cf's own commands that uses
// the API, run without --help, --version, --dry-run or --local. Everything
// else (local commands, groups, unknown commands that cf rejects itself) runs
// without the gateway. Arguments after "--" are not read. Options are matched
// the way cf's parser normalises them (camelCase or snake_case spellings).
func NeedsGateway(args []string) bool {
	var words []string
	dryRun, local := false, false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if long, ok := strings.CutPrefix(arg, "--"); ok {
			name, value, hasValue := strings.Cut(long, "=")
			name = normalizeOption(name)
			boolean := func() bool {
				if hasValue {
					return value != "false"
				}
				if i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false") {
					i++
					return args[i] == "true"
				}
				return true
			}
			switch name {
			case "help", "version":
				return false
			case "dry-run":
				dryRun = boolean()
			case "no-dry-run":
				dryRun = false
			case "local":
				local = boolean()
			case "no-local":
				local = false
			default:
				if globalValueOptions[name] && !hasValue {
					i++
				}
			}
			continue
		}
		if short, ok := strings.CutPrefix(arg, "-"); ok && short != "" {
			for j, c := range short {
				switch c {
				case 'h', 'v':
					return false
				}
				if globalValueOptions[string(c)] {
					if j+1 == len(short) {
						i++
					}
					break
				}
			}
			continue
		}
		words = append(words, arg)
	}
	if dryRun || local {
		return false
	}
	tree := commandTree()
	path := ""
	for _, word := range words {
		next := word
		if path != "" {
			next = path + " " + word
		}
		if target, ok := commandAliases[next]; ok {
			next = target
		}
		switch tree[next] {
		case kindGroup:
			path = next
		case kindAPI:
			return true
		default:
			return false
		}
	}
	return false
}

// normalizeOption spells an option name the way cf compares them:
// camelCase boundaries and runs of "_", "." or spaces become "-", in lower case.
func normalizeOption(name string) string {
	var b strings.Builder
	prev := rune(0)
	sep := false
	for _, r := range name {
		if r == '_' || r == '.' || unicode.IsSpace(r) {
			sep = true
			prev = r
			continue
		}
		if sep {
			b.WriteByte('-')
			sep = false
		}
		if unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev)) {
			b.WriteByte('-')
		}
		b.WriteRune(unicode.ToLower(r))
		prev = r
	}
	if sep {
		b.WriteByte('-')
	}
	return b.String()
}

// APICommands returns the generated API command paths, sorted.
func APICommands() []string {
	return slices.Clone(apiCommands)
}
