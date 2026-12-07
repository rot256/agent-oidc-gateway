package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	exitGHError  = 1
	exitGHCancel = 2
	exitGHAuth   = 4
)

var validGHRunStatuses = []string{
	"queued",
	"completed",
	"in_progress",
	"requested",
	"waiting",
	"action_required",
	"cancelled",
	"failure",
	"neutral",
	"skipped",
	"stale",
	"startup_failure",
	"success",
	"timed_out",
}

const ghSupportedCommandsSummary = `Supported "gw gh" commands:
  pr create (alias: new)   --title <t> (--body <b> | --body-file <f|->) [--draft] [--head <h>] [--base <b>] [-R <owner/repo>]
  pr view <number>         [--comments] [--json <fields>] [-R <owner/repo>]
  pr edit <number>         [--title <t>] [--body <b> | --body-file <f|-> ] [-R <owner/repo>]
  pr close <number>        [-R <owner/repo>]
  pr reopen <number>       [-R <owner/repo>]
  pr comment <number>      (--body <b> | --body-file <f|->) [-R <owner/repo>]
  pr merge <number>        (--merge | --squash | --rebase) --match-head-commit <sha> [-R <owner/repo>]
  issue view <number>      [--comments] [--json <fields>] [-R <owner/repo>]
  issue create (alias: new) --title <t> (--body <b> | --body-file <f|->) [--label <l>...] [-R <owner/repo>]
  issue comment <number>   (--body <b> | --body-file <f|->) [-R <owner/repo>]
  issue close <number>     [--reason completed|"not planned"] [-R <owner/repo>]
  issue reopen <number>    [-R <owner/repo>]
  run list (alias: ls)     [--branch <b>] [--commit <sha>] [--created <d>] [--event <e>] [--limit <n>] [--status <s>] [--user <u>] [--workflow <w>] [--json <fields>] [-R <owner/repo>]
  run rerun <run-id>       [-R <owner/repo>]

For bounded failed-job workflow log excerpts, use "gw ci-log --run <id>" or "gw ci-log --job <id>".`

type ghOptKind int

const (
	ghOptBool ghOptKind = iota
	ghOptString
	ghOptStringSlice
)

type ghOptSpec struct {
	long  string
	short byte
	kind  ghOptKind
}

type ghParsedOpts struct {
	help       bool
	bools      map[string]bool
	boolSet    map[string]bool
	strings    map[string]string
	stringSet  map[string]bool
	slices     map[string][]string
	positional []string
}

type ghFlagParseErr struct {
	missingJSONArg bool
	unknownFlag    bool
	msg            string
}

var ghRepoOptSpecs = []ghOptSpec{
	{long: "repo", short: 'R', kind: ghOptString},
}

func parseGHCommandFlags(args []string, specs []ghOptSpec) (ghParsedOpts, *ghFlagParseErr) {
	byLong := make(map[string]ghOptSpec, len(specs)+1)
	byShort := make(map[byte]ghOptSpec, len(specs)+1)
	allSpecs := make([]ghOptSpec, 0, len(specs)+1)
	allSpecs = append(allSpecs,
		ghOptSpec{long: "help", short: 'h', kind: ghOptBool},
	)
	allSpecs = append(allSpecs, specs...)
	for _, s := range allSpecs {
		byLong[s.long] = s
		if s.short != 0 {
			byShort[s.short] = s
		}
	}

	out := ghParsedOpts{
		bools:     make(map[string]bool),
		boolSet:   make(map[string]bool),
		strings:   make(map[string]string),
		stringSet: make(map[string]bool),
		slices:    make(map[string][]string),
	}

	recordVal := func(sp ghOptSpec, val string) *ghFlagParseErr {
		switch sp.kind {
		case ghOptBool:
			b, err := strconv.ParseBool(val)
			if err != nil {
				return &ghFlagParseErr{msg: fmt.Sprintf("invalid boolean value for --%s", sp.long)}
			}
			out.bools[sp.long] = b
			out.boolSet[sp.long] = true
			if sp.long == "help" && b {
				out.help = true
			}
		case ghOptString:
			out.strings[sp.long] = val
			out.stringSet[sp.long] = true
		case ghOptStringSlice:
			items, err := splitGHStringSliceValue(val)
			if err != nil {
				flagDesc := "--" + sp.long
				if sp.short != 0 {
					flagDesc = fmt.Sprintf("-%c, --%s", sp.short, sp.long)
				}
				return &ghFlagParseErr{
					msg: fmt.Sprintf("invalid argument %q for %q flag: %s",
						gwclient.SanitizeDisplayText(val), flagDesc, gwclient.SanitizeDisplayText(err.Error())),
				}
			}
			out.slices[sp.long] = append(out.slices[sp.long], items...)
			out.stringSet[sp.long] = true
		}
		return nil
	}

	afterDashDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDashDash {
			out.positional = append(out.positional, arg)
			continue
		}
		if arg == "--" {
			afterDashDash = true
			continue
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			out.positional = append(out.positional, arg)
			continue
		}

		if strings.HasPrefix(arg, "--") {
			name, val, hasEq := strings.Cut(arg[2:], "=")
			if name == "" {
				return ghParsedOpts{}, &ghFlagParseErr{unknownFlag: true, msg: "invalid flag syntax"}
			}
			sp, ok := byLong[name]
			if !ok {
				return ghParsedOpts{}, &ghFlagParseErr{
					unknownFlag: true,
					msg:         fmt.Sprintf("unsupported or unknown flag: --%s", gwclient.SanitizeDisplayText(name)),
				}
			}
			if sp.kind == ghOptBool {
				if hasEq {
					if pErr := recordVal(sp, val); pErr != nil {
						return ghParsedOpts{}, pErr
					}
				} else {
					out.bools[sp.long] = true
					out.boolSet[sp.long] = true
					if sp.long == "help" {
						out.help = true
					}
				}
				continue
			}
			if hasEq {
				if pErr := recordVal(sp, val); pErr != nil {
					return ghParsedOpts{}, pErr
				}
				continue
			}
			if i+1 >= len(args) {
				if sp.long == "json" {
					return ghParsedOpts{}, &ghFlagParseErr{missingJSONArg: true}
				}
				return ghParsedOpts{}, &ghFlagParseErr{msg: fmt.Sprintf("flag needs an argument: --%s", sp.long)}
			}
			i++
			if pErr := recordVal(sp, args[i]); pErr != nil {
				return ghParsedOpts{}, pErr
			}
			continue
		}

		// Short flag or short-flag cluster (-d, -dtTitle, -R=owner/repo, -R owner/repo).
		shorts := arg[1:]
		for j := 0; j < len(shorts); j++ {
			ch := shorts[j]
			sp, ok := byShort[ch]
			if !ok {
				return ghParsedOpts{}, &ghFlagParseErr{
					unknownFlag: true,
					msg:         fmt.Sprintf("unsupported or unknown shorthand flag: -%s", gwclient.SanitizeDisplayText(string(ch))),
				}
			}
			rest := shorts[j+1:]
			if sp.kind == ghOptBool {
				if strings.HasPrefix(rest, "=") {
					if pErr := recordVal(sp, rest[1:]); pErr != nil {
						return ghParsedOpts{}, pErr
					}
					break
				}
				out.bools[sp.long] = true
				out.boolSet[sp.long] = true
				if sp.long == "help" {
					out.help = true
				}
				continue
			}
			// Value-taking short flag consumes the remainder of the cluster or the next argv token.
			if strings.HasPrefix(rest, "=") {
				if pErr := recordVal(sp, rest[1:]); pErr != nil {
					return ghParsedOpts{}, pErr
				}
				break
			}
			if rest != "" {
				if pErr := recordVal(sp, rest); pErr != nil {
					return ghParsedOpts{}, pErr
				}
				break
			}
			if i+1 >= len(args) {
				return ghParsedOpts{}, &ghFlagParseErr{msg: fmt.Sprintf("flag needs an argument: -%c", ch)}
			}
			i++
			if pErr := recordVal(sp, args[i]); pErr != nil {
				return ghParsedOpts{}, pErr
			}
			break
		}
	}

	return out, nil
}

func splitGHStringSliceValue(val string) ([]string, error) {
	if val == "" {
		return nil, nil
	}
	r := csv.NewReader(strings.NewReader(val))
	return r.Read()
}

// extractGHCommandWords scans only persistent flags (`-h`/`--help` and
// `-R`/`--repo`) to collect up to 2 command words (`<group> <subcommand>`, or
// up to 3 words for `help <group> <subcommand>`), stopping at `--` or any
// non-persistent flag so `parseGHCommandFlags` diagnoses flag errors accurately.
func extractGHCommandWords(args []string) (words []string, rest []string) {
	maxWords := 2
	picked := make(map[int]bool, 3)
	for i := 0; i < len(args) && len(words) < maxWords; i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "--") {
			name, _, hasEq := strings.Cut(arg[2:], "=")
			if name == "help" {
				continue
			}
			if name == "repo" && (len(words) == 0 || words[0] != "help") {
				if !hasEq && i+1 < len(args) {
					i++
				}
				continue
			}
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			shorts := arg[1:]
			stop := false
			for j := 0; j < len(shorts); j++ {
				ch := shorts[j]
				rem := shorts[j+1:]
				if ch == 'h' {
					if strings.HasPrefix(rem, "=") {
						break
					}
					continue
				}
				if ch == 'R' && (len(words) == 0 || words[0] != "help") {
					if rem == "" && i+1 < len(args) {
						i++
					}
					break
				}
				stop = true
				break
			}
			if stop {
				break
			}
			continue
		}
		words = append(words, arg)
		picked[i] = true
		if len(words) == 1 && arg == "help" {
			maxWords = 3
		}
	}

	rest = make([]string, 0, len(args)-len(words))
	for i, arg := range args {
		if !picked[i] {
			rest = append(rest, arg)
		}
	}
	return words, rest
}

func printGHRootHelp(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw gh <command> <subcommand> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run supported non-interactive GitHub CLI operations through the gateway.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, ghSupportedCommandsSummary)
}

func printGHGroupHelp(w io.Writer, group string) bool {
	switch group {
	case "pr":
		fmt.Fprintln(w, "Work with GitHub pull requests through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "AVAILABLE COMMANDS")
		fmt.Fprintln(w, "  create (new):  Create a pull request")
		fmt.Fprintln(w, "  view:          View a pull request by number")
		fmt.Fprintln(w, "  edit:          Edit an owned pull request title or body")
		fmt.Fprintln(w, "  close:         Close an owned pull request")
		fmt.Fprintln(w, "  reopen:        Reopen an owned pull request")
		fmt.Fprintln(w, "  comment:       Add a comment to an owned pull request")
		fmt.Fprintln(w, "  merge:         Merge an owned pull request at a reviewed head SHA")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		return true
	case "issue":
		fmt.Fprintln(w, "Work with GitHub issues through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "AVAILABLE COMMANDS")
		fmt.Fprintln(w, "  create (new):  Create a new issue")
		fmt.Fprintln(w, "  view:          View an issue by number")
		fmt.Fprintln(w, "  comment:       Add a comment to an issue")
		fmt.Fprintln(w, "  close:         Close an issue")
		fmt.Fprintln(w, "  reopen:        Reopen an issue")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		return true
	case "run":
		fmt.Fprintln(w, "List and rerun GitHub Actions workflow runs through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh run <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "AVAILABLE COMMANDS")
		fmt.Fprintln(w, "  list (ls):     List recent workflow runs")
		fmt.Fprintln(w, "  rerun:         Rerun a whole workflow run by ID")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "For bounded failed-job log excerpts, use \"gw ci-log --run <id>\" or \"gw ci-log --job <id>\".")
		return true
	default:
		return false
	}
}

func normalizeGHSubcommand(group, sub string) (string, bool) {
	switch group {
	case "pr":
		switch sub {
		case "create", "new":
			return "create", true
		case "view", "edit", "close", "reopen", "comment", "merge":
			return sub, true
		}
	case "issue":
		switch sub {
		case "create", "new":
			return "create", true
		case "view", "comment", "close", "reopen":
			return sub, true
		}
	case "run":
		switch sub {
		case "list", "ls":
			return "list", true
		case "rerun":
			return "rerun", true
		}
	}
	return "", false
}

func printGHSubcommandHelp(w io.Writer, group, sub string) bool {
	canon, ok := normalizeGHSubcommand(group, sub)
	if !ok {
		return false
	}
	switch group + " " + canon {
	case "pr create":
		fmt.Fprintln(w, "Create a pull request on GitHub.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr create [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "ALIASES")
		fmt.Fprintln(w, "  new")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -t, --title string             Title for the pull request (required)")
		fmt.Fprintln(w, "  -b, --body string              Body for the pull request (empty string allowed)")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "  -d, --draft                    Mark pull request as a draft")
		fmt.Fprintln(w, "  -H, --head branch              Head branch under agent/<name>/ (default: current branch)")
		fmt.Fprintln(w, "  -B, --base branch              Base branch (must match repository default branch)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr view":
		fmt.Fprintln(w, "Display the title, body, and metadata of a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr view <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -c, --comments                 View pull request comments and reviews")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(prViewJSONFields, ", "))
	case "pr edit":
		fmt.Fprintln(w, "Edit an owned pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr edit <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -t, --title string             Set the new title")
		fmt.Fprintln(w, "  -b, --body string              Set the new body (empty string clears body)")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr close":
		fmt.Fprintln(w, "Close an owned pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr close <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr reopen":
		fmt.Fprintln(w, "Reopen an owned pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr reopen <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr comment":
		fmt.Fprintln(w, "Add a comment to an owned pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr comment <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -b, --body text                The comment body text")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr merge":
		fmt.Fprintln(w, "Merge an owned pull request on GitHub.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr merge <number> (--merge | --squash | --rebase) --match-head-commit <SHA> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -m, --merge                    Merge the commits with the base branch")
		fmt.Fprintln(w, "  -s, --squash                   Squash the commits into one commit and merge")
		fmt.Fprintln(w, "  -r, --rebase                   Rebase the commits onto the base branch")
		fmt.Fprintln(w, "      --match-head-commit SHA    Reviewed 40-char commit SHA that the PR head must match (required)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "issue view":
		fmt.Fprintln(w, "Display the title, body, and metadata of an issue.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue view <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -c, --comments                 View issue comments")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(issueViewJSONFields, ", "))
	case "issue create":
		fmt.Fprintln(w, "Create an issue on GitHub.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue create [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "ALIASES")
		fmt.Fprintln(w, "  new")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -t, --title string             Supply a title (required)")
		fmt.Fprintln(w, "  -b, --body string              Supply a body (empty string allowed)")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "  -l, --label name               Add labels by name (repeatable or comma-separated)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "issue comment":
		fmt.Fprintln(w, "Add a comment to an issue.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue comment <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -b, --body text                The comment body text")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "issue close":
		fmt.Fprintln(w, "Close an issue.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue close <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -r, --reason string            Reason for closing: {completed|not planned}")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "issue reopen":
		fmt.Fprintln(w, "Reopen an issue.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue reopen <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "run list":
		fmt.Fprintln(w, "List recent workflow runs.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh run list [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "ALIASES")
		fmt.Fprintln(w, "  ls")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -b, --branch string            Filter runs by branch")
		fmt.Fprintln(w, "  -c, --commit SHA               Filter runs by commit SHA")
		fmt.Fprintln(w, "      --created date             Filter runs by creation date expression")
		fmt.Fprintln(w, "  -e, --event event              Filter runs by triggering event")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -L, --limit int                Maximum number of runs to fetch (1-100, default 20)")
		fmt.Fprintln(w, "  -s, --status string            Filter runs by status or conclusion")
		fmt.Fprintln(w, "  -u, --user string              Filter runs by triggering actor")
		fmt.Fprintln(w, "  -w, --workflow string          Filter runs by workflow name, ID, or file name")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(runListJSONFields, ", "))
	case "run rerun":
		fmt.Fprintln(w, "Rerun a whole workflow run.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh run rerun <run-id> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	}
	return true
}

func failGHUnsupported(stderr io.Writer, msg string) int {
	fmt.Fprintf(stderr, "gw gh: %s\n\n%s\n", gwclient.SanitizeDisplayText(msg), ghSupportedCommandsSummary)
	return exitGHError
}

func emitGHHelp(opts cliOptions, fn func(io.Writer)) int {
	var buf bytes.Buffer
	fn(&buf)
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh", buf.Bytes(), "") {
		return exitGHError
	}
	return exitOK
}

func runGH(ctx context.Context, args []string, opts cliOptions) int {
	if len(args) == 0 {
		return emitGHHelp(opts, printGHRootHelp)
	}

	words, rest := extractGHCommandWords(args)
	if len(words) == 0 {
		// Only flags or `-- ...` were supplied without a command group.
		pf, pErr := parseGHCommandFlags(rest, nil)
		if pErr != nil {
			if pErr.unknownFlag {
				return failGHUnsupported(opts.stderr, pErr.msg)
			}
			fmt.Fprintf(opts.stderr, "%s\n", gwclient.SanitizeDisplayText(pErr.msg))
			return exitGHError
		}
		if pf.help && len(pf.positional) == 0 {
			return emitGHHelp(opts, printGHRootHelp)
		}
		if len(pf.positional) > 0 {
			return failGHUnsupported(opts.stderr, fmt.Sprintf("unsupported command %q", pf.positional[0]))
		}
		return emitGHHelp(opts, printGHRootHelp)
	}

	// `gw gh help [group [subcommand]]`
	if words[0] == "help" {
		pf, pErr := parseGHCommandFlags(rest, nil)
		if pErr != nil {
			return failGHUnsupported(opts.stderr, pErr.msg)
		}
		if len(pf.positional) > 0 {
			return failGHUnsupported(opts.stderr, "unexpected arguments to help")
		}
		switch len(words) {
		case 1:
			return emitGHHelp(opts, printGHRootHelp)
		case 2:
			var buf bytes.Buffer
			if printGHGroupHelp(&buf, words[1]) {
				if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh", buf.Bytes(), "") {
					return exitGHError
				}
				return exitOK
			}
			return failGHUnsupported(opts.stderr, fmt.Sprintf("unsupported command %q", words[1]))
		case 3:
			var buf bytes.Buffer
			if printGHSubcommandHelp(&buf, words[1], words[2]) {
				if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh", buf.Bytes(), "") {
					return exitGHError
				}
				return exitOK
			}
			return failGHUnsupported(opts.stderr, fmt.Sprintf("unsupported command \"%s %s\"", words[1], words[2]))
		}
	}

	group := words[0]
	if group != "pr" && group != "issue" && group != "run" {
		return failGHUnsupported(opts.stderr, fmt.Sprintf("unsupported command %q", group))
	}

	if len(words) == 1 {
		pf, pErr := parseGHCommandFlags(rest, ghRepoOptSpecs)
		if pErr != nil {
			if pErr.unknownFlag {
				return failGHUnsupported(opts.stderr, pErr.msg)
			}
			fmt.Fprintf(opts.stderr, "%s\n", gwclient.SanitizeDisplayText(pErr.msg))
			return exitGHError
		}
		if len(pf.positional) > 0 {
			return failGHUnsupported(opts.stderr, fmt.Sprintf("unsupported command \"%s %s\"", group, pf.positional[0]))
		}
		return emitGHHelp(opts, func(w io.Writer) { printGHGroupHelp(w, group) })
	}

	rawSub := words[1]
	canonSub, supported := normalizeGHSubcommand(group, rawSub)
	if !supported {
		if group == "run" && rawSub == "view" {
			return failGHUnsupported(opts.stderr, "unsupported command \"run view\" (full/job logs are not served via gw gh; use \"gw ci-log --run <id>\" or \"gw ci-log --job <id>\")")
		}
		return failGHUnsupported(opts.stderr, fmt.Sprintf("unsupported command \"%s %s\"", group, rawSub))
	}

	specs := append([]ghOptSpec(nil), ghRepoOptSpecs...)
	specs = append(specs, ghSubcommandFlagSpecs(group, canonSub)...)
	pf, pErr := parseGHCommandFlags(rest, specs)
	if pErr != nil {
		if pErr.missingJSONArg {
			_, msg, _ := parseJSONFieldList(nil, false, ghJSONAllowlist(group, canonSub))
			fmt.Fprint(opts.stderr, msg)
			return exitGHError
		}
		if pErr.unknownFlag {
			return failGHUnsupported(opts.stderr, pErr.msg)
		}
		fmt.Fprintf(opts.stderr, "%s\n", gwclient.SanitizeDisplayText(pErr.msg))
		return exitGHError
	}
	if pf.help {
		return emitGHHelp(opts, func(w io.Writer) { printGHSubcommandHelp(w, group, canonSub) })
	}

	switch group + " " + canonSub {
	case "pr create":
		return execGHPRCreate(ctx, pf, opts)
	case "pr view":
		return execGHView(ctx, pf, opts, true)
	case "pr edit":
		return execGHPREdit(ctx, pf, opts)
	case "pr close":
		return execGHPRSetState(ctx, pf, opts, "closed")
	case "pr reopen":
		return execGHPRSetState(ctx, pf, opts, "open")
	case "pr comment":
		return execGHComment(ctx, pf, opts, true)
	case "pr merge":
		return execGHPRMerge(ctx, pf, opts)
	case "issue view":
		return execGHView(ctx, pf, opts, false)
	case "issue create":
		return execGHIssueCreate(ctx, pf, opts)
	case "issue comment":
		return execGHComment(ctx, pf, opts, false)
	case "issue close":
		return execGHIssueSetState(ctx, pf, opts, "closed")
	case "issue reopen":
		return execGHIssueSetState(ctx, pf, opts, "open")
	case "run list":
		return execGHRunList(ctx, pf, opts)
	case "run rerun":
		return execGHRunRerun(ctx, pf, opts)
	default:
		return failGHUnsupported(opts.stderr, "unsupported command")
	}
}

func ghSubcommandFlagSpecs(group, canonSub string) []ghOptSpec {
	switch group + " " + canonSub {
	case "pr create":
		return []ghOptSpec{
			{long: "title", short: 't', kind: ghOptString},
			{long: "body", short: 'b', kind: ghOptString},
			{long: "body-file", short: 'F', kind: ghOptString},
			{long: "draft", short: 'd', kind: ghOptBool},
			{long: "head", short: 'H', kind: ghOptString},
			{long: "base", short: 'B', kind: ghOptString},
		}
	case "pr view", "issue view":
		return []ghOptSpec{
			{long: "comments", short: 'c', kind: ghOptBool},
			{long: "json", kind: ghOptStringSlice},
		}
	case "pr edit":
		return []ghOptSpec{
			{long: "title", short: 't', kind: ghOptString},
			{long: "body", short: 'b', kind: ghOptString},
			{long: "body-file", short: 'F', kind: ghOptString},
		}
	case "pr close", "pr reopen", "issue reopen", "run rerun":
		return nil
	case "pr comment", "issue comment":
		return []ghOptSpec{
			{long: "body", short: 'b', kind: ghOptString},
			{long: "body-file", short: 'F', kind: ghOptString},
		}
	case "pr merge":
		return []ghOptSpec{
			{long: "merge", short: 'm', kind: ghOptBool},
			{long: "squash", short: 's', kind: ghOptBool},
			{long: "rebase", short: 'r', kind: ghOptBool},
			{long: "match-head-commit", kind: ghOptString},
		}
	case "issue create":
		return []ghOptSpec{
			{long: "title", short: 't', kind: ghOptString},
			{long: "body", short: 'b', kind: ghOptString},
			{long: "body-file", short: 'F', kind: ghOptString},
			{long: "label", short: 'l', kind: ghOptStringSlice},
		}
	case "issue close":
		return []ghOptSpec{
			{long: "reason", short: 'r', kind: ghOptString},
		}
	case "run list":
		return []ghOptSpec{
			{long: "branch", short: 'b', kind: ghOptString},
			{long: "commit", short: 'c', kind: ghOptString},
			{long: "created", kind: ghOptString},
			{long: "event", short: 'e', kind: ghOptString},
			{long: "json", kind: ghOptStringSlice},
			{long: "limit", short: 'L', kind: ghOptString},
			{long: "status", short: 's', kind: ghOptString},
			{long: "user", short: 'u', kind: ghOptString},
			{long: "workflow", short: 'w', kind: ghOptString},
		}
	default:
		return nil
	}
}

func ghJSONAllowlist(group, canonSub string) []string {
	switch group + " " + canonSub {
	case "pr view":
		return prViewJSONFields
	case "issue view":
		return issueViewJSONFields
	case "run list":
		return runListJSONFields
	default:
		return nil
	}
}

func parsePositiveItemNumber(pos []string, kindName string) (int, string, bool) {
	if len(pos) == 0 {
		return 0, fmt.Sprintf("%s number is required (URL and branch selectors are not supported)", kindName), false
	}
	if len(pos) > 1 {
		return 0, fmt.Sprintf("accepts 1 arg(s), received %d", len(pos)), false
	}
	raw := strings.TrimPrefix(pos[0], "#")
	if raw == "" || !isAllASCIIDigits(raw) {
		return 0, fmt.Sprintf("invalid %s selector: supply a positive %s number (URL and branch selectors are not supported)", kindName, kindName), false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 || n > 2147483647 {
		return 0, fmt.Sprintf("invalid %s number", kindName), false
	}
	return n, "", true
}

func parsePositiveInt64ID(raw string) (int64, bool) {
	if raw == "" || !isAllASCIIDigits(raw) {
		return 0, false
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidGHTitle(s string) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && len(s) <= 1024 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func isValidHexSHA40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func readGHBodyInput(ctx context.Context, pf ghParsedOpts, allowBoth bool, opts cliOptions) (string, bool, int) {
	hasBody := pf.stringSet["body"]
	hasFile := pf.stringSet["body-file"]
	if hasBody && hasFile && !allowBoth {
		fmt.Fprintln(opts.stderr, "specify only one of `--body` or `--body-file`")
		return "", false, exitGHError
	}
	if !hasBody && !hasFile {
		return "", false, exitOK
	}
	if !hasFile {
		b := pf.strings["body"]
		if !utf8.ValidString(b) {
			fmt.Fprintln(opts.stderr, "gw gh: --body must be valid UTF-8")
			return "", false, exitGHError
		}
		return b, true, exitOK
	}

	src := pf.strings["body-file"]
	if src == "" {
		fmt.Fprintln(opts.stderr, "gw gh: --body-file path cannot be empty")
		return "", false, exitGHError
	}
	var raw []byte
	if src == "-" {
		in := opts.stdin
		if in == nil {
			in = os.Stdin
		}
		data, err := readWithContext(ctx, in, githubapi.MaxRequestBytes+1)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				fmt.Fprintln(opts.stderr, "gw gh: canceled")
				return "", false, exitGHCancel
			}
			fmt.Fprintf(opts.stderr, "gw gh: read stdin: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return "", false, exitGHError
		}
		raw = data
	} else {
		openPath := src
		if opts.cwd != "" && !filepath.IsAbs(openPath) {
			openPath = filepath.Join(opts.cwd, openPath)
		}
		f, err := openFileWithContext(ctx, openPath)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				fmt.Fprintln(opts.stderr, "gw gh: canceled")
				return "", false, exitGHCancel
			}
			fmt.Fprintf(opts.stderr, "gw gh: open --body-file: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return "", false, exitGHError
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: stat --body-file: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return "", false, exitGHError
		}
		if info.IsDir() {
			fmt.Fprintln(opts.stderr, "gw gh: --body-file cannot be a directory")
			return "", false, exitGHError
		}
		data, err := readWithContext(ctx, f, githubapi.MaxRequestBytes+1)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				fmt.Fprintln(opts.stderr, "gw gh: canceled")
				return "", false, exitGHCancel
			}
			fmt.Fprintf(opts.stderr, "gw gh: read --body-file: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return "", false, exitGHError
		}
		raw = data
	}

	if len(raw) > githubapi.MaxRequestBytes {
		fmt.Fprintln(opts.stderr, "gw gh: body exceeds 256 KiB gateway request limit")
		return "", false, exitGHError
	}
	if !utf8.Valid(raw) {
		fmt.Fprintln(opts.stderr, "gw gh: --body-file input must be valid UTF-8")
		return "", false, exitGHError
	}
	return string(raw), true, exitOK
}

func openFileWithContext(ctx context.Context, path string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type openResult struct {
		f   *os.File
		err error
	}
	ch := make(chan openResult, 1)
	go func() {
		f, err := os.Open(path)
		ch <- openResult{f: f, err: err}
	}()
	select {
	case res := <-ch:
		return res.f, res.err
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.f != nil {
				_ = res.f.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func resolveGHRepoOrFail(ctx context.Context, pf ghParsedOpts, opts cliOptions) (string, int) {
	repo, err := gwclient.ResolveGitHubRepo(ctx, opts.cwd, pf.strings["repo"], pf.stringSet["repo"], opts.getenv)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "gw gh: canceled")
			return "", exitGHCancel
		}
		fmt.Fprintf(opts.stderr, "gw gh: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return "", exitGHError
	}
	return repo, exitOK
}

func callGHGateway(ctx context.Context, opts cliOptions, operation string, input any, dst any) int {
	payload, err := gwclient.EncodeGitHubRequest(input)
	if err != nil {
		fmt.Fprintf(opts.stderr, "gw gh: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitGHError
	}
	sess, err := gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:    opts.cwd,
		Mode:   gwclient.CallModeWrapper,
		Getenv: opts.getenv,
		Now:    opts.nowFn,
	})
	if err != nil {
		return reportGHError(opts.stderr, err)
	}
	defer sess.Close()

	if err := sess.CallGitHubRaw(ctx, operation, payload, dst); err != nil {
		return reportGHError(opts.stderr, err)
	}
	return exitOK
}

func reportGHError(stderr io.Writer, err error) int {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "gw gh: canceled")
		return exitGHCancel
	}
	fmt.Fprintf(stderr, "gw gh: %s\n", gwclient.FormatGitHubAPIError(err))
	if gwclient.IsAuthenticationError(err) {
		return exitGHAuth
	}
	return exitGHError
}

func writeCheckedGHOutput(stdout, stderr io.Writer, prefix string, data []byte, committedNote string) bool {
	if _, err := stdout.Write(data); err != nil {
		if committedNote != "" {
			fmt.Fprintf(stderr, "%s: write output: %s (%s)\n",
				prefix, gwclient.SanitizeDisplayText(err.Error()), committedNote)
		} else {
			fmt.Fprintf(stderr, "%s: write output: %s\n", prefix, gwclient.SanitizeDisplayText(err.Error()))
		}
		return false
	}
	return true
}

func execGHPRCreate(ctx context.Context, pf ghParsedOpts, opts cliOptions) int {
	if len(pf.positional) > 0 {
		fmt.Fprintf(opts.stderr, "accepts 0 arg(s), received %d\n", len(pf.positional))
		return exitGHError
	}
	hasTitle := pf.stringSet["title"]
	hasBodyFlag := pf.stringSet["body"] || pf.stringSet["body-file"]
	if !hasTitle || !hasBodyFlag {
		fmt.Fprintln(opts.stderr, "must provide `--title` and `--body` when not running interactively")
		return exitGHError
	}
	title := pf.strings["title"]
	if !isValidGHTitle(title) {
		fmt.Fprintln(opts.stderr, "gw gh: --title must be non-empty, at most 1024 bytes, and free of control characters")
		return exitGHError
	}
	body, _, bCode := readGHBodyInput(ctx, pf, true, opts)
	if bCode != exitOK {
		return bCode
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}
	repoOwner, _, _ := strings.Cut(repo, "/")

	head := pf.strings["head"]
	if pf.stringSet["head"] {
		if strings.TrimSpace(head) == "" || !utf8.ValidString(head) || strings.IndexFunc(head, unicode.IsControl) >= 0 {
			fmt.Fprintln(opts.stderr, "gw gh: invalid --head branch")
			return exitGHError
		}
		if ownerPrefix, branchPart, hasColon := strings.Cut(head, ":"); hasColon {
			if !strings.EqualFold(ownerPrefix, repoOwner) || strings.TrimSpace(branchPart) == "" {
				fmt.Fprintln(opts.stderr, "gw gh: cross-repository fork head branches are not supported")
				return exitGHError
			}
			head = branchPart
		}
	} else {
		var err error
		head, err = gwclient.CurrentGitBranch(ctx, opts.cwd, opts.getenv)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				fmt.Fprintln(opts.stderr, "gw gh: canceled")
				return exitGHCancel
			}
			fmt.Fprintf(opts.stderr, "gw gh: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
	}

	base := pf.strings["base"]
	if pf.stringSet["base"] && (strings.TrimSpace(base) == "" || !utf8.ValidString(base) || strings.IndexFunc(base, unicode.IsControl) >= 0) {
		fmt.Fprintln(opts.stderr, "gw gh: invalid --base branch")
		return exitGHError
	}

	// Probe dirty worktree status locally (without running repository filters)
	// before calling the gateway so the post-commit path never spawns git or
	// blocks publishing the created PR URL.
	ucc, uccErr := gwclient.GitUncommittedChangeCount(ctx, opts.cwd, opts.getenv)
	if errors.Is(uccErr, context.Canceled) {
		fmt.Fprintln(opts.stderr, "gw gh: canceled")
		return exitGHCancel
	}

	var res githubapi.PRMutationResult
	code := callGHGateway(ctx, opts, githubapi.PRCreate, githubapi.PRCreateInput{
		Repo:  repo,
		Title: title,
		Body:  &body,
		Head:  head,
		Base:  base,
		Draft: pf.bools["draft"],
	}, &res)
	if code != exitOK {
		return code
	}

	if ucc == 1 {
		fmt.Fprintln(opts.stderr, "Warning: 1 uncommitted change")
	} else if ucc > 1 {
		fmt.Fprintf(opts.stderr, "Warning: %d uncommitted changes\n", ucc)
	}

	line := gwclient.SanitizeDisplayText(res.HTMLURL) + "\n"
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh pr create", []byte(line), fmt.Sprintf("pull request #%d was created on GitHub", res.Number)) {
		return exitGHError
	}
	return exitOK
}

func execGHView(ctx context.Context, pf ghParsedOpts, opts cliOptions, isPR bool) int {
	kindName := "issue"
	allowlist := issueViewJSONFields
	if isPR {
		kindName = "pull request"
		allowlist = prViewJSONFields
	}

	var jsonFields []string
	if pf.stringSet["json"] {
		fields, errMsg, ok := parseJSONFieldList(pf.slices["json"], true, allowlist)
		if !ok {
			fmt.Fprint(opts.stderr, errMsg)
			return exitGHError
		}
		jsonFields = fields
	}

	num, errMsg, ok := parsePositiveItemNumber(pf.positional, kindName)
	if !ok {
		fmt.Fprintln(opts.stderr, errMsg)
		return exitGHError
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	includeComments := (len(jsonFields) == 0 && pf.bools["comments"]) || slices.Contains(jsonFields, "comments")
	in := githubapi.ViewInput{
		Repo:            repo,
		Number:          num,
		IncludeComments: includeComments,
	}

	if isPR {
		var res githubapi.PRViewResult
		if code := callGHGateway(ctx, opts, githubapi.PRView, in, &res); code != exitOK {
			return code
		}
		var out []byte
		if len(jsonFields) > 0 {
			encoded, err := renderPRViewJSON(&res, jsonFields)
			if err != nil {
				fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
				return exitGHError
			}
			out = encoded
		} else if pf.bools["comments"] {
			out = []byte(renderCommentsText(res.Comments, res.Reviews))
		} else {
			out = []byte(renderPRViewText(&res))
		}
		if len(out) > 0 && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh pr view", out, "") {
			return exitGHError
		}
		return exitOK
	}

	var res githubapi.IssueViewResult
	if code := callGHGateway(ctx, opts, githubapi.IssueView, in, &res); code != exitOK {
		return code
	}
	var out []byte
	if len(jsonFields) > 0 {
		encoded, err := renderIssueViewJSON(&res, jsonFields)
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		out = encoded
	} else if pf.bools["comments"] {
		out = []byte(renderCommentsText(res.Comments, nil))
	} else {
		out = []byte(renderIssueViewText(&res))
	}
	if len(out) > 0 && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh issue view", out, "") {
		return exitGHError
	}
	return exitOK
}

func execGHPREdit(ctx context.Context, pf ghParsedOpts, opts cliOptions) int {
	num, errMsg, ok := parsePositiveItemNumber(pf.positional, "pull request")
	if !ok {
		fmt.Fprintln(opts.stderr, errMsg)
		return exitGHError
	}

	body, hasBody, bCode := readGHBodyInput(ctx, pf, false, opts)
	if bCode != exitOK {
		return bCode
	}
	hasTitle := pf.stringSet["title"]
	if !hasTitle && !hasBody {
		fmt.Fprintln(opts.stderr, "--title or --body/--body-file required when not running interactively")
		return exitGHError
	}

	var titlePtr *string
	if hasTitle {
		t := pf.strings["title"]
		if !isValidGHTitle(t) {
			fmt.Fprintln(opts.stderr, "gw gh: --title must be non-empty, at most 1024 bytes, and free of control characters")
			return exitGHError
		}
		titlePtr = &t
	}
	var bodyPtr *string
	if hasBody {
		bodyPtr = &body
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.PRMutationResult
	code := callGHGateway(ctx, opts, githubapi.PREdit, githubapi.PREditInput{
		Repo:   repo,
		Number: num,
		Title:  titlePtr,
		Body:   bodyPtr,
	}, &res)
	if code != exitOK {
		return code
	}

	line := gwclient.SanitizeDisplayText(res.HTMLURL) + "\n"
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh pr edit", []byte(line), fmt.Sprintf("pull request #%d edit was saved on GitHub", num)) {
		return exitGHError
	}
	return exitOK
}

func execGHPRSetState(ctx context.Context, pf ghParsedOpts, opts cliOptions, wantState string) int {
	num, errMsg, ok := parsePositiveItemNumber(pf.positional, "pull request")
	if !ok {
		fmt.Fprintln(opts.stderr, errMsg)
		return exitGHError
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.PRMutationResult
	code := callGHGateway(ctx, opts, githubapi.PREdit, githubapi.PREditInput{
		Repo:   repo,
		Number: num,
		State:  wantState,
	}, &res)
	if code != exitOK {
		return code
	}

	cleanRepo := gwclient.SanitizeDisplayText(repo)
	cleanTitle := gwclient.SanitizeDisplayText(res.Title)
	var writeErr error
	switch res.Outcome {
	case githubapi.StateMerged:
		if wantState == "closed" {
			fmt.Fprintf(opts.stderr, "X Pull request %s#%d (%s) can't be closed because it was already merged\n", cleanRepo, num, cleanTitle)
		} else {
			fmt.Fprintf(opts.stderr, "X Pull request %s#%d (%s) can't be reopened because it was already merged\n", cleanRepo, num, cleanTitle)
		}
		return exitGHError
	case githubapi.StateUnchanged:
		if wantState == "closed" {
			_, writeErr = fmt.Fprintf(opts.stderr, "! Pull request %s#%d (%s) is already closed\n", cleanRepo, num, cleanTitle)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "! Pull request %s#%d (%s) is already open\n", cleanRepo, num, cleanTitle)
		}
	default:
		if wantState == "closed" {
			_, writeErr = fmt.Fprintf(opts.stderr, "✓ Closed pull request %s#%d (%s)\n", cleanRepo, num, cleanTitle)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "✓ Reopened pull request %s#%d (%s)\n", cleanRepo, num, cleanTitle)
		}
	}
	if writeErr != nil {
		return exitGHError
	}
	return exitOK
}

func execGHComment(ctx context.Context, pf ghParsedOpts, opts cliOptions, isPR bool) int {
	kindName := "issue"
	operation := githubapi.IssueComment
	prefix := "gw gh issue comment"
	if isPR {
		kindName = "pull request"
		operation = githubapi.PRComment
		prefix = "gw gh pr comment"
	}

	num, errMsg, ok := parsePositiveItemNumber(pf.positional, kindName)
	if !ok {
		fmt.Fprintln(opts.stderr, errMsg)
		return exitGHError
	}

	body, hasBody, bCode := readGHBodyInput(ctx, pf, false, opts)
	if bCode != exitOK {
		return bCode
	}
	if !hasBody {
		fmt.Fprintln(opts.stderr, "flags required when not running interactively")
		return exitGHError
	}
	if strings.TrimSpace(body) == "" {
		fmt.Fprintln(opts.stderr, "comment body cannot be blank")
		return exitGHError
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.CommentResult
	code := callGHGateway(ctx, opts, operation, githubapi.CommentInput{
		Repo:   repo,
		Number: num,
		Body:   body,
	}, &res)
	if code != exitOK {
		return code
	}

	line := gwclient.SanitizeDisplayText(res.HTMLURL) + "\n"
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, prefix, []byte(line), "comment was posted on GitHub") {
		return exitGHError
	}
	return exitOK
}

func execGHPRMerge(ctx context.Context, pf ghParsedOpts, opts cliOptions) int {
	num, errMsg, ok := parsePositiveItemNumber(pf.positional, "pull request")
	if !ok {
		fmt.Fprintln(opts.stderr, errMsg)
		return exitGHError
	}

	methods := 0
	method := ""
	if pf.bools["merge"] {
		methods++
		method = "merge"
	}
	if pf.bools["squash"] {
		methods++
		method = "squash"
	}
	if pf.bools["rebase"] {
		methods++
		method = "rebase"
	}
	if methods == 0 {
		fmt.Fprintln(opts.stderr, "--merge, --rebase, or --squash required when not running interactively")
		return exitGHError
	}
	if methods > 1 {
		fmt.Fprintln(opts.stderr, "only one of --merge, --rebase, or --squash can be enabled")
		return exitGHError
	}

	// Never fill expected head SHA from a view or local tracking ref (§5.1).
	sha := pf.strings["match-head-commit"]
	if !pf.stringSet["match-head-commit"] || !isValidHexSHA40(sha) {
		fmt.Fprintln(opts.stderr, "gw gh pr merge: --match-head-commit <40-char-hex-sha> is required")
		return exitGHError
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.PRMergeResult
	return callGHGateway(ctx, opts, githubapi.PRMerge, githubapi.PRMergeInput{
		Repo:            repo,
		Number:          num,
		Method:          method,
		ExpectedHeadSHA: sha,
	}, &res)
}

func execGHIssueCreate(ctx context.Context, pf ghParsedOpts, opts cliOptions) int {
	if len(pf.positional) > 0 {
		fmt.Fprintf(opts.stderr, "accepts 0 arg(s), received %d\n", len(pf.positional))
		return exitGHError
	}
	hasTitle := pf.stringSet["title"]
	hasBodyFlag := pf.stringSet["body"] || pf.stringSet["body-file"]
	if !hasTitle || !hasBodyFlag {
		fmt.Fprintln(opts.stderr, "must provide `--title` and `--body` when not running interactively")
		return exitGHError
	}
	title := pf.strings["title"]
	if !isValidGHTitle(title) {
		fmt.Fprintln(opts.stderr, "gw gh: --title must be non-empty, at most 1024 bytes, and free of control characters")
		return exitGHError
	}
	body, _, bCode := readGHBodyInput(ctx, pf, true, opts)
	if bCode != exitOK {
		return bCode
	}

	labels := pf.slices["label"]
	if len(labels) > 100 {
		fmt.Fprintln(opts.stderr, "gw gh: at most 100 labels may be specified")
		return exitGHError
	}
	for _, l := range labels {
		if !utf8.ValidString(l) || strings.TrimSpace(l) == "" || len(l) > 256 || strings.IndexFunc(l, unicode.IsControl) >= 0 {
			fmt.Fprintln(opts.stderr, "gw gh: label names must be non-empty, at most 256 bytes, and free of control characters")
			return exitGHError
		}
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.IssueMutationResult
	code := callGHGateway(ctx, opts, githubapi.IssueCreate, githubapi.IssueCreateInput{
		Repo:   repo,
		Title:  title,
		Body:   &body,
		Labels: labels,
	}, &res)
	if code != exitOK {
		return code
	}

	line := gwclient.SanitizeDisplayText(res.HTMLURL) + "\n"
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh issue create", []byte(line), fmt.Sprintf("issue #%d was created on GitHub", res.Number)) {
		return exitGHError
	}
	return exitOK
}

func execGHIssueSetState(ctx context.Context, pf ghParsedOpts, opts cliOptions, wantState string) int {
	num, errMsg, ok := parsePositiveItemNumber(pf.positional, "issue")
	if !ok {
		fmt.Fprintln(opts.stderr, errMsg)
		return exitGHError
	}

	var apiReason string
	if wantState == "closed" && pf.stringSet["reason"] {
		switch pf.strings["reason"] {
		case "completed":
			apiReason = "completed"
		case "not planned":
			apiReason = "not_planned"
		default:
			fmt.Fprintf(opts.stderr, "invalid argument %q for \"-r, --reason\" flag: valid values are {completed|not planned}\n",
				gwclient.SanitizeDisplayText(pf.strings["reason"]))
			return exitGHError
		}
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.IssueMutationResult
	code := callGHGateway(ctx, opts, githubapi.IssueSetState, githubapi.IssueSetStateInput{
		Repo:        repo,
		Number:      num,
		State:       wantState,
		StateReason: apiReason,
	}, &res)
	if code != exitOK {
		return code
	}

	cleanRepo := gwclient.SanitizeDisplayText(repo)
	cleanTitle := gwclient.SanitizeDisplayText(res.Title)
	var writeErr error
	if res.Outcome == githubapi.StateUnchanged {
		if wantState == "closed" {
			_, writeErr = fmt.Fprintf(opts.stderr, "! Issue %s#%d (%s) is already closed\n", cleanRepo, num, cleanTitle)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "! Issue %s#%d (%s) is already open\n", cleanRepo, num, cleanTitle)
		}
	} else if wantState == "closed" {
		_, writeErr = fmt.Fprintf(opts.stderr, "✓ Closed issue %s#%d (%s)\n", cleanRepo, num, cleanTitle)
	} else {
		_, writeErr = fmt.Fprintf(opts.stderr, "✓ Reopened issue %s#%d (%s)\n", cleanRepo, num, cleanTitle)
	}
	if writeErr != nil {
		return exitGHError
	}
	return exitOK
}

func execGHRunList(ctx context.Context, pf ghParsedOpts, opts cliOptions) int {
	if len(pf.positional) > 0 {
		fmt.Fprintf(opts.stderr, "accepts 0 arg(s), received %d\n", len(pf.positional))
		return exitGHError
	}

	var jsonFields []string
	if pf.stringSet["json"] {
		fields, errMsg, ok := parseJSONFieldList(pf.slices["json"], true, runListJSONFields)
		if !ok {
			fmt.Fprint(opts.stderr, errMsg)
			return exitGHError
		}
		jsonFields = fields
	}

	limit := 20
	if pf.stringSet["limit"] {
		parsedLimit, err := strconv.ParseInt(pf.strings["limit"], 0, 32)
		if err != nil {
			fmt.Fprintf(opts.stderr, "invalid argument %q for \"-L, --limit\" flag: %s\n",
				gwclient.SanitizeDisplayText(pf.strings["limit"]), gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		n := int(parsedLimit)
		if n <= 0 {
			fmt.Fprintf(opts.stderr, "invalid limit: %d\n", n)
			return exitGHError
		}
		if n > 100 {
			fmt.Fprintf(opts.stderr, "invalid limit: %d (maximum 100)\n", n)
			return exitGHError
		}
		limit = n
	}

	status := ""
	if pf.stringSet["status"] {
		rawStatus := pf.strings["status"]
		matched := ""
		for _, candidate := range validGHRunStatuses {
			if strings.EqualFold(rawStatus, candidate) {
				matched = candidate
				break
			}
		}
		if matched == "" {
			fmt.Fprintf(opts.stderr, "invalid argument %q for \"-s, --status\" flag: valid values are {%s}\n",
				gwclient.SanitizeDisplayText(rawStatus), strings.Join(validGHRunStatuses, "|"))
			return exitGHError
		}
		status = matched
	}

	for _, flagName := range []string{"branch", "commit", "created", "event", "user", "workflow"} {
		v := pf.strings[flagName]
		if len(v) > 256 || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			fmt.Fprintf(opts.stderr, "gw gh: invalid --%s filter value\n", flagName)
			return exitGHError
		}
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.CIRunsResult
	code := callGHGateway(ctx, opts, githubapi.CIRuns, githubapi.CIRunsInput{
		Repo:     repo,
		Branch:   pf.strings["branch"],
		Event:    pf.strings["event"],
		Status:   status,
		Workflow: pf.strings["workflow"],
		Actor:    pf.strings["user"],
		Created:  pf.strings["created"],
		Commit:   pf.strings["commit"],
		Limit:    limit,
	}, &res)
	if code != exitOK {
		return code
	}

	if len(jsonFields) > 0 {
		encoded, err := renderRunListJSON(res.Runs, jsonFields)
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run list", encoded, "") {
			return exitGHError
		}
		return exitOK
	}

	now := time.Now().UTC()
	if opts.nowFn != nil {
		now = opts.nowFn().UTC()
	}
	text := renderRunListText(res.Runs, now)
	if text != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run list", []byte(text), "") {
		return exitGHError
	}
	return exitOK
}

func execGHRunRerun(ctx context.Context, pf ghParsedOpts, opts cliOptions) int {
	if len(pf.positional) == 0 {
		fmt.Fprintln(opts.stderr, "`<run-id>` required when not running interactively")
		return exitGHError
	}
	if len(pf.positional) > 1 {
		fmt.Fprintf(opts.stderr, "accepts 1 arg(s), received %d\n", len(pf.positional))
		return exitGHError
	}
	runID, ok := parsePositiveInt64ID(pf.positional[0])
	if !ok {
		fmt.Fprintln(opts.stderr, "gw gh run rerun: <run-id> must be a positive integer")
		return exitGHError
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.CIRerunResult
	return callGHGateway(ctx, opts, githubapi.CIRerun, githubapi.CIRerunInput{
		Repo:  repo,
		RunID: runID,
	}, &res)
}

func printCILogUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw ci-log (--run <run_id> | --job <job_id>) [-R <[HOST/]OWNER/REPO>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Fetch a bounded failed-job log excerpt for a GitHub Actions workflow run,")
	fmt.Fprintln(w, "or a bounded log excerpt for a single job, through the gateway.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exits 0 when the complete excerpt is returned, 1 if the excerpt or failed-job")
	fmt.Fprintln(w, "count was truncated (writing an explicit truncation notice to stderr) or on")
	fmt.Fprintln(w, "operational failure, 2 on invalid usage, and 4 when a github:read grant is missing.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "      --run <run_id>             Workflow run ID (mutually exclusive with --job)")
	fmt.Fprintln(w, "      --job <job_id>             Workflow job ID (mutually exclusive with --run)")
	fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
}

func runCILog(ctx context.Context, args []string, opts cliOptions) int {
	pf, pErr := parseGHCommandFlags(args, []ghOptSpec{
		{long: "repo", short: 'R', kind: ghOptString},
		{long: "run", kind: ghOptString},
		{long: "job", kind: ghOptString},
	})
	if pErr != nil {
		fmt.Fprintln(opts.stderr, "gw ci-log: invalid flags; run \"gw ci-log --help\" for usage")
		return exitUsage
	}
	if pf.help {
		var buf bytes.Buffer
		printCILogUsage(&buf)
		if !writeCheckedOutput(opts.stdout, opts.stderr, "gw ci-log", buf.Bytes(), "") {
			return exitError
		}
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "gw ci-log: unexpected positional argument; run \"gw ci-log --help\" for usage")
		return exitUsage
	}

	hasRun := pf.stringSet["run"]
	hasJob := pf.stringSet["job"]
	if hasRun == hasJob {
		fmt.Fprintln(opts.stderr, "gw ci-log: specify exactly one of --run <run_id> or --job <job_id>; run \"gw ci-log --help\" for usage")
		return exitUsage
	}

	var runID, jobID int64
	if hasRun {
		id, ok := parsePositiveInt64ID(pf.strings["run"])
		if !ok {
			fmt.Fprintln(opts.stderr, "gw ci-log: --run requires a positive integer ID")
			return exitUsage
		}
		runID = id
	} else {
		id, ok := parsePositiveInt64ID(pf.strings["job"])
		if !ok {
			fmt.Fprintln(opts.stderr, "gw ci-log: --job requires a positive integer ID")
			return exitUsage
		}
		jobID = id
	}

	repo, err := gwclient.ResolveGitHubRepo(ctx, opts.cwd, pf.strings["repo"], pf.stringSet["repo"], opts.getenv)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "gw ci-log: interrupted")
			return exitError
		}
		fmt.Fprintf(opts.stderr, "gw ci-log: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		if errors.Is(err, gwclient.ErrRepoSelection) {
			return exitUsage
		}
		return exitError
	}

	payload, err := gwclient.EncodeGitHubRequest(githubapi.CILogInput{
		Repo:  repo,
		RunID: runID,
		JobID: jobID,
	})
	if err != nil {
		fmt.Fprintf(opts.stderr, "gw ci-log: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}

	sess, err := gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:    opts.cwd,
		Mode:   gwclient.CallModeWrapper,
		Getenv: opts.getenv,
		Now:    opts.nowFn,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "gw ci-log: interrupted")
			return exitError
		}
		fmt.Fprintf(opts.stderr, "gw ci-log: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}
	defer sess.Close()

	var res githubapi.CILogResult
	if err := sess.CallGitHubRaw(ctx, githubapi.CILog, payload, &res); err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "gw ci-log: interrupted")
			return exitError
		}
		fmt.Fprintf(opts.stderr, "gw ci-log: %s\n", gwclient.FormatGitHubAPIError(err))
		if gwclient.IsMissingGrantError(err) {
			return exitMissingGrant
		}
		return exitError
	}

	cleaned := gwclient.SanitizeMultilineDisplayText(res.Excerpt)
	if cleaned != "" && !strings.HasSuffix(cleaned, "\n") {
		cleaned += "\n"
	}
	if cleaned != "" && !writeCheckedOutput(opts.stdout, opts.stderr, "gw ci-log", []byte(cleaned), "") {
		return exitError
	}
	if res.Truncated {
		fmt.Fprintln(opts.stderr, "gw ci-log: log excerpt truncated")
		return exitError
	}
	return exitOK
}
