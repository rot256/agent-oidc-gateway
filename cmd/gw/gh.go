package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/ghtext"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/spf13/pflag"
)

const (
	exitGHError            = 1
	exitGHCancel           = 2
	exitGHUnsupportedHost  = 3
	exitGHAuth             = 4
	defaultMaxGHWatchPolls = 1200 // 1 hour at default 3s interval
)

var maxGHWatchPolls = defaultMaxGHWatchPolls

// validGHRunStatuses is cli/cli v2.107.0 pkg/cmd/run/shared/shared.go AllStatuses.
var validGHRunStatuses = []string{
	"queued",
	"completed",
	"in_progress",
	"requested",
	"waiting",
	"pending",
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

const ghSupportedCommandsSummary = `Gateway-routed "gw gh" commands:
  pr create (alias: new)   --title <t> (--body <b> | --body-file <f|->) [--draft] [--head <h>] [--base <b>] [--project <title>...] [-R <owner/repo>]
  pr list (alias: ls)      [--state <s>] [--head <h>] [--base <b>] [--author <a>] [--assignee <a>] [--label <l>...] [--draft] [--search <q>] [--limit <n>] [--json <fields>] [-R <owner/repo>]
  pr view <number>         [--comments] [--json <fields>] [-R <owner/repo>]
  pr checks <number>       [-R <owner/repo>]
  pr diff <number>         [--name-only] [--color <always|never|auto>] [--allow-escape-sequences] [-R <owner/repo>]
  pr edit <number>         [--title <t>] [--body <b> | --body-file <f|->] [--add-project <title>...] [--remove-project <title>...] [-R <owner/repo>]
  pr ready <number>        [--undo] [-R <owner/repo>]
  pr close <number>        [-R <owner/repo>]
  pr reopen <number>       [-R <owner/repo>]
  pr comment <number>      (--body <b> | --body-file <f|->) [-R <owner/repo>]
  pr review <number>       (--approve | --comment | --request-changes) [--body <b> | --body-file <f|->] [-R <owner/repo>]
  pr merge <number>        (--merge | --squash | --rebase) [--match-head-commit <sha>] [-R <owner/repo>]
  issue list (alias: ls)   [--state <s>] [--author <a>] [--assignee <a>] [--label <l>...] [--milestone <m>] [--mention <u>] [--search <q>] [--limit <n>] [--json <fields>] [-R <owner/repo>]
  issue view <number>      [--comments] [--json <fields>] [-R <owner/repo>]
  issue create (alias: new) --title <t> (--body <b> | --body-file <f|->) [--label <l>...] [--project <title>...] [-R <owner/repo>]
  issue edit <number>      (--add-project <title>... | --remove-project <title>...) [-R <owner/repo>]
  issue comment <number>   (--body <b> | --body-file <f|->) [-R <owner/repo>]
  issue close <number>     [--reason completed|"not planned"] [-R <owner/repo>]
  issue reopen <number>    [-R <owner/repo>]
  run list (alias: ls)     [--branch <b>] [--commit <sha>] [--created <d>] [--event <e>] [--limit <n>] [--status <s>] [--user <u>] [--workflow <w>] [--json <fields>] [-R <owner/repo>]
  run view [<run-id>]      [--job <id>] [--attempt <n>] [--verbose] [--exit-status] [--log | --log-failed] [--json <fields>] [-R <owner/repo>]
  run rerun <run-id>       [--failed] [-R <owner/repo>]
  run watch <run-id>       [--exit-status] [--interval <sec>] [-R <owner/repo>]
  repo view [<owner/repo>] [--branch <b>] [--json <fields>]
  project list (alias: ls) --owner <login> [--closed] [--limit <n>] [--format json [--jq <expr> | --template <t>]]
  project view <number>    --owner <login> [--format json [--jq <expr> | --template <t>]]
  project field-list <number> --owner <login> [--limit <n>] [--format json ...]
  project item-list <number> --owner <login> [--limit <n>] [--field <name>... | --field-id <id>...] [--format json ...]
  project item-add <number> --owner <login> --url <issue-or-pr-url> [--format json ...]
  project item-create <number> --owner <login> --title <t> [--body <b>] [--format json ...]
  project item-edit [<number>] (--id <item-id> | --url <url>) (--field <name> --value <v> | --field-id <id> --project-id <id> (--text | --number | --date | --single-select-option-id | --iteration-id | --clear) | --title <t> | --body <b>) [--owner <login>] [--format json ...]
  project item-archive <number> --owner <login> --id <item-id> [--undo] [--format json ...]
  project item-delete <number> --owner <login> --id <item-id> [--format json ...]
  project edit <number>    --owner <login> (--title <t> | --description <d> | --readme <r> | --visibility PUBLIC|PRIVATE) [--format json ...]
  project close <number>   --owner <login> [--undo] [--format json ...]

gw gh supports github.com only. Unqualified repository selectors always
target github.com. A non-github.com GH_HOST exits with status 3 on every
command (unless overridden by an explicit github.com selector on a command
listed above); on the commands listed above, non-github.com -R/GH_REPO
selectors, item or repo URLs, and non-github.com-only git remotes also exit
with status 3. Flag combinations on the commands listed above that gh
refuses (such as an empty --body on a comment review) exit with gh's
message and status 1. Commands with --json also take gh's --jq and
--template. gw gh never runs native gh: any other gh command, flag or
form exits with status 1 and a message naming what is not supported
through the gateway and the supported alternative.`

type ghTargetProbe struct {
	probed bool
	// unsupported is set for a selector gw gh cannot serve.
	unsupported *ghUnsupportedError
	repo        string
	err         error
}

// ghNilBoolValue and ghNilBoolFlag are ported verbatim from cli/cli v2.107.0
// pkg/cmdutil/flags.go#L19-L25, L96-L125 (`NilBoolFlag` / `boolValue`).
type ghNilBoolValue struct {
	b **bool
}

func (b *ghNilBoolValue) Set(value string) error {
	v, err := strconv.ParseBool(value)
	*b.b = &v
	return err
}

func (b *ghNilBoolValue) String() string {
	if b.b == nil || *b.b == nil {
		return "false"
	} else if **b.b {
		return "true"
	}
	return "false"
}

func (b *ghNilBoolValue) Type() string     { return "bool" }
func (b *ghNilBoolValue) IsBoolFlag() bool { return true }

func ghNilBoolFlag(fs *pflag.FlagSet, p **bool, name, shorthand string) {
	f := fs.VarPF(&ghNilBoolValue{b: p}, name, shorthand, "")
	f.NoOptDefVal = "true"
}

// ghEnumValue and ghStringEnumFlag are ported verbatim from cli/cli v2.107.0
// pkg/cmdutil/flags.go#L27-L36, L68-L70, L127-L147, L175-L182 (`StringEnumFlag` / `enumValue`),
// validating each flag occurrence case-insensitively during `pflag.Parse` while
// preserving the caller's raw value string without lowercasing.
type ghEnumValue struct {
	s       *string
	options []string
}

func (e *ghEnumValue) Set(value string) error {
	if !isGHEnumIncluded(value, e.options) {
		return fmt.Errorf("valid values are {%s}", strings.Join(e.options, "|"))
	}
	*e.s = value
	return nil
}

func (e *ghEnumValue) String() string { return *e.s }
func (e *ghEnumValue) Type() string   { return "string" }

func isGHEnumIncluded(value string, opts []string) bool {
	for _, opt := range opts {
		if strings.EqualFold(opt, value) {
			return true
		}
	}
	return false
}

func ghStringEnumFlag(fs *pflag.FlagSet, p *string, name, shorthand, defaultValue string, options []string) {
	*p = defaultValue
	fs.VarPF(&ghEnumValue{s: p, options: options}, name, shorthand, "")
}

func ghFlagHasNoOptDefVal(name string, fs *pflag.FlagSet) bool {
	flag := fs.Lookup(name)
	if flag == nil {
		return false
	}
	return flag.NoOptDefVal != ""
}

func ghShortHasNoOptDefVal(name string, fs *pflag.FlagSet) bool {
	if len(name) == 0 {
		return false
	}
	flag := fs.ShorthandLookup(name[:1])
	if flag == nil {
		return false
	}
	return flag.NoOptDefVal != ""
}

// stripGHFlags is ported verbatim from github.com/spf13/cobra v1.10.2
// command.go#L674-L709 (`stripFlags`), matching how `gh 2.107.0` discovers
// `<group>` and `<subcommand>` across interspersed flags.
func stripGHFlags(args []string, flags *pflag.FlagSet) []string {
	if len(args) == 0 {
		return args
	}
	commands := []string{}
Loop:
	for len(args) > 0 {
		s := args[0]
		args = args[1:]
		switch {
		case s == "--":
			break Loop
		case strings.HasPrefix(s, "--") && !strings.Contains(s, "=") && !ghFlagHasNoOptDefVal(s[2:], flags):
			fallthrough
		case strings.HasPrefix(s, "-") && !strings.Contains(s, "=") && len(s) == 2 && !ghShortHasNoOptDefVal(s[1:], flags):
			if len(args) <= 1 {
				break Loop
			} else {
				args = args[1:]
				continue
			}
		case s != "" && !strings.HasPrefix(s, "-"):
			commands = append(commands, s)
		}
	}
	return commands
}

// ghArgsMinusFirstX is ported verbatim from github.com/spf13/cobra v1.10.2
// command.go#L712-L748 (`argsMinusFirstX`): only the first non-flag x is
// removed, and the value of a flag that takes one is never mistaken for x.
func ghArgsMinusFirstX(args []string, x string, flags *pflag.FlagSet) []string {
	if len(args) == 0 {
		return args
	}
Loop:
	for pos := 0; pos < len(args); pos++ {
		s := args[pos]
		switch {
		case s == "--":
			break Loop
		case strings.HasPrefix(s, "--") && !strings.Contains(s, "=") && !ghFlagHasNoOptDefVal(s[2:], flags):
			fallthrough
		case strings.HasPrefix(s, "-") && !strings.Contains(s, "=") && len(s) == 2 && !ghShortHasNoOptDefVal(s[1:], flags):
			pos++
			continue
		case !strings.HasPrefix(s, "-"):
			if s == x {
				ret := make([]string, 0, len(args)-1)
				ret = append(ret, args[:pos]...)
				ret = append(ret, args[pos+1:]...)
				return ret
			}
		}
	}
	return args
}

type ghCommandFlags struct {
	fs             *pflag.FlagSet
	help           bool
	repo           string
	title          string
	body           string
	bodyFile       string
	base           string
	head           string
	draft          bool
	draftNil       *bool
	limit          int
	state          string
	labels         []string
	author         string
	assignee       string
	search         string
	jsonFields     []string
	resolvedJSON   []string
	comments       bool
	color          string
	nameOnly       bool
	allowEscapes   bool
	undo           bool
	approve        bool
	reviewComment  bool
	requestChanges bool
	merge          bool
	rebase         bool
	squash         bool
	matchHead      string
	mention        string
	milestone      string
	reason         string
	workflow       string
	branch         string
	user           string
	event          string
	created        string
	commit         string
	status         string
	verbose        bool
	exitStatus     bool
	job            string
	log            bool
	logFailed      bool
	attempt        uint64
	failed         bool
	interval       int
	projects       []string
	addProjects    []string
	removeProjects []string
	positional     []string
	target         ghTargetProbe
	// cmd is the command's name, "gh <group> <subcommand>".
	cmd string
	// export is --jq and --template (pkg/cmdutil/json_flags.go AddJSONFlags).
	export ghExport
	// errOut is stderr for refusals: written without asking a color
	// terminal for its theme first.
	errOut io.Writer
}

func (pf *ghCommandFlags) changed(name string) bool {
	return pf != nil && pf.fs != nil && pf.fs.Changed(name)
}

func newSilentGHFlagSet(name string) *pflag.FlagSet {
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func printGHRootHelp(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw gh <command> <subcommand> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run GitHub CLI operations through the gateway.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, ghSupportedCommandsSummary)
}

func printGHGroupHelp(w io.Writer, group string) bool {
	switch group {
	case "project":
		fmt.Fprintln(w, "Work with GitHub Projects through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh project <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "GATEWAY-ROUTED COMMANDS")
		fmt.Fprintln(w, "  list (ls):     List the projects of an owner that you may read")
		fmt.Fprintln(w, "  view:          View a project")
		fmt.Fprintln(w, "  field-list:    List the fields of a project")
		fmt.Fprintln(w, "  item-list:     List the items of a project")
		fmt.Fprintln(w, "  item-add:      Add an issue or pull request to a project")
		fmt.Fprintln(w, "  item-create:   Create a draft issue in a project")
		fmt.Fprintln(w, "  item-edit:     Edit a project item's field value or a draft issue")
		fmt.Fprintln(w, "  item-archive:  Archive or unarchive a project item")
		fmt.Fprintln(w, "  item-delete:   Delete a project item")
		fmt.Fprintln(w, "  edit:          Edit a project's title, description, readme or visibility")
		fmt.Fprintln(w, "  close:         Close or reopen a project")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Projects are named --owner <login> and their number; @me is not routed.")
		fmt.Fprintln(w, "Items from repositories you may not read show without their content.")
		fmt.Fprintln(w, "Any other subcommand or flag is refused as not supported through the gateway.")
		return true
	case "pr":
		fmt.Fprintln(w, "Work with GitHub pull requests through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "GATEWAY-ROUTED COMMANDS")
		fmt.Fprintln(w, "  create (new):  Create a pull request")
		fmt.Fprintln(w, "  list (ls):     List pull requests in a repository")
		fmt.Fprintln(w, "  view:          View a pull request by number")
		fmt.Fprintln(w, "  checks:        Show CI status for a pull request")
		fmt.Fprintln(w, "  diff:          View changes in a pull request")
		fmt.Fprintln(w, "  edit:          Edit a pull request title or body")
		fmt.Fprintln(w, "  ready:         Mark a pull request ready for review (or convert to draft)")
		fmt.Fprintln(w, "  close:         Close a pull request")
		fmt.Fprintln(w, "  reopen:        Reopen a pull request")
		fmt.Fprintln(w, "  comment:       Add a comment to a pull request")
		fmt.Fprintln(w, "  review:        Add a review to a pull request")
		fmt.Fprintln(w, "  merge:         Merge a pull request")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Any other subcommand or flag is refused as not supported through the gateway.")
		return true
	case "issue":
		fmt.Fprintln(w, "Work with GitHub issues through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "GATEWAY-ROUTED COMMANDS")
		fmt.Fprintln(w, "  create (new):  Create a new issue")
		fmt.Fprintln(w, "  list (ls):     List issues in a repository")
		fmt.Fprintln(w, "  view:          View an issue by number")
		fmt.Fprintln(w, "  edit:          Add an issue to projects or remove it from them")
		fmt.Fprintln(w, "  comment:       Add a comment to an issue")
		fmt.Fprintln(w, "  close:         Close an issue")
		fmt.Fprintln(w, "  reopen:        Reopen an issue")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Any other subcommand or flag is refused as not supported through the gateway.")
		return true
	case "run":
		fmt.Fprintln(w, "View, watch, list, and rerun GitHub Actions workflow runs through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh run <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "GATEWAY-ROUTED COMMANDS")
		fmt.Fprintln(w, "  list (ls):     List recent workflow runs")
		fmt.Fprintln(w, "  view:          View a workflow run summary, jobs, or bounded step logs")
		fmt.Fprintln(w, "  rerun:         Rerun a workflow run (or failed jobs) by ID")
		fmt.Fprintln(w, "  watch:         Watch a workflow run until it completes")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Any other subcommand or flag is refused as not supported through the gateway.")
		return true
	case "repo":
		fmt.Fprintln(w, "Work with GitHub repositories through the gateway.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh repo <command> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "GATEWAY-ROUTED COMMANDS")
		fmt.Fprintln(w, "  view:          View repository metadata and README")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Any other subcommand or flag is refused as not supported through the gateway.")
		return true
	default:
		return false
	}
}

// ghRoutedSubcommands maps each gh command group to its gateway-routed
// subcommands, keyed by every accepted spelling (aliases included) and
// valued by the canonical name. Everything else is refused (ghUnsupportedError).
var ghRoutedSubcommands = map[string]map[string]string{
	"pr": {
		"create": "create", "new": "create",
		"list": "list", "ls": "list",
		"view": "view", "checks": "checks", "diff": "diff", "edit": "edit", "ready": "ready",
		"close": "close", "reopen": "reopen", "comment": "comment", "review": "review", "merge": "merge",
	},
	"issue": {
		"create": "create", "new": "create",
		"list": "list", "ls": "list",
		"view": "view", "comment": "comment", "close": "close", "reopen": "reopen", "edit": "edit",
	},
	"run": {
		"list": "list", "ls": "list",
		"view": "view", "rerun": "rerun", "watch": "watch",
	},
	"repo": {
		"view": "view",
	},
	"project": ghProjectRouted,
}

func normalizeGHSubcommand(group, sub string) (string, bool) {
	canon, ok := ghRoutedSubcommands[group][sub]
	return canon, ok
}

func printGHSubcommandHelp(w io.Writer, group, sub string) bool {
	canon, ok := normalizeGHSubcommand(group, sub)
	if !ok {
		return false
	}
	if group == "project" {
		printGHProjectHelp(w, canon)
		return true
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
		fmt.Fprintln(w, "  -H, --head branch              Head branch (default: current branch)")
		fmt.Fprintln(w, "  -B, --base branch              Base branch (default: repository default branch)")
		fmt.Fprintln(w, "  -p, --project title            Add the pull request to projects by title")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "NOTES")
		fmt.Fprintln(w, "  Without --base, the repository's default branch is used. Any base branch is")
		fmt.Fprintln(w, "  allowed unless the repository's allowed_bases is configured, in which case")
		fmt.Fprintln(w, "  the base must be listed there. Merging also requires github:contents:write")
		fmt.Fprintln(w, "  on the base branch.")
	case "pr list":
		fmt.Fprintln(w, "List pull requests in a GitHub repository.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr list [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "ALIASES")
		fmt.Fprintln(w, "  ls")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -a, --assignee string          Filter by assignee login (not @me)")
		fmt.Fprintln(w, "  -A, --author string            Filter by author login (not @me)")
		fmt.Fprintln(w, "  -B, --base string              Filter by base branch")
		fmt.Fprintln(w, "  -d, --draft                    Filter by draft state")
		fmt.Fprintln(w, "  -H, --head string              Filter by head branch")
		fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template; see \"gh help formatting\"")
		fmt.Fprintln(w, "  -l, --label string             Filter by label (repeatable or comma-separated)")
		fmt.Fprintln(w, "  -L, --limit int                Maximum number of items to fetch (1-100)")
		fmt.Fprintln(w, "  -S, --search query             Search pull requests (plain keywords, no qualifiers)")
		fmt.Fprintln(w, "  -s, --state string             Filter by state: {open|closed|merged|all} (default \"open\")")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(prListJSONFields, ", "))
	case "pr view":
		fmt.Fprintln(w, "Display the title, body, and metadata of a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr view <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -c, --comments                 View pull request comments and reviews")
		fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template; see \"gh help formatting\"")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(prViewJSONFields, ", "))
	case "pr checks":
		fmt.Fprintln(w, "Show CI status for a single pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr checks <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr diff":
		fmt.Fprintln(w, "View changes in a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr diff <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "      --allow-escape-sequences   Allow printing terminal escape sequences")
		fmt.Fprintln(w, "      --color string             Use color in diff output: {always|never|auto} (default \"auto\")")
		fmt.Fprintln(w, "      --name-only                Display only names of changed files")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr edit":
		fmt.Fprintln(w, "Edit a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr edit <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -t, --title string             Set the new title")
		fmt.Fprintln(w, "  -b, --body string              Set the new body (empty string clears body)")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "      --add-project title        Add the pull request to projects by title")
		fmt.Fprintln(w, "      --remove-project title     Remove the pull request from projects by title")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "issue edit":
		fmt.Fprintln(w, "Edit the projects of an issue.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue edit <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "      --add-project title        Add the issue to projects by title")
		fmt.Fprintln(w, "      --remove-project title     Remove the issue from projects by title")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "NOTES")
		fmt.Fprintln(w, "  Needs github:issues:write on the repository and github:projects:write on")
		fmt.Fprintln(w, "  each project. No other issue edit flag is supported.")
	case "pr ready":
		fmt.Fprintln(w, "Mark a pull request as ready for review.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr ready <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "      --undo                     Convert a pull request to \"draft\"")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr close":
		fmt.Fprintln(w, "Close a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr close <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr reopen":
		fmt.Fprintln(w, "Reopen a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr reopen <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr comment":
		fmt.Fprintln(w, "Add a comment to a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr comment <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -b, --body text                The comment body text")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr review":
		fmt.Fprintln(w, "Add a review to a pull request.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr review <number> (--approve | --comment | --request-changes) [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -a, --approve                  Approve pull request")
		fmt.Fprintln(w, "  -c, --comment                  Comment on a pull request")
		fmt.Fprintln(w, "  -r, --request-changes          Request changes on a pull request")
		fmt.Fprintln(w, "  -b, --body text                Specify the body of a review")
		fmt.Fprintln(w, "  -F, --body-file file           Read body text from file (use \"-\" for stdin)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "pr merge":
		fmt.Fprintln(w, "Merge a pull request on GitHub.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh pr merge <number> (--merge | --squash | --rebase) [--match-head-commit <SHA>] [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -m, --merge                    Merge the commits with the base branch")
		fmt.Fprintln(w, "  -s, --squash                   Squash the commits into one commit and merge")
		fmt.Fprintln(w, "  -r, --rebase                   Rebase the commits onto the base branch")
		fmt.Fprintln(w, "      --match-head-commit SHA    Bind merge to a reviewed 40-char commit SHA (otherwise uses current headRefOid)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "issue list":
		fmt.Fprintln(w, "List issues in a GitHub repository.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue list [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "ALIASES")
		fmt.Fprintln(w, "  ls")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -a, --assignee string          Filter by assignee login (not @me)")
		fmt.Fprintln(w, "  -A, --author string            Filter by author login (not @me)")
		fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template; see \"gh help formatting\"")
		fmt.Fprintln(w, "  -l, --label string             Filter by label (repeatable or comma-separated)")
		fmt.Fprintln(w, "  -L, --limit int                Maximum number of issues to fetch (1-100)")
		fmt.Fprintln(w, "      --mention string           Filter by mentioned login (not @me)")
		fmt.Fprintln(w, "  -m, --milestone number|title   Filter by milestone number or title")
		fmt.Fprintln(w, "  -S, --search query             Search issues (plain keywords, no qualifiers)")
		fmt.Fprintln(w, "  -s, --state string             Filter by state: {open|closed|all} (default \"open\")")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(issueViewJSONFields, ", "))
	case "issue view":
		fmt.Fprintln(w, "Display the title, body, and metadata of an issue.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh issue view <number> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -c, --comments                 View issue comments")
		fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template; see \"gh help formatting\"")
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
		fmt.Fprintln(w, "  -p, --project title            Add the issue to projects by title")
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
		fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template; see \"gh help formatting\"")
		fmt.Fprintln(w, "  -L, --limit int                Maximum number of runs to fetch (1-100)")
		fmt.Fprintln(w, "  -s, --status string            Filter runs by status or conclusion")
		fmt.Fprintln(w, "  -u, --user string              Filter runs by triggering actor")
		fmt.Fprintln(w, "  -w, --workflow string          Filter runs by workflow name, ID, or file name")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(runListJSONFields, ", "))
	case "run view":
		fmt.Fprintln(w, "View a summary or step logs of a workflow run.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh run view [<run-id>] [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -a, --attempt uint             The attempt number of the workflow run")
		fmt.Fprintln(w, "      --exit-status              Exit with non-zero status if run failed")
		fmt.Fprintln(w, "  -j, --job string               View a specific job ID from a run")
		fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template; see \"gh help formatting\"")
		fmt.Fprintln(w, "      --log                      View step logs (up to 256 KiB tail excerpt) for a run or job")
		fmt.Fprintln(w, "      --log-failed               View failed-step logs (up to 256 KiB tail excerpt) for a run or job")
		fmt.Fprintln(w, "  -v, --verbose                  Show job steps")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(runViewJSONFields, ", "))
	case "run rerun":
		fmt.Fprintln(w, "Rerun a workflow run.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh run rerun <run-id> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "      --failed                   Rerun only failed jobs, including dependencies")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "run watch":
		fmt.Fprintln(w, "Watch a run until it completes, showing its progress.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh run watch <run-id> [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "      --exit-status              Exit with non-zero status if run fails")
		fmt.Fprintln(w, "  -i, --interval int             Refresh interval in seconds (>= 1, default 3; up to 1200 polls)")
		fmt.Fprintln(w, "  -R, --repo [HOST/]OWNER/REPO   Select repository on github.com")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
	case "repo view":
		fmt.Fprintln(w, "Display the description and the README of a GitHub repository.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "USAGE")
		fmt.Fprintln(w, "  gw gh repo view [<repository>] [flags]")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "FLAGS")
		fmt.Fprintln(w, "  -b, --branch string            View a specific branch of the repository")
		fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
		fmt.Fprintln(w, "      --json fields              Output JSON with the specified comma-separated fields")
		fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template; see \"gh help formatting\"")
		fmt.Fprintln(w, "  -h, --help                     Show help for command")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "JSON FIELDS")
		fmt.Fprintf(w, "  %s\n", strings.Join(repoViewJSONFields, ", "))
	}
	return true
}

func emitGHHelp(opts cliOptions, fn func(io.Writer)) int {
	var buf bytes.Buffer
	fn(&buf)
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh", buf.Bytes(), "") {
		return exitGHError
	}
	return exitOK
}

func ghNow(opts cliOptions) time.Time {
	if opts.nowFn != nil {
		return opts.nowFn().UTC()
	}
	return time.Now().UTC()
}

func reportUnsupportedGHHost(stderr io.Writer, hostErr *gwclient.NonGitHubHostError) int {
	fmt.Fprintf(stderr, "gw gh: %s\n", hostErr.Error())
	return exitGHUnsupportedHost
}

func runGH(ctx context.Context, args []string, opts cliOptions) int {
	if len(args) == 0 {
		return emitGHHelp(opts, printGHRootHelp)
	}

	nonGHHost := gwclient.NonGitHubHostFromEnv(opts.getenv)
	rejectHost := func() (int, bool) {
		if nonGHHost == "" {
			return 0, false
		}
		return reportUnsupportedGHHost(opts.stderr, &gwclient.NonGitHubHostError{Host: nonGHHost}), true
	}

	// Root command flags from cli/cli v2.107.0 pkg/cmd/root/root.go#L104, L112
	// (no `-h` shorthand registered; pflag handles `-h` via pflag.ErrHelp).
	rootFS := newSilentGHFlagSet("gh")
	var rootHelp, rootVersion bool
	rootFS.BoolVar(&rootHelp, "help", false, "")
	rootFS.BoolVar(&rootVersion, "version", false, "")

	rootCmds := stripGHFlags(args, rootFS)
	if len(rootCmds) == 0 {
		err := rootFS.Parse(args)
		isHelp := errors.Is(err, pflag.ErrHelp) || (err == nil && rootHelp && !rootVersion && len(rootFS.Args()) == 0)
		isVersion := err == nil && rootVersion && len(rootFS.Args()) == 0
		if isHelp {
			return emitGHHelp(opts, printGHRootHelp)
		}
		if isVersion {
			return refuseGH(opts.stderr, "gh --version", `gw gh serves gh 2.107.0's commands listed by "gw gh --help"; "gw --version" prints gw's version`)
		}
		if code, ok := rejectHost(); ok {
			return code
		}
		if err != nil {
			return reportGHFlagParseError(opts.stderr, "gh", err, nil)
		}
		return refuseGHCommand(opts.stderr, rootFS.Args()...)
	}

	firstWord := rootCmds[0]
	afterFirst := ghArgsMinusFirstX(args, firstWord, rootFS)

	// `gw gh help [group [subcommand]]`
	if firstWord == "help" {
		helpFS := newSilentGHFlagSet("help")
		var helpFlag bool
		helpFS.BoolVar(&helpFlag, "help", false, "")
		err := helpFS.Parse(afterFirst)
		if errors.Is(err, pflag.ErrHelp) || (err == nil && helpFlag) {
			return emitGHHelp(opts, printGHRootHelp)
		}
		if err != nil {
			return reportGHFlagParseError(opts.stderr, "gh help", err, nil)
		}
		pos := helpFS.Args()
		var buf bytes.Buffer
		switch {
		case len(pos) == 0:
			printGHRootHelp(&buf)
		case len(pos) == 1 && printGHGroupHelp(&buf, pos[0]):
		case len(pos) == 2 && printGHSubcommandHelp(&buf, pos[0], pos[1]):
		default:
			return refuseGH(opts.stderr, "help for gh "+strings.Join(pos, " "), ghListCommandsHint)
		}
		if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh", buf.Bytes(), "") {
			return exitGHError
		}
		return exitOK
	}

	group := firstWord
	if group == "project" {
		return runGHProject(ctx, afterFirst, opts, nonGHHost)
	}
	if group != "pr" && group != "issue" && group != "run" && group != "repo" {
		if code, ok := rejectHost(); ok {
			return code
		}
		return refuseGHCommand(opts.stderr, group)
	}

	// Group persistent flags from cli/cli v2.107.0 pkg/cmd/root/root.go#L104 and
	// pkg/cmdutil/repo_override.go#L37 (`pr`, `issue`, `run` enable `-R, --repo`; `repo` does not).
	groupFS := newSilentGHFlagSet(group)
	var groupHelp bool
	var groupRepo string
	groupFS.BoolVar(&groupHelp, "help", false, "")
	if group != "repo" {
		groupFS.StringVarP(&groupRepo, "repo", "R", "", "")
	}

	groupCmds := stripGHFlags(afterFirst, groupFS)
	if len(groupCmds) == 0 {
		err := groupFS.Parse(afterFirst)
		if errors.Is(err, pflag.ErrHelp) || (err == nil && len(groupFS.Args()) == 0) {
			return emitGHHelp(opts, func(w io.Writer) { printGHGroupHelp(w, group) })
		}
		if code, ok := rejectHost(); ok {
			return code
		}
		if err != nil {
			return reportGHFlagParseError(opts.stderr, "gh "+group, err, nil)
		}
		return refuseGHCommand(opts.stderr, append([]string{group}, groupFS.Args()...)...)
	}

	rawSub := groupCmds[0]
	canonSub, supported := normalizeGHSubcommand(group, rawSub)
	if !supported {
		if code, ok := rejectHost(); ok {
			return code
		}
		return refuseGHCommand(opts.stderr, group, rawSub)
	}
	fullCmd := group + " " + canonSub

	subArgs := ghArgsMinusFirstX(afterFirst, rawSub, groupFS)
	pf := newGHSubcommandFlagSet(group, canonSub)
	pf.errOut = opts.stderr
	if err := pf.fs.Parse(subArgs); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return emitGHHelp(opts, func(w io.Writer) { printGHSubcommandHelp(w, group, canonSub) })
		}
		if code, ok := rejectHost(); ok {
			return code
		}
		return reportGHFlagParseError(opts.stderr, pf.cmd, err, ghKnownJSONFields(group, canonSub))
	}
	pf.positional = pf.fs.Args()
	if pf.help {
		return emitGHHelp(opts, func(w io.Writer) { printGHSubcommandHelp(w, group, canonSub) })
	}

	// Upfront routing decision using argv, environment, TTY state, and
	// read-only git remote checks before reading stdin/--body-file or running
	// gateway-only validation. Capture the target resolution once so handlers
	// reuse the same decision without TOCTOU re-probing.
	pf.target = probeGHTarget(ctx, group, canonSub, pf, opts)
	var hostErr *gwclient.NonGitHubHostError
	if errors.As(pf.target.err, &hostErr) {
		return reportUnsupportedGHHost(opts.stderr, hostErr)
	}

	// cobra checks the argument count before gh's credential check.
	if msg := ghArgsRuleFor(fullCmd).check(fullCmd, pf.positional, pf.fs); msg != "" {
		fmt.Fprintln(opts.stderr, msg)
		return exitGHError
	}

	ioState := detectGHIO(opts)
	if code, handled := checkGHUsage(ctx, group, canonSub, pf, opts, ioState); handled {
		return code
	}

	if pf.changed("json") {
		fields, ok := parseAllowedJSONFields(pf.jsonFields, ghJSONAllowlist(group, canonSub))
		if !ok {
			return refuseGHJSONFields(opts.stderr, pf, ghJSONAllowlist(group, canonSub))
		}
		pf.resolvedJSON = fields
	}

	if code, refused := refuseGHTerminalOverrideEnv(opts, ioState); refused {
		return code
	}
	if pf.target.unsupported != nil {
		return reportGHUnsupported(opts.stderr, pf.target.unsupported)
	}
	if len(pf.resolvedJSON) == 0 && ioState.stdoutTTY &&
		(fullCmd == "pr view" || fullCmd == "issue view" || fullCmd == "repo view") {
		return refuseGH(opts.stderr, pf.cmd+" on a terminal", "pipe the output (for example to cat) or use --json")
	}

	// gh 2.107.0 asks a color terminal for its theme at startup; gw asks
	// once it commits to the gateway (callGHGatewayErr) or first writes.
	if ioState.cs.enabled {
		if f, ok := opts.stdout.(fdProvider); ok {
			term := ""
			if opts.getenv != nil {
				term = opts.getenv("TERM")
			}
			probe := newGHThemeProbe(int(f.Fd()), term)
			opts.ghTheme = probe
			opts.stdout = ghThemeTriggerWriter{w: opts.stdout, probe: probe}
			opts.stderr = ghThemeTriggerWriter{w: opts.stderr, probe: probe}
		}
	}

	switch fullCmd {
	case "pr create":
		return execGHPRCreate(ctx, pf, opts)
	case "pr list":
		return execGHPRList(ctx, pf, opts)
	case "pr view":
		return execGHView(ctx, pf, opts, true)
	case "pr checks":
		return execGHPRChecks(ctx, pf, opts)
	case "pr diff":
		return execGHPRDiff(ctx, pf, opts)
	case "pr edit":
		return execGHPREdit(ctx, pf, opts)
	case "pr ready":
		return execGHPRReady(ctx, pf, opts)
	case "pr close":
		return execGHPRSetState(ctx, pf, opts, "closed")
	case "pr reopen":
		return execGHPRSetState(ctx, pf, opts, "open")
	case "pr comment":
		return execGHComment(ctx, pf, opts, true)
	case "pr review":
		return execGHPRReview(ctx, pf, opts)
	case "pr merge":
		return execGHPRMerge(ctx, pf, opts)
	case "issue list":
		return execGHIssueList(ctx, pf, opts)
	case "issue view":
		return execGHView(ctx, pf, opts, false)
	case "issue create":
		return execGHIssueCreate(ctx, pf, opts)
	case "issue edit":
		return execGHIssueEdit(ctx, pf, opts)
	case "issue comment":
		return execGHComment(ctx, pf, opts, false)
	case "issue close":
		return execGHIssueSetState(ctx, pf, opts, "closed")
	case "issue reopen":
		return execGHIssueSetState(ctx, pf, opts, "open")
	case "run list":
		return execGHRunList(ctx, pf, opts)
	case "run view":
		return execGHRunView(ctx, pf, opts)
	case "run rerun":
		return execGHRunRerun(ctx, pf, opts)
	case "run watch":
		return execGHRunWatch(ctx, pf, opts)
	case "repo view":
		return execGHRepoView(ctx, pf, opts)
	}
	return refuseGHCommand(opts.stderr, group, canonSub)
}

// refuseGHJSONFields refuses --json fields gh knows but gw gh does not
// serve (checkGHUsage refused the fields gh does not know).
func refuseGHJSONFields(stderr io.Writer, pf *ghCommandFlags, served []string) int {
	var missing []string
	for _, f := range pf.jsonFields {
		for _, part := range strings.Split(f, ",") {
			if !slices.Contains(served, part) && !slices.Contains(missing, part) {
				missing = append(missing, part)
			}
		}
	}
	what := "--json field"
	if len(missing) != 1 {
		what += "s"
	}
	return refuseGH(stderr, fmt.Sprintf("the %s %s on %s", what, strings.Join(missing, ", "), pf.cmd),
		"the fields gw gh serves are "+strings.Join(served, ", "))
}

// refuseGHTerminalOverrideEnv refuses environment variables that change
// gh's output or diagnostics in ways gw gh does not reproduce: some in
// every output mode, the others only when stdout is a terminal (gh ignores
// those when stdout is piped).
func refuseGHTerminalOverrideEnv(opts cliOptions, ioState ghIO) (int, bool) {
	for _, k := range ghPipeAndTTYOverrideEnvVars {
		if opts.envPresent(k) {
			return refuseGH(opts.stderr, "the environment variable "+k, "unset it; gw gh prints gh's default output"), true
		}
	}
	if !ioState.stdoutTTY {
		return 0, false
	}
	for _, k := range ghTTYOnlyOverrideEnvVars {
		if opts.envPresent(k) {
			return refuseGH(opts.stderr, "the environment variable "+k+" while stdout is a terminal", "unset it, or pipe the output (for example to cat)"), true
		}
	}
	if opts.getenv != nil {
		term := opts.getenv("TERM")
		lower := strings.ToLower(term)
		if lower == "dumb" || strings.Contains(lower, "24bit") || strings.Contains(lower, "truecolor") {
			return refuseGH(opts.stderr, fmt.Sprintf("TERM=%s while stdout is a terminal", term), "set TERM to a 256-color terminal type such as xterm-256color, or pipe the output (for example to cat)"), true
		}
	}
	return 0, false
}

// newGHSubcommandFlagSet registers gateway-routed flags using the exact names,
// shorthands, types, defaults, and enum validators from cli/cli v2.107.0.
func newGHSubcommandFlagSet(group, canonSub string) *ghCommandFlags {
	fs := newSilentGHFlagSet(group + " " + canonSub)
	pf := &ghCommandFlags{fs: fs, cmd: "gh " + group + " " + canonSub}

	// Persistent flags: pkg/cmd/root/root.go#L104 and pkg/cmdutil/repo_override.go#L37.
	fs.BoolVar(&pf.help, "help", false, "")
	if group != "repo" {
		fs.StringVarP(&pf.repo, "repo", "R", "", "")
	}

	switch group + " " + canonSub {
	case "pr create":
		// cli/cli v2.107.0 pkg/cmd/pr/create/create.go#L392-L397
		fs.BoolVarP(&pf.draft, "draft", "d", false, "")
		fs.StringVarP(&pf.title, "title", "t", "", "")
		fs.StringVarP(&pf.body, "body", "b", "", "")
		fs.StringVarP(&pf.bodyFile, "body-file", "F", "", "")
		fs.StringVarP(&pf.base, "base", "B", "", "")
		fs.StringVarP(&pf.head, "head", "H", "", "")
		// pkg/cmd/pr/create/create.go: -p, --project
		fs.StringSliceVarP(&pf.projects, "project", "p", nil, "")
	case "pr list":
		// cli/cli v2.107.0 pkg/cmd/pr/list/list.go#L116-L126 & pkg/cmdutil/json_flags.go#L45
		fs.IntVarP(&pf.limit, "limit", "L", 30, "")
		ghStringEnumFlag(fs, &pf.state, "state", "s", "open", []string{"open", "closed", "merged", "all"})
		fs.StringVarP(&pf.base, "base", "B", "", "")
		fs.StringVarP(&pf.head, "head", "H", "", "")
		fs.StringSliceVarP(&pf.labels, "label", "l", nil, "")
		fs.StringVarP(&pf.author, "author", "A", "", "")
		fs.StringVarP(&pf.assignee, "assignee", "a", "", "")
		fs.StringVarP(&pf.search, "search", "S", "", "")
		ghNilBoolFlag(fs, &pf.draftNil, "draft", "d")
		fs.StringSliceVar(&pf.jsonFields, "json", nil, "")
	case "pr view", "issue view":
		// cli/cli v2.107.0 pkg/cmd/pr/view/view.go#L97-L98 & pkg/cmd/issue/view/view.go#L93-L94
		fs.BoolVarP(&pf.comments, "comments", "c", false, "")
		fs.StringSliceVar(&pf.jsonFields, "json", nil, "")
	case "pr checks", "pr close", "pr reopen", "issue reopen":
		// cli/cli v2.107.0 pkg/cmd/pr/{checks,close,reopen} & pkg/cmd/issue/reopen (no gateway-routed local flags)
	case "pr diff":
		// cli/cli v2.107.0 pkg/cmd/pr/diff/diff.go#L116-L122
		ghStringEnumFlag(fs, &pf.color, "color", "", "auto", []string{"always", "never", "auto"})
		fs.BoolVar(&pf.nameOnly, "name-only", false, "")
		fs.BoolVar(&pf.allowEscapes, "allow-escape-sequences", false, "")
	case "pr edit":
		// cli/cli v2.107.0 pkg/cmd/pr/edit/edit.go#L246-L248, --add-project and --remove-project
		fs.StringVarP(&pf.title, "title", "t", "", "")
		fs.StringVarP(&pf.body, "body", "b", "", "")
		fs.StringVarP(&pf.bodyFile, "body-file", "F", "", "")
		fs.StringSliceVar(&pf.addProjects, "add-project", nil, "")
		fs.StringSliceVar(&pf.removeProjects, "remove-project", nil, "")
	case "issue edit":
		// cli/cli v2.107.0 pkg/cmd/issue/edit/edit.go: --add-project and
		// --remove-project (gw gh routes no other issue edit flag).
		fs.StringSliceVar(&pf.addProjects, "add-project", nil, "")
		fs.StringSliceVar(&pf.removeProjects, "remove-project", nil, "")
	case "pr ready":
		// cli/cli v2.107.0 pkg/cmd/pr/ready/ready.go#L62
		fs.BoolVar(&pf.undo, "undo", false, "")
	case "pr comment", "issue comment":
		// cli/cli v2.107.0 pkg/cmd/pr/comment/comment.go#L107-L108 & pkg/cmd/issue/comment/comment.go#L128-L129
		fs.StringVarP(&pf.body, "body", "b", "", "")
		fs.StringVarP(&pf.bodyFile, "body-file", "F", "", "")
	case "pr review":
		// cli/cli v2.107.0 pkg/cmd/pr/review/review.go#L117-L121
		fs.BoolVarP(&pf.approve, "approve", "a", false, "")
		fs.BoolVarP(&pf.reviewComment, "comment", "c", false, "")
		fs.BoolVarP(&pf.requestChanges, "request-changes", "r", false, "")
		fs.StringVarP(&pf.body, "body", "b", "", "")
		fs.StringVarP(&pf.bodyFile, "body-file", "F", "", "")
	case "pr merge":
		// cli/cli v2.107.0 pkg/cmd/pr/merge/merge.go#L179-L184
		fs.BoolVarP(&pf.merge, "merge", "m", false, "")
		fs.BoolVarP(&pf.rebase, "rebase", "r", false, "")
		fs.BoolVarP(&pf.squash, "squash", "s", false, "")
		fs.StringVar(&pf.matchHead, "match-head-commit", "", "")
	case "issue list":
		// cli/cli v2.107.0 pkg/cmd/issue/list/list.go#L110-L120 & pkg/cmdutil/json_flags.go#L45
		fs.StringVarP(&pf.assignee, "assignee", "a", "", "")
		fs.StringSliceVarP(&pf.labels, "label", "l", nil, "")
		ghStringEnumFlag(fs, &pf.state, "state", "s", "open", []string{"open", "closed", "all"})
		fs.IntVarP(&pf.limit, "limit", "L", 30, "")
		fs.StringVarP(&pf.author, "author", "A", "", "")
		fs.StringVar(&pf.mention, "mention", "", "")
		fs.StringVarP(&pf.milestone, "milestone", "m", "", "")
		fs.StringVarP(&pf.search, "search", "S", "", "")
		fs.StringSliceVar(&pf.jsonFields, "json", nil, "")
	case "issue create":
		// cli/cli v2.107.0 pkg/cmd/issue/create/create.go#L180-L187
		fs.StringVarP(&pf.title, "title", "t", "", "")
		fs.StringVarP(&pf.body, "body", "b", "", "")
		fs.StringVarP(&pf.bodyFile, "body-file", "F", "", "")
		fs.StringSliceVarP(&pf.labels, "label", "l", nil, "")
		fs.StringSliceVarP(&pf.projects, "project", "p", nil, "")
	case "issue close":
		// cli/cli v2.107.0 pkg/cmd/issue/close/close.go#L85
		// cli/cli v2.107.0 also takes "duplicate" (with --duplicate-of),
		// which gw gh refuses (execGHIssueSetState).
		ghStringEnumFlag(fs, &pf.reason, "reason", "r", "", []string{"completed", "not planned", "duplicate"})
	case "run list":
		// cli/cli v2.107.0 pkg/cmd/run/list/list.go#L88-L97 & pkg/cmdutil/json_flags.go#L45
		fs.IntVarP(&pf.limit, "limit", "L", 20, "")
		fs.StringVarP(&pf.workflow, "workflow", "w", "", "")
		fs.StringVarP(&pf.branch, "branch", "b", "", "")
		fs.StringVarP(&pf.user, "user", "u", "", "")
		fs.StringVarP(&pf.event, "event", "e", "", "")
		fs.StringVar(&pf.created, "created", "", "")
		fs.StringVarP(&pf.commit, "commit", "c", "", "")
		ghStringEnumFlag(fs, &pf.status, "status", "s", "", validGHRunStatuses)
		fs.StringSliceVar(&pf.jsonFields, "json", nil, "")
	case "run view":
		// cli/cli v2.107.0 pkg/cmd/run/view/view.go#L207-L215 & pkg/cmdutil/json_flags.go#L45
		fs.BoolVarP(&pf.verbose, "verbose", "v", false, "")
		fs.BoolVar(&pf.exitStatus, "exit-status", false, "")
		fs.StringVarP(&pf.job, "job", "j", "", "")
		fs.BoolVar(&pf.log, "log", false, "")
		fs.BoolVar(&pf.logFailed, "log-failed", false, "")
		fs.Uint64VarP(&pf.attempt, "attempt", "a", 0, "")
		fs.StringSliceVar(&pf.jsonFields, "json", nil, "")
	case "run rerun":
		// cli/cli v2.107.0 pkg/cmd/run/rerun/rerun.go#L90
		fs.BoolVar(&pf.failed, "failed", false, "")
	case "run watch":
		// cli/cli v2.107.0 pkg/cmd/run/watch/watch.go#L101-L103
		fs.BoolVar(&pf.exitStatus, "exit-status", false, "")
		fs.IntVarP(&pf.interval, "interval", "i", 3, "")
	case "repo view":
		// cli/cli v2.107.0 pkg/cmd/repo/view/view.go#L70-L71 & pkg/cmdutil/json_flags.go#L45
		fs.StringVarP(&pf.branch, "branch", "b", "", "")
		fs.StringSliceVar(&pf.jsonFields, "json", nil, "")
	}
	// cli/cli v2.107.0 pkg/cmdutil/json_flags.go AddJSONFlags: every
	// command with --json takes -q, --jq and -t, --template.
	if fs.Lookup("json") != nil {
		fs.StringVarP(&pf.export.jq, "jq", "q", "", "")
		fs.StringVarP(&pf.export.template, "template", "t", "", "")
	}
	return pf
}

func ghJSONAllowlist(group, canonSub string) []string {
	switch group + " " + canonSub {
	case "pr view":
		return prViewJSONFields
	case "pr list":
		return prListJSONFields
	case "issue view", "issue list":
		return issueViewJSONFields
	case "run list":
		return runListJSONFields
	case "run view":
		return runViewJSONFields
	case "repo view":
		return repoViewJSONFields
	default:
		return nil
	}
}

// parseGHItemNumber parses a single positive 32-bit `<number>` or `#<number>`
// selector for a `pr` or `issue` command. Any other selector or argument count
// (0-arg current-branch PR lookup, branch names, URLs, invalid formats, or
// extra arguments) returns `ok == false` so the caller refuses it
// (refuseGHItemSelector).
func parseGHItemNumber(pos []string) (int, bool) {
	if len(pos) != 1 {
		return 0, false
	}
	raw := strings.TrimPrefix(pos[0], "#")
	if raw == "" || !isAllASCIIDigits(raw) {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 || n > math.MaxInt32 {
		return 0, false
	}
	return n, true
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

func readGHBodyInput(ctx context.Context, pf *ghCommandFlags, opts cliOptions) (string, bool, int) {
	hasBody := pf.changed("body")
	hasFile := pf.bodyFile != ""
	if !hasFile {
		if !hasBody {
			return "", false, exitOK
		}
		if !utf8.ValidString(pf.body) {
			fmt.Fprintln(opts.stderr, "gw gh: --body must be valid UTF-8")
			return "", false, exitGHError
		}
		return pf.body, true, exitOK
	}

	src := pf.bodyFile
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

func withoutGHRepoEnv(getenv gwclient.GetenvFunc) gwclient.GetenvFunc {
	return func(k string) string {
		if k == "GH_REPO" {
			return ""
		}
		if getenv != nil {
			return getenv(k)
		}
		return ""
	}
}

// Item URL paths gh 2.107.0 accepts as selectors (pkg/cmd/pr/shared/finder.go
// pullURLRE and pkg/cmd/issue/shared/lookup.go issueURLRE). Any other URL is
// treated by gh as a branch name or rejected, so it does not select a host.
var (
	ghPullURLPath  = regexp.MustCompile(`^/[^/]+/[^/]+/pull/\d+`)
	ghIssueURLPath = regexp.MustCompile(`^/[^/]+/[^/]+/issues/\d+`)
)

// parseItemURLHost returns the host of raw when gh would take the host and
// repository from it: an http(s) URL whose path is a pull request URL for
// pr commands or an issue URL for issue commands.
func parseItemURLHost(group, raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return "", false
	}
	host := u.Hostname()
	if host == "" {
		return "", false
	}
	pathRE := ghPullURLPath
	if group == "issue" {
		pathRE = ghIssueURLPath
	}
	if !pathRE.MatchString(u.Path) {
		return "", false
	}
	return host, true
}

func ghSubcommandAcceptsItemURL(group, canonSub string) bool {
	switch group {
	case "pr", "issue":
		return canonSub != "list" && canonSub != "create"
	default:
		return false
	}
}

func probeGHTarget(ctx context.Context, group, canonSub string, pf *ghCommandFlags, opts cliOptions) ghTargetProbe {
	nonGHHost := gwclient.NonGitHubHostFromEnv(opts.getenv)
	if group == "repo" {
		if len(pf.positional) > 1 {
			if nonGHHost != "" {
				return ghTargetProbe{probed: true, err: &gwclient.NonGitHubHostError{Host: nonGHHost}}
			}
			return ghTargetProbe{probed: true}
		}
		if len(pf.positional) == 1 {
			rawArg := pf.positional[0]
			if rawArg == "" || !strings.Contains(rawArg, "/") {
				if nonGHHost != "" {
					return ghTargetProbe{probed: true, err: &gwclient.NonGitHubHostError{Host: nonGHHost}}
				}
				return ghTargetProbe{probed: true, unsupported: &ghUnsupportedError{
					What:    fmt.Sprintf("the repository %q without its owner on gh repo view", rawArg),
					Instead: "name it as OWNER/REPO",
				}}
			}
			repo, err := gwclient.ResolveGitHubRepoSpec(rawArg, opts.getenv)
			if err != nil && nonGHHost != "" {
				var hostErr *gwclient.NonGitHubHostError
				if !errors.As(err, &hostErr) {
					return ghTargetProbe{probed: true, err: &gwclient.NonGitHubHostError{Host: nonGHHost}}
				}
			}
			probe := ghTargetProbe{probed: true, repo: repo, err: err}
			if err != nil && !errors.Is(err, context.Canceled) {
				probe.unsupported = ghRepoSelectorUnsupported(rawArg, "gh repo view")
			}
			return probe
		}
		repo, err := gwclient.ResolveGitHubRepo(ctx, opts.cwd, "", false, withoutGHRepoEnv(opts.getenv))
		return ghTargetProbe{
			probed: true,
			repo:   repo,
			err:    err,
		}
	}
	if ghSubcommandAcceptsItemURL(group, canonSub) && len(pf.positional) == 1 {
		if host, ok := parseItemURLHost(group, pf.positional[0]); ok {
			if !gwclient.IsGitHubHost(host) {
				return ghTargetProbe{
					probed: true,
					err:    &gwclient.NonGitHubHostError{Host: host},
				}
			}
			// gh derives host and repo from an http(s) item URL,
			// overriding GH_HOST and local git remotes.
			item := "a pull request"
			if group == "issue" {
				item = "an issue"
			}
			return ghTargetProbe{probed: true, unsupported: &ghUnsupportedError{
				What:    fmt.Sprintf("%s URL as the selector on gh %s %s", item, group, canonSub),
				Instead: fmt.Sprintf("pass the %s number and select the repository with -R OWNER/REPO", strings.TrimPrefix(strings.TrimPrefix(item, "an "), "a ")),
			}}
		}
	}
	hasRepoFlag := pf.changed("repo")
	hasExplicitSelector := hasRepoFlag || (opts.getenv != nil && opts.getenv("GH_REPO") != "")
	repo, err := gwclient.ResolveGitHubRepo(ctx, opts.cwd, pf.repo, hasRepoFlag, opts.getenv)
	if err != nil && nonGHHost != "" && !errors.Is(err, context.Canceled) {
		var hostErr *gwclient.NonGitHubHostError
		if !errors.As(err, &hostErr) {
			return ghTargetProbe{probed: true, err: &gwclient.NonGitHubHostError{Host: nonGHHost}}
		}
	}
	probe := ghTargetProbe{probed: true, repo: repo, err: err}
	if hasExplicitSelector && err != nil && !errors.Is(err, context.Canceled) {
		sel := pf.repo
		if !hasRepoFlag {
			sel = opts.getenv("GH_REPO")
		}
		probe.unsupported = ghRepoSelectorUnsupported(sel, "gh "+group+" "+canonSub)
	}
	return probe
}

func filterValidationTarget(pf *ghCommandFlags) (owner, repo, slug string) {
	if pf.target.probed && pf.target.err == nil && pf.target.repo != "" {
		owner, repo, _ = strings.Cut(pf.target.repo, "/")
		if owner != "" && repo != "" {
			return owner, repo, pf.target.repo
		}
	}
	return "o", "r", "o/r"
}

func resolveGHRepoOrFail(ctx context.Context, pf *ghCommandFlags, opts cliOptions) (string, int) {
	var repo string
	var err error
	if pf.target.probed {
		repo, err = pf.target.repo, pf.target.err
	} else {
		repo, err = gwclient.ResolveGitHubRepo(ctx, opts.cwd, pf.repo, pf.changed("repo"), opts.getenv)
	}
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

// openGHGatewaySession opens the gateway session for a gateway-routed gh
// command. gh 2.107.0 builds its color scheme, and so asks a color terminal
// for its theme, at startup (internal/ghcmd/cmd.go printAuthWarnings) before
// any API request; gw commits to the gateway here, so it asks now.
func openGHGatewaySession(ctx context.Context, opts cliOptions) (*gwclient.GatewaySession, error) {
	opts.ghTheme.resolve()
	return gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:    opts.cwd,
		Mode:   gwclient.CallModeWrapper,
		Getenv: opts.getenv,
		Now:    opts.nowFn,
	})
}

func callGHGatewayErr(ctx context.Context, opts cliOptions, operation string, input any, dst any) error {
	payload, err := gwclient.EncodeGitHubRequest(input)
	if err != nil {
		return err
	}
	sess, err := openGHGatewaySession(ctx, opts)
	if err != nil {
		return err
	}
	defer sess.Close()
	return sess.CallGitHubRaw(ctx, operation, payload, dst)
}

func callGHGateway(ctx context.Context, opts cliOptions, operation string, input any, dst any) int {
	if err := callGHGatewayErr(ctx, opts, operation, input, dst); err != nil {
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
			fmt.Fprintf(stderr, "%s: could not write output (%s)\n", prefix, committedNote)
		} else {
			fmt.Fprintf(stderr, "%s: could not write output\n", prefix)
		}
		return false
	}
	return true
}

func execGHPRCreate(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/pr/create/create.go#L283, L323-L352

	// Check cross-owner `--head otherowner:branch` before interactive checks
	// and before reading stdin/--body-file.
	if pf.changed("head") {
		if ownerPrefix, branchPart, hasColon := strings.Cut(pf.head, ":"); hasColon &&
			strings.TrimSpace(ownerPrefix) != "" && branchPart != "" {
			if pf.target.probed && pf.target.err == nil && pf.target.repo != "" {
				repoOwner, _, _ := strings.Cut(pf.target.repo, "/")
				if !strings.EqualFold(ownerPrefix, repoOwner) {
					return refuseGH(pf.errOut, "--head with another owner's branch (OWNER:BRANCH) on gh pr create", "push the branch to the repository and pass --head BRANCH")
				}
			} else if r, err := gwclient.ResolveGitHubRepo(ctx, opts.cwd, pf.repo, pf.changed("repo"), opts.getenv); err == nil {
				repoOwner, _, _ := strings.Cut(r, "/")
				if !strings.EqualFold(ownerPrefix, repoOwner) {
					return refuseGH(pf.errOut, "--head with another owner's branch (OWNER:BRANCH) on gh pr create", "push the branch to the repository and pass --head BRANCH")
				}
			}
		}
	}

	hasTitle := pf.changed("title")
	hasBody := pf.changed("body") || pf.bodyFile != ""
	if !hasTitle || !hasBody {
		// gh prompts for what is missing (checkGHUsage refused the
		// non-interactive form).
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass --title and --body or --body-file")
	}
	if !isValidGHTitle(pf.title) {
		fmt.Fprintln(opts.stderr, "gw gh: --title must be non-empty, at most 1024 bytes, and free of control characters")
		return exitGHError
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}
	repoOwner, _, _ := strings.Cut(repo, "/")

	head := pf.head
	if pf.changed("head") {
		if ownerPrefix, branchPart, hasColon := strings.Cut(head, ":"); hasColon {
			if strings.TrimSpace(ownerPrefix) == "" || branchPart == "" {
				fmt.Fprintln(opts.stderr, "gw gh: invalid --head branch")
				return exitGHError
			}
			if !strings.EqualFold(ownerPrefix, repoOwner) {
				return refuseGH(pf.errOut, "--head with another owner's branch (OWNER:BRANCH) on gh pr create", "push the branch to the repository and pass --head BRANCH")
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
	if err := githubpolicy.ValidateUTF8BranchName(head); err != nil {
		fmt.Fprintln(opts.stderr, "gw gh: invalid --head branch")
		return exitGHError
	}

	base := pf.base
	if pf.changed("base") {
		if err := githubpolicy.ValidateUTF8BranchName(base); err != nil {
			fmt.Fprintln(opts.stderr, "gw gh: invalid --base branch")
			return exitGHError
		}
	}

	body, _, bCode := readGHBodyInput(ctx, pf, opts)
	if bCode != exitOK {
		return bCode
	}

	var res githubapi.PRMutationResult
	code := callGHGateway(ctx, opts, githubapi.PRCreate, githubapi.PRCreateInput{
		Repo:     repo,
		Title:    pf.title,
		Body:     &body,
		Head:     head,
		Base:     base,
		Draft:    pf.draft,
		Projects: pf.projects,
	}, &res)
	if code != exitOK {
		return code
	}

	line := gwclient.SanitizeDisplayText(res.HTMLURL) + "\n"
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh pr create", []byte(line), fmt.Sprintf("pull request #%d was created on GitHub", res.Number)) {
		return exitGHError
	}
	return exitOK
}

func execGHPRList(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/pr/list/list.go#L96-L111, L160
	if code, refused := refuseGHViewerFilter(pf.errOut, pf.cmd, [2]string{"author", pf.author}, [2]string{"assignee", pf.assignee}); refused {
		return code
	}
	if pf.limit > githubpolicy.MaxListPageSize {
		return refuseGH(pf.errOut, "--limit above 100 on "+pf.cmd, "pass --limit 100 or less")
	}

	state := strings.ToLower(pf.state)
	_, _, slug := filterValidationTarget(pf)
	if _, _, _, _, err := githubpolicy.ValidateListFilters(slug, githubpolicy.ListFilters{
		State:    state,
		Head:     pf.head,
		Base:     pf.base,
		Author:   pf.author,
		Assignee: pf.assignee,
		Labels:   pf.labels,
		Draft:    pf.draftNil,
		Search:   pf.search,
		Limit:    pf.limit,
	}, true); err != nil {
		return refuseGHFilter(pf.errOut, pf.cmd, err)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.PRListResult
	code := callGHGateway(ctx, opts, githubapi.PRList, githubapi.PRListInput{
		Repo:     repo,
		State:    state,
		Head:     pf.head,
		Base:     pf.base,
		Author:   pf.author,
		Assignee: pf.assignee,
		Labels:   pf.labels,
		Draft:    pf.draftNil,
		Search:   pf.search,
		Limit:    pf.limit,
		Fields:   pf.resolvedJSON,
	}, &res)
	if code != exitOK {
		return code
	}

	if len(pf.resolvedJSON) > 0 {
		encoded, err := renderPRListJSON(res.PullRequests, pf.resolvedJSON)
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		return pf.export.write(opts, detectGHIO(opts), "gw gh pr list", encoded, "")
	}

	ioState := detectGHIO(opts)
	// cli/cli v2.107.0 pkg/cmd/pr/shared/params.go FilterOptions.IsDefault()
	// intentionally omits Draft when choosing the TTY header and empty message.
	hasFilters := state != "open" || len(pf.labels) > 0 ||
		pf.assignee != "" || pf.author != "" ||
		pf.base != "" || pf.head != "" || pf.search != ""
	if len(res.PullRequests) == 0 {
		if ioState.stdoutTTY {
			fmt.Fprintln(opts.stderr, ghListNoResultsMessage(repo, "pull request", hasFilters))
		}
		return exitOK
	}

	text := renderPRListOutput(res.PullRequests, res.TotalCount, repo, hasFilters, ghNow(opts), ioState)
	if text != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh pr list", []byte(text), "") {
		return exitGHError
	}
	return exitOK
}

func execGHIssueList(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/issue/list/list.go#L91-L104, L145
	if code, refused := refuseGHViewerFilter(pf.errOut, pf.cmd, [2]string{"author", pf.author}, [2]string{"assignee", pf.assignee}, [2]string{"mention", pf.mention}); refused {
		return code
	}
	if pf.limit > githubpolicy.MaxListPageSize {
		return refuseGH(pf.errOut, "--limit above 100 on "+pf.cmd, "pass --limit 100 or less")
	}

	state := strings.ToLower(pf.state)
	_, _, slug := filterValidationTarget(pf)
	if _, _, _, _, err := githubpolicy.ValidateListFilters(slug, githubpolicy.ListFilters{
		State:     state,
		Author:    pf.author,
		Assignee:  pf.assignee,
		Labels:    pf.labels,
		Milestone: pf.milestone,
		Mention:   pf.mention,
		Search:    pf.search,
		Limit:     pf.limit,
	}, false); err != nil {
		return refuseGHFilter(pf.errOut, pf.cmd, err)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	reqFields := pf.resolvedJSON
	if len(reqFields) == 0 {
		reqFields = []string{"number", "title", "url", "state", "updatedAt", "labels", "stateReason"}
	}

	var res githubapi.IssueListResult
	code := callGHGateway(ctx, opts, githubapi.IssueList, githubapi.IssueListInput{
		Repo:      repo,
		State:     state,
		Author:    pf.author,
		Assignee:  pf.assignee,
		Labels:    pf.labels,
		Milestone: pf.milestone,
		Mention:   pf.mention,
		Search:    pf.search,
		Limit:     pf.limit,
		Fields:    reqFields,
	}, &res)
	if code != exitOK {
		return code
	}

	if len(pf.resolvedJSON) > 0 {
		encoded, err := renderIssueListJSON(res.Issues, pf.resolvedJSON)
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		return pf.export.write(opts, detectGHIO(opts), "gw gh issue list", encoded, "")
	}

	ioState := detectGHIO(opts)
	hasFilters := state != "open" || len(pf.labels) > 0 ||
		pf.assignee != "" || pf.author != "" ||
		pf.mention != "" || pf.milestone != "" || pf.search != ""
	if len(res.Issues) == 0 {
		if ioState.stdoutTTY {
			fmt.Fprintln(opts.stderr, ghListNoResultsMessage(repo, "issue", hasFilters))
		}
		return exitOK
	}

	text := renderIssueListOutput(res.Issues, res.TotalCount, repo, hasFilters, ghNow(opts), ioState)
	if text != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh issue list", []byte(text), "") {
		return exitGHError
	}
	return exitOK
}

func execGHView(ctx context.Context, pf *ghCommandFlags, opts cliOptions, isPR bool) int {
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	jsonFields := pf.resolvedJSON
	includeComments := (len(jsonFields) == 0 && pf.comments) || slices.Contains(jsonFields, "comments")
	in := githubapi.ViewInput{
		Repo:            repo,
		Number:          num,
		IncludeComments: includeComments,
		IncludeChecks:   isPR && slices.Contains(jsonFields, "statusCheckRollup"),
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
			// pkg/cmd/pr/view/view.go asks the terminal for its theme again
			// (IOStreams.DetectTerminalTheme) before it prints.
			opts.ghTheme.redetect()
			return pf.export.write(opts, detectGHIO(opts), "gw gh pr view", encoded, "")
		} else if pf.comments {
			out = []byte(renderCommentsText(res.CommentsSlice(), res.Reviews))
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
		// pkg/cmd/issue/view/view.go: as pr view.
		opts.ghTheme.redetect()
		return pf.export.write(opts, detectGHIO(opts), "gw gh issue view", encoded, "")
	} else if pf.comments {
		out = []byte(renderCommentsText(res.CommentsSlice(), nil))
	} else {
		out = []byte(renderIssueViewText(&res))
	}
	if len(out) > 0 && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh issue view", out, "") {
		return exitGHError
	}
	return exitOK
}

func execGHPRChecks(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.PRViewResult
	if code := callGHGateway(ctx, opts, githubapi.PRView, githubapi.ViewInput{
		Repo:          repo,
		Number:        num,
		IncludeChecks: true,
	}, &res); code != exitOK {
		return code
	}

	if len(res.StatusCheckRollup) == 0 {
		fmt.Fprintf(opts.stderr, "no checks reported on the '%s' branch\n", gwclient.SanitizeDisplayText(res.HeadRefName))
		return exitGHError
	}

	ioState := detectGHIO(opts)
	checks, counts := aggregateGHPRChecks(res.StatusCheckRollup)
	out := renderPRChecksOutput(checks, counts, ioState)
	if out != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh pr checks", []byte(out), "") {
		return exitGHError
	}
	if counts.failed > 0 {
		return exitGHError
	}
	if counts.pending > 0 {
		return exitGHPending
	}
	return exitOK
}

func execGHPRDiff(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/pr/diff/diff.go#L91-L109: `StringEnumFlag` validates
	// case-insensitively during pflag.Parse, and RunE then checks an exact
	// lowercase switch (`"always"`, `"auto"`, `"never"`).
	switch pf.color {
	case "always", "never", "auto":
	default:
		fmt.Fprintf(opts.stderr, "unsupported color %q\n", pf.color)
		return exitGHError
	}

	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.PRDiffResult
	if code := callGHGateway(ctx, opts, githubapi.PRDiff, githubapi.PRDiffInput{
		Repo:   repo,
		Number: num,
	}, &res); code != exitOK {
		return code
	}

	var raw []byte
	if res.Diff != nil {
		raw = []byte(*res.Diff)
	} else {
		raw = res.DiffBase64
	}
	if len(raw) == 0 {
		return exitOK
	}

	// cli/cli v2.107.0 pkg/cmd/pr/diff/diff.go diffRun: --name-only and
	// uncolored terminal output go through the sanitizing ContentOut,
	// colored output is always sanitized, and piped uncolored output is
	// written verbatim unless it carries escape sequences, which are refused.
	// --allow-escape-sequences turns the ContentOut sanitization off, so
	// --name-only and uncolored output are written verbatim on a terminal
	// and piped alike; colored output stays sanitized. Without it, gw keeps
	// its stricter escaping on a terminal (sanitizeDiffForTTY), so no
	// control, format or invisible rune reaches the terminal.
	ioState := detectGHIO(opts)
	useColor := pf.color == "always" || (pf.color == "auto" && ioState.cs.enabled)
	var out []byte
	var outErr error
	switch {
	case pf.nameOnly && pf.allowEscapes:
		out = extractGHDiffChangedFileNames(raw)
	case pf.nameOnly:
		out, outErr = ghtext.ContentOutSanitize(extractGHDiffChangedFileNames(raw))
		if ioState.stdoutTTY {
			out = escapeGHDiffTTYLines(out)
		}
	case useColor && ioState.stdoutTTY:
		out = colorizeGHDiff(sanitizeDiffForTTY(raw))
	case useColor:
		var readErr error
		// gh reads the diff from api.github.com, which answers over
		// HTTP/2: net/http's HTTP/2 body returns io.EOF only after the
		// last bytes.
		out, readErr = ghtext.ReaderBytes(raw, ghtext.EOFAfterLastBytes)
		out = colorizeGHDiff(out)
		if readErr != nil {
			outErr = fmt.Errorf("error reading pull request diff: %w", readErr)
		}
	case pf.allowEscapes:
		out = raw
	case ioState.stdoutTTY:
		out = sanitizeDiffForTTY(raw)
	case ghDiffContainsEscapeSequence(raw):
		outErr = errGHDiffEscapeSequence
	default:
		out = raw
	}
	if len(out) > 0 && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh pr diff", out, "") {
		return exitGHError
	}
	if outErr != nil {
		fmt.Fprintln(opts.stderr, outErr)
		return exitGHError
	}
	return exitOK
}

func execGHPREdit(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/pr/edit/edit.go#L145-L242
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	hasTitle := pf.changed("title")
	bodyProvided := pf.changed("body")
	bodyFileProvided := pf.bodyFile != ""
	if bodyProvided && bodyFileProvided {
		fmt.Fprintln(opts.stderr, "specify only one of `--body` or `--body-file`")
		return exitGHError
	}
	editProjects := pf.changed("add-project") || pf.changed("remove-project")
	if !hasTitle && !bodyProvided && !bodyFileProvided && !editProjects {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass --title, --body, --body-file, --add-project or --remove-project")
	}

	var titlePtr *string
	if hasTitle {
		t := pf.title
		if !isValidGHTitle(t) {
			fmt.Fprintln(opts.stderr, "gw gh: --title must be non-empty, at most 1024 bytes, and free of control characters")
			return exitGHError
		}
		titlePtr = &t
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	body, hasBody, bCode := readGHBodyInput(ctx, pf, opts)
	if bCode != exitOK {
		return bCode
	}
	var bodyPtr *string
	if hasBody {
		bodyPtr = &body
	}

	var res githubapi.PRMutationResult
	code := callGHGateway(ctx, opts, githubapi.PREdit, githubapi.PREditInput{
		Repo:           repo,
		Number:         num,
		Title:          titlePtr,
		Body:           bodyPtr,
		AddProjects:    pf.addProjects,
		RemoveProjects: pf.removeProjects,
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

func execGHPRReady(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	undo := pf.undo
	ioState := detectGHIO(opts)
	cleanRepo := gwclient.SanitizeDisplayText(repo)

	var res githubapi.PRMutationResult
	err := callGHGatewayErr(ctx, opts, githubapi.PREdit, githubapi.PREditInput{
		Repo:   repo,
		Number: num,
		Draft:  &undo,
	}, &res)
	if err != nil {
		var apiErr *gwclient.RemoteAPIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict && apiErr.Code == "pr_closed" {
			fmt.Fprintf(opts.stderr, "%s Pull request %s#%d is closed. Only draft pull requests can be marked as \"ready for review\"\n",
				ioState.cs.failureIcon(), cleanRepo, num)
			return exitGHError
		}
		return reportGHError(opts.stderr, err)
	}

	var writeErr error
	if undo {
		if res.Outcome == githubapi.StateUnchanged {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Pull request %s#%d is already \"in draft\"\n",
				ioState.cs.warningIcon(), cleanRepo, num)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Pull request %s#%d is converted to \"draft\"\n",
				ioState.cs.successIcon(), cleanRepo, num)
		}
	} else {
		if res.Outcome == githubapi.StateUnchanged {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Pull request %s#%d is already \"ready for review\"\n",
				ioState.cs.warningIcon(), cleanRepo, num)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Pull request %s#%d is marked as \"ready for review\"\n",
				ioState.cs.successIcon(), cleanRepo, num)
		}
	}
	if writeErr != nil {
		return exitGHError
	}
	return exitOK
}

func execGHPRSetState(ctx context.Context, pf *ghCommandFlags, opts cliOptions, wantState string) int {
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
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

	ioState := detectGHIO(opts)
	cleanRepo := gwclient.SanitizeDisplayText(repo)
	cleanTitle := gwclient.SanitizeDisplayText(res.Title)
	var writeErr error
	switch res.Outcome {
	case githubapi.StateMerged:
		if wantState == "closed" {
			fmt.Fprintf(opts.stderr, "%s Pull request %s#%d (%s) can't be closed because it was already merged\n", ioState.cs.failureIcon(), cleanRepo, num, cleanTitle)
		} else {
			fmt.Fprintf(opts.stderr, "%s Pull request %s#%d (%s) can't be reopened because it was already merged\n", ioState.cs.failureIcon(), cleanRepo, num, cleanTitle)
		}
		return exitGHError
	case githubapi.StateUnchanged:
		if wantState == "closed" {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Pull request %s#%d (%s) is already closed\n", ioState.cs.warningIcon(), cleanRepo, num, cleanTitle)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Pull request %s#%d (%s) is already open\n", ioState.cs.warningIcon(), cleanRepo, num, cleanTitle)
		}
	default:
		if wantState == "closed" {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Closed pull request %s#%d (%s)\n", ioState.cs.successIcon(), cleanRepo, num, cleanTitle)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Reopened pull request %s#%d (%s)\n", ioState.cs.successIcon(), cleanRepo, num, cleanTitle)
		}
	}
	if writeErr != nil {
		return exitGHError
	}
	return exitOK
}

func execGHComment(ctx context.Context, pf *ghCommandFlags, opts cliOptions, isPR bool) int {
	// cli/cli v2.107.0 pkg/cmd/pr/shared/commentable.go#L71-L153
	operation := githubapi.IssueComment
	prefix := "gw gh issue comment"
	if isPR {
		operation = githubapi.PRComment
		prefix = "gw gh pr comment"
	}

	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	hasBodyFlag := pf.changed("body")
	hasFileFlag := pf.changed("body-file")
	if hasBodyFlag && hasFileFlag {
		fmt.Fprintln(opts.stderr, "specify only one of `--body`, `--body-file`, `--editor`, or `--web`")
		return exitGHError
	}
	if !hasBodyFlag && !hasFileFlag {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass --body or --body-file")
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	// Like gh, any body, even an empty or blank one, goes to GitHub, which
	// judges it.
	body, _, bCode := readGHBodyInput(ctx, pf, opts)
	if bCode != exitOK {
		return bCode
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

func execGHPRReview(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/pr/review/review.go#L83-L178
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	actions := 0
	event := ""
	if pf.approve {
		actions++
		event = githubapi.PRReviewEventApprove
	}
	if pf.reviewComment {
		actions++
		event = githubapi.PRReviewEventComment
	}
	if pf.requestChanges {
		actions++
		event = githubapi.PRReviewEventRequestChanges
	}
	// No review type: gh prompts for one (checkGHUsage refused the
	// combinations gh rejects without prompting).
	if actions != 1 {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass one of --approve, --comment or --request-changes")
	}

	hasBodyFlag := pf.changed("body")
	hasFileFlag := pf.changed("body-file")

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	body := ""
	if hasBodyFlag || hasFileFlag {
		var bCode int
		body, _, bCode = readGHBodyInput(ctx, pf, opts)
		if bCode != exitOK {
			return bCode
		}
		// An empty body from standard input (checkGHUsage refused the
		// rest): gh refuses it for a comment or request-changes review; a
		// whitespace body goes to GitHub.
		if body == "" {
			if msg := ghBlankReviewMessage(pf); msg != "" {
				fmt.Fprintln(opts.stderr, msg)
				return exitGHError
			}
		}
	}

	var res githubapi.PRReviewResult
	if code := callGHGateway(ctx, opts, githubapi.PRReview, githubapi.PRReviewInput{
		Repo:   repo,
		Number: num,
		Event:  event,
		Body:   body,
	}, &res); code != exitOK {
		return code
	}

	// cli/cli v2.107.0 pkg/cmd/pr/review/review.go reviewRun: the
	// confirmation is printed only when stdout and stderr are terminals.
	ioState := detectGHIO(opts)
	if !ioState.stdoutTTY || !ioState.stderrTTY {
		return exitOK
	}
	cleanRepo := gwclient.SanitizeDisplayText(repo)
	var line string
	switch event {
	case githubapi.PRReviewEventApprove:
		line = fmt.Sprintf("%s Approved pull request %s#%d\n", ioState.cs.successIcon(), cleanRepo, num)
	case githubapi.PRReviewEventRequestChanges:
		line = fmt.Sprintf("%s Requested changes to pull request %s#%d\n", ioState.cs.red("+"), cleanRepo, num)
	default:
		line = fmt.Sprintf("%s Reviewed pull request %s#%d\n", ioState.cs.gray("-"), cleanRepo, num)
	}
	if _, err := io.WriteString(opts.stderr, line); err != nil {
		return exitGHError
	}
	return exitOK
}

func execGHPRMerge(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/pr/merge/merge.go#L95-L120
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}

	methods := 0
	method := ""
	if pf.merge {
		methods++
		method = "merge"
	}
	if pf.squash {
		methods++
		method = "squash"
	}
	if pf.rebase {
		methods++
		method = "rebase"
	}
	if methods != 1 {
		// gh prompts for a method, or without a terminal looks up whether
		// the base branch has a merge queue before it refuses.
		return refuseGH(pf.errOut, pf.cmd+" without --merge, --squash or --rebase", "pass one of them")
	}

	explicitSHA := pf.matchHead
	if explicitSHA != "" && !isValidHexSHA40(explicitSHA) {
		fmt.Fprintln(opts.stderr, "gw gh pr merge: --match-head-commit must be a 40-character hex commit SHA")
		return exitGHError
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	if explicitSHA != "" {
		var res githubapi.PRMergeResult
		return callGHGateway(ctx, opts, githubapi.PRMerge, githubapi.PRMergeInput{
			Repo:            repo,
			Number:          num,
			Method:          method,
			ExpectedHeadSHA: explicitSHA,
		}, &res)
	}

	// When --match-head-commit is omitted, fetch the PR's current headRefOid
	// immediately before merging on the same gateway session so GitHub's atomic
	// head check still guards against concurrent pushes after that read.
	viewPayload, err := gwclient.EncodeGitHubRequest(githubapi.ViewInput{
		Repo:            repo,
		Number:          num,
		IncludeComments: false,
	})
	if err != nil {
		fmt.Fprintf(opts.stderr, "gw gh: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitGHError
	}
	sess, err := openGHGatewaySession(ctx, opts)
	if err != nil {
		return reportGHError(opts.stderr, err)
	}
	defer sess.Close()

	var viewRes githubapi.PRViewResult
	if err := sess.CallGitHubRaw(ctx, githubapi.PRView, viewPayload, &viewRes); err != nil {
		return reportGHError(opts.stderr, err)
	}
	if !isValidHexSHA40(viewRes.HeadRefOID) {
		fmt.Fprintln(opts.stderr, "gw gh pr merge: could not determine pull request head commit SHA")
		return exitGHError
	}
	mergePayload, err := gwclient.EncodeGitHubRequest(githubapi.PRMergeInput{
		Repo:            repo,
		Number:          num,
		Method:          method,
		ExpectedHeadSHA: viewRes.HeadRefOID,
	})
	if err != nil {
		fmt.Fprintf(opts.stderr, "gw gh: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitGHError
	}
	var res githubapi.PRMergeResult
	if err := sess.CallGitHubRaw(ctx, githubapi.PRMerge, mergePayload, &res); err != nil {
		return reportGHError(opts.stderr, err)
	}
	return exitOK
}

func execGHIssueCreate(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/issue/create/create.go#L106, L121-L171
	hasTitle := pf.changed("title")
	hasBody := pf.changed("body") || pf.bodyFile != ""
	if !hasTitle || !hasBody {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass --title and --body or --body-file")
	}
	if !isValidGHTitle(pf.title) {
		fmt.Fprintln(opts.stderr, "gw gh: --title must be non-empty, at most 1024 bytes, and free of control characters")
		return exitGHError
	}

	labels := pf.labels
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

	body, _, bCode := readGHBodyInput(ctx, pf, opts)
	if bCode != exitOK {
		return bCode
	}

	var res githubapi.IssueMutationResult
	code := callGHGateway(ctx, opts, githubapi.IssueCreate, githubapi.IssueCreateInput{
		Repo:     repo,
		Title:    pf.title,
		Body:     &body,
		Labels:   labels,
		Projects: pf.projects,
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

// execGHIssueEdit is cli/cli v2.107.0 pkg/cmd/issue/edit for one issue
// and only --add-project and --remove-project.
func execGHIssueEdit(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}
	if !pf.changed("add-project") && !pf.changed("remove-project") {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass --add-project or --remove-project")
	}
	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}
	var res githubapi.IssueMutationResult
	code := callGHGateway(ctx, opts, githubapi.IssueEdit, githubapi.IssueEditInput{
		Repo:           repo,
		Number:         num,
		AddProjects:    pf.addProjects,
		RemoveProjects: pf.removeProjects,
	}, &res)
	if code != exitOK {
		return code
	}
	line := gwclient.SanitizeDisplayText(res.HTMLURL) + "\n"
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh issue edit", []byte(line), fmt.Sprintf("issue #%d edit was saved on GitHub", num)) {
		return exitGHError
	}
	return exitOK
}

func execGHIssueSetState(ctx context.Context, pf *ghCommandFlags, opts cliOptions, wantState string) int {
	num, ok := parseGHItemNumber(pf.positional)
	if !ok {
		return refuseGHItemSelector(pf.errOut, pf)
	}
	if strings.EqualFold(pf.reason, "duplicate") {
		return refuseGH(pf.errOut, "--reason duplicate on "+pf.cmd, `close with --reason completed or --reason "not planned"`)
	}

	// Match cli/cli v2.107.0 pkg/cmd/issue/close/close.go#L179-L189 verbatim:
	// `StringEnumFlag` accepts `completed` and `not planned` case-insensitively
	// while preserving the raw string, and `apiClose` maps only exact lowercase
	// `"not planned"` to `NOT_PLANNED` and all other non-empty values (including
	// `"Not Planned"` / `"NOT PLANNED"`) to `COMPLETED`.
	var apiReason string
	if wantState == "closed" {
		switch pf.reason {
		case "":
		case "not planned":
			apiReason = "not_planned"
		default:
			apiReason = "completed"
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

	ioState := detectGHIO(opts)
	cleanRepo := gwclient.SanitizeDisplayText(repo)
	cleanTitle := gwclient.SanitizeDisplayText(res.Title)
	var writeErr error
	if res.Outcome == githubapi.StateUnchanged {
		if wantState == "closed" {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Issue %s#%d (%s) is already closed\n", ioState.cs.warningIcon(), cleanRepo, num, cleanTitle)
		} else {
			_, writeErr = fmt.Fprintf(opts.stderr, "%s Issue %s#%d (%s) is already open\n", ioState.cs.warningIcon(), cleanRepo, num, cleanTitle)
		}
	} else if wantState == "closed" {
		_, writeErr = fmt.Fprintf(opts.stderr, "%s Closed issue %s#%d (%s)\n", ioState.cs.successIcon(), cleanRepo, num, cleanTitle)
	} else {
		_, writeErr = fmt.Fprintf(opts.stderr, "%s Reopened issue %s#%d (%s)\n", ioState.cs.successIcon(), cleanRepo, num, cleanTitle)
	}
	if writeErr != nil {
		return exitGHError
	}
	return exitOK
}

func execGHRunList(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/run/list/list.go#L55-L80, L119 (forwards `opts.Status`
	// verbatim without lowercasing).
	if code, refused := refuseGHViewerFilter(pf.errOut, pf.cmd, [2]string{"user", pf.user}); refused {
		return code
	}
	if pf.limit > githubpolicy.MaxListPageSize {
		return refuseGH(pf.errOut, "--limit above 100 on "+pf.cmd, "pass --limit 100 or less")
	}

	if err := githubpolicy.ValidateCIRunsFilters(githubapi.CIRunsInput{
		Branch:   pf.branch,
		Event:    pf.event,
		Status:   pf.status,
		Workflow: pf.workflow,
		Actor:    pf.user,
		Created:  pf.created,
		Commit:   pf.commit,
		Limit:    pf.limit,
	}); err != nil {
		return refuseGHFilter(pf.errOut, pf.cmd, err)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	var res githubapi.CIRunsResult
	code := callGHGateway(ctx, opts, githubapi.CIRuns, githubapi.CIRunsInput{
		Repo:     repo,
		Branch:   pf.branch,
		Event:    pf.event,
		Status:   pf.status,
		Workflow: pf.workflow,
		Actor:    pf.user,
		Created:  pf.created,
		Commit:   pf.commit,
		Limit:    pf.limit,
	}, &res)
	if code != exitOK {
		return code
	}

	if len(pf.resolvedJSON) > 0 {
		encoded, err := renderRunListJSON(res.Runs, pf.resolvedJSON)
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		return pf.export.write(opts, detectGHIO(opts), "gw gh run list", encoded, "")
	}

	ioState := detectGHIO(opts)
	if len(res.Runs) == 0 {
		if ioState.stdoutTTY {
			fmt.Fprintln(opts.stderr, "no runs found")
		}
		return exitOK
	}

	text := renderRunListOutput(res.Runs, ghNow(opts), ioState)
	if text != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run list", []byte(text), "") {
		return exitGHError
	}
	return exitOK
}

// ghLogStopMessage is the error gh 2.107.0 `run view --log` fails with
// after printing the logs before it.
func ghLogStopMessage(stop *githubapi.CILogStop) string {
	switch stop.Reason {
	case githubapi.CILogStopInvalidUTF8:
		return ghtext.ErrInvalidUTF8.Error()
	case githubapi.CILogStopShortSource:
		return ghtext.ErrShortSource.Error()
	case githubapi.CILogStopLogNotFound:
		// cli/cli v2.107.0 pkg/cmd/run/view/logs.go apiLogFetcher.GetLog
		return fmt.Sprintf("log not found: %d", stop.JobID)
	default:
		return "gw gh: the gateway could not read the rest of the log"
	}
}

func execGHRunView(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/run/view/view.go#L142, L175-L200
	if pf.attempt > math.MaxInt32 {
		return refuseGH(pf.errOut, "--attempt above 2147483647 on "+pf.cmd, "pass the attempt number")
	}

	hasJob := pf.job != ""
	if len(pf.positional) == 0 && !hasJob {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass the run ID or --job")
	}
	if pf.log && pf.logFailed {
		fmt.Fprintln(opts.stderr, "specify only one of --log or --log-failed")
		return exitGHError
	}

	var runID, jobID int64
	if hasJob {
		id, ok := parsePositiveInt64ID(pf.job)
		if !ok {
			return refuseGH(pf.errOut, fmt.Sprintf("the job ID %q on %s", pf.job, pf.cmd), "pass the job's numeric ID (gw gh run view RUN_ID --json jobs lists them)")
		}
		jobID = id
	} else {
		id, ok := parsePositiveInt64ID(pf.positional[0])
		if !ok {
			return refuseGHRunID(pf.errOut, pf)
		}
		runID = id
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	ioState := detectGHIO(opts)
	attempt := int(pf.attempt)
	if hasJob && len(pf.positional) > 0 && pf.positional[0] != "" && ioState.canPrompt {
		fmt.Fprintf(opts.stderr, "%s both run and job IDs specified; ignoring run ID\n", ioState.cs.warningIcon())
	}

	jsonFields := pf.resolvedJSON
	if len(jsonFields) > 0 {
		var res githubapi.CIRunViewResult
		code := callGHGateway(ctx, opts, githubapi.CIRunView, githubapi.CIRunViewInput{
			Repo:         repo,
			RunID:        runID,
			JobID:        jobID,
			Attempt:      attempt,
			MetadataOnly: !slices.Contains(jsonFields, "jobs"),
		}, &res)
		if code != exitOK {
			return code
		}
		encoded, err := renderRunViewJSON(&res, jsonFields)
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		return pf.export.write(opts, detectGHIO(opts), "gw gh run view", encoded, "")
	}

	if pf.log || pf.logFailed {
		var res githubapi.CILogResult
		err := callGHGatewayErr(ctx, opts, githubapi.CILog, githubapi.CILogInput{
			Repo:       repo,
			RunID:      runID,
			JobID:      jobID,
			Attempt:    attempt,
			FailedOnly: pf.logFailed,
			StepLogs:   true,
		}, &res)
		if err != nil {
			var apiErr *gwclient.RemoteAPIError
			if errors.As(err, &apiErr) {
				if apiErr.Code == "too_many_job_logs" {
					// cli/cli v2.107.0 pkg/cmd/run/view/view.go#L349-L354
					fmt.Fprintln(opts.stderr, "too many API requests needed to fetch logs; try narrowing down to a specific job with the `--job` option")
					return exitGHError
				}
				if apiErr.Code == "job_in_progress" && jobID > 0 {
					fmt.Fprintf(opts.stderr, "job %d is still in progress; logs will be available when it is complete\n", jobID)
					return exitGHError
				}
				if apiErr.Code == "run_in_progress" {
					msgRunID := runID
					if msgRunID == 0 && jobID > 0 {
						var meta githubapi.CIRunViewResult
						if callGHGatewayErr(ctx, opts, githubapi.CIRunView, githubapi.CIRunViewInput{
							Repo:         repo,
							JobID:        jobID,
							MetadataOnly: true,
						}, &meta) == nil {
							msgRunID = meta.Run.ID
						}
					}
					if msgRunID > 0 {
						fmt.Fprintf(opts.stderr, "run %d is still in progress; logs will be available when it is complete\n", msgRunID)
						return exitGHError
					}
				}
			}
			return reportGHError(opts.stderr, err)
		}

		// The gateway formats the lines exactly as gh 2.107.0 prints them
		// (pkg/cmd/run/view/view.go copyLogWithLinePrefix): each log read
		// through go-gh's ASCII sanitizer, up to an invalid UTF-8 byte, and
		// job and step names as gh's sanitizing API transport reads them,
		// which leaves backspace and form feed alone.
		cleaned := res.Excerpt
		if cleaned != "" && !strings.HasSuffix(cleaned, "\n") {
			cleaned += "\n"
		}
		if cleaned != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run view", []byte(cleaned), "") {
			return exitGHError
		}
		if res.Truncated {
			fmt.Fprintln(opts.stderr, "gw gh: log output truncated to 256 KiB gateway limit")
		}
		if res.Stop != nil {
			if res.Stop.Reason == githubapi.CILogStopGatewayError {
				return reportGHError(opts.stderr, &gwclient.RemoteAPIError{Status: res.Stop.Status, Code: res.Stop.Code})
			}
			fmt.Fprintln(opts.stderr, ghLogStopMessage(res.Stop))
			return exitGHError
		}
		return exitOK
	}

	var res githubapi.CIRunViewResult
	if code := callGHGateway(ctx, opts, githubapi.CIRunView, githubapi.CIRunViewInput{
		Repo:           repo,
		RunID:          runID,
		JobID:          jobID,
		Attempt:        attempt,
		IncludeDetails: true,
	}, &res); code != exitOK {
		return code
	}

	out, failed := renderRunViewSummary(&res, repo, attempt, jobID > 0, pf.verbose, ghNow(opts), ioState.cs)
	if out != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run view", []byte(out), "") {
		return exitGHError
	}
	if pf.exitStatus && failed {
		return exitGHError
	}
	return exitOK
}

func execGHRunRerun(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/run/rerun/rerun.go#L60-L82
	if len(pf.positional) != 1 {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass the run ID")
	}
	runID, ok := parsePositiveInt64ID(pf.positional[0])
	if !ok {
		return refuseGHRunID(pf.errOut, pf)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	onlyFailed := pf.failed
	var res githubapi.CIRerunResult
	if code := callGHGateway(ctx, opts, githubapi.CIRerun, githubapi.CIRerunInput{
		Repo:       repo,
		RunID:      runID,
		FailedOnly: onlyFailed,
	}, &res); code != exitOK {
		return code
	}

	ioState := detectGHIO(opts)
	if ioState.stdoutTTY {
		onlyFailedMsg := ""
		if onlyFailed {
			onlyFailedMsg = "(failed jobs) "
		}
		line := fmt.Sprintf("%s Requested rerun %sof run %s\n",
			ioState.cs.successIcon(),
			onlyFailedMsg,
			ioState.cs.cyan(strconv.FormatInt(runID, 10)))
		if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run rerun", []byte(line), "rerun was requested on GitHub") {
			return exitGHError
		}
	}
	return exitOK
}

func execGHRunWatch(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/run/watch/watch.go#L82-L103, L176
	if len(pf.positional) != 1 {
		return refuseGHPrompt(pf.errOut, pf.cmd, "pass the run ID")
	}
	if pf.interval <= 0 {
		fmt.Fprintln(opts.stderr, "interval cannot be zero or negative")
		return exitGHError
	}
	if int64(pf.interval) > math.MaxInt64/int64(time.Second) {
		return refuseGH(pf.errOut, fmt.Sprintf("--interval above %d seconds on %s", math.MaxInt64/int64(time.Second), pf.cmd), "pass a shorter --interval")
	}

	runID, ok := parsePositiveInt64ID(pf.positional[0])
	if !ok {
		return refuseGHRunID(pf.errOut, pf)
	}

	repo, rCode := resolveGHRepoOrFail(ctx, pf, opts)
	if rCode != exitOK {
		return rCode
	}

	payload, err := gwclient.EncodeGitHubRequest(githubapi.CIRunViewInput{
		Repo:             repo,
		RunID:            runID,
		IncludeDetails:   true,
		ExcludeArtifacts: true,
	})
	if err != nil {
		fmt.Fprintf(opts.stderr, "gw gh: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitGHError
	}

	sess, err := openGHGatewaySession(ctx, opts)
	if err != nil {
		return reportGHError(opts.stderr, err)
	}
	defer sess.Close()

	var res githubapi.CIRunViewResult
	if err := sess.CallGitHubRaw(ctx, githubapi.CIRunView, payload, &res); err != nil {
		return reportGHError(opts.stderr, err)
	}

	ioState := detectGHIO(opts)
	if strings.EqualFold(res.Run.Status, "completed") {
		wfName := gwclient.SanitizeDisplayText(res.Run.WorkflowName)
		conc := gwclient.SanitizeDisplayText(res.Run.Conclusion)
		line := fmt.Sprintf("Run %s (%s) has already completed with '%s'\n",
			ioState.cs.bold(wfName),
			ioState.cs.cyan(strconv.FormatInt(res.Run.ID, 10)),
			conc)
		if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run watch", []byte(line), "") {
			return exitGHError
		}
		if pf.exitStatus && res.Run.Conclusion != "success" {
			return exitGHError
		}
		return exitOK
	}

	intervalSec := pf.interval
	pollDuration := time.Duration(intervalSec) * time.Second
	altActive := false
	stopAlt := func() {
		if altActive {
			_, _ = io.WriteString(opts.stdout, "\x1b[?1049l")
			altActive = false
		}
	}
	if ioState.altScreen {
		if _, wErr := io.WriteString(opts.stdout, "\x1b[?1049h"); wErr != nil {
			fmt.Fprintf(opts.stderr, "gw gh run watch: write output: %s\n", gwclient.SanitizeDisplayText(wErr.Error()))
			return exitGHError
		}
		altActive = true
	}
	defer stopAlt()

	maxPolls := max(maxGHWatchPolls, 1)
	polls := 0
	for !strings.EqualFold(res.Run.Status, "completed") {
		var screen bytes.Buffer
		if altActive {
			screen.WriteString("\x1b[0;0H\x1b[J")
		}
		fmt.Fprintf(&screen, "%s\n\n", ioState.cs.bold(fmt.Sprintf("Refreshing run status every %d seconds. Press Ctrl+C to quit.", intervalSec)))
		screen.WriteString(renderRunWatchFrame(&res, repo, ghNow(opts), ioState.cs))
		if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run watch", screen.Bytes(), "") {
			stopAlt()
			return exitGHError
		}

		polls++
		if polls >= maxPolls {
			stopAlt()
			fmt.Fprintf(opts.stderr, "gw gh run watch: exceeded maximum %d status polls\n", maxPolls)
			return exitGHError
		}

		waitDur := max(pollDuration, time.Second)
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			stopAlt()
			fmt.Fprintln(opts.stderr, "gw gh: canceled")
			return exitGHCancel
		case <-timer.C:
		}

		res = githubapi.CIRunViewResult{}
		if err := sess.CallGitHubRaw(ctx, githubapi.CIRunView, payload, &res); err != nil {
			stopAlt()
			return reportGHError(opts.stderr, err)
		}
	}

	stopAlt()
	finalBuf := bytes.NewBufferString(renderRunWatchFrame(&res, repo, ghNow(opts), ioState.cs))
	if ioState.stdoutTTY {
		sym, symColor := ghRunSymbol(ioState.cs, res.Run.Status, res.Run.Conclusion)
		wfName := gwclient.SanitizeDisplayText(res.Run.WorkflowName)
		conc := gwclient.SanitizeDisplayText(res.Run.Conclusion)
		fmt.Fprintf(finalBuf, "\n%s Run %s (%s) completed with '%s'\n",
			symColor(sym),
			ioState.cs.bold(wfName),
			ioState.cs.cyan(strconv.FormatInt(res.Run.ID, 10)),
			conc)
	}
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh run watch", finalBuf.Bytes(), "") {
		return exitGHError
	}
	if pf.exitStatus && res.Run.Conclusion != "success" {
		return exitGHError
	}
	return exitOK
}

func execGHRepoView(ctx context.Context, pf *ghCommandFlags, opts cliOptions) int {
	// cli/cli v2.107.0 pkg/cmd/repo/view/view.go#L57, L82-L162
	jsonFields := pf.resolvedJSON
	if len(jsonFields) == 0 && pf.branch != "" {
		if err := githubpolicy.ValidateUTF8BranchName(pf.branch); err != nil {
			return refuseGHFilter(pf.errOut, pf.cmd, err)
		}
	}

	var repo string
	if len(pf.positional) == 1 {
		rawArg := pf.positional[0]
		// Bare `<repo>` without `OWNER/` requires resolving the viewer's
		// own login (probeGHTarget refused it).
		if rawArg == "" || !strings.Contains(rawArg, "/") {
			return refuseGH(pf.errOut, fmt.Sprintf("the repository %q without its owner on gh repo view", rawArg), "name it as OWNER/REPO")
		}
		var parsed string
		var err error
		if pf.target.probed {
			parsed, err = pf.target.repo, pf.target.err
		} else {
			parsed, err = gwclient.ResolveGitHubRepoSpec(rawArg, opts.getenv)
		}
		if err != nil {
			return reportGHUnsupported(pf.errOut, ghRepoSelectorUnsupported(rawArg, pf.cmd))
		}
		repo = parsed
	} else {
		noEnvOpts := opts
		noEnvOpts.getenv = withoutGHRepoEnv(opts.getenv)
		resolved, rCode := resolveGHRepoOrFail(ctx, pf, noEnvOpts)
		if rCode != exitOK {
			return rCode
		}
		repo = resolved
	}

	in := githubapi.RepoViewInput{
		Repo:          repo,
		IncludeReadme: len(jsonFields) == 0,
	}
	if len(jsonFields) == 0 {
		in.Branch = pf.branch
	}

	var res githubapi.RepoViewResult
	if code := callGHGateway(ctx, opts, githubapi.RepoView, in, &res); code != exitOK {
		return code
	}

	if len(jsonFields) > 0 {
		encoded, err := renderRepoViewJSON(&res, jsonFields)
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw gh: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitGHError
		}
		// pkg/cmd/repo/view/view.go: as pr view.
		opts.ghTheme.redetect()
		return pf.export.write(opts, detectGHIO(opts), "gw gh repo view", encoded, "")
	}

	ioState := detectGHIO(opts)
	out := renderRepoViewOutput(repo, &res, pf.branch, ioState)
	if out != "" && !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh repo view", []byte(out), "") {
		return exitGHError
	}
	return exitOK
}
