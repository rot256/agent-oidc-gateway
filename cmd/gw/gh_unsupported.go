package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/spf13/pflag"
)

// gw gh never hands an invocation to native gh: native gh has no
// credentials, so a hand-off only looks like the real thing. What gw gh
// cannot serve through the gateway fails with a ghUnsupportedError naming
// the form and the supported alternative.
//
// The exit status is 1 (exitGHError), the status gh 2.107.0 gives its own
// usage errors (cmdutil.FlagError, unknown commands and arguments); 2, 3
// and 4 keep their meanings (canceled, non-github.com host,
// authentication).

// ghUnsupportedError is an invocation gw gh cannot serve through the
// gateway.
type ghUnsupportedError struct {
	// What names the unsupported form, such as "gh api" or "--web on gh pr
	// view".
	What string
	// Instead is the supported alternative.
	Instead string
}

func (e *ghUnsupportedError) Error() string {
	return e.What + " is not supported through the gateway; " + e.Instead
}

// reportGHUnsupported prints err and returns gw gh's exit status for it.
func reportGHUnsupported(stderr io.Writer, err *ghUnsupportedError) int {
	fmt.Fprintf(stderr, "gw gh: %s\n", err)
	return exitGHError
}

// refuseGH reports what as unsupported, with instead as the alternative.
func refuseGH(stderr io.Writer, what, instead string) int {
	return reportGHUnsupported(stderr, &ghUnsupportedError{What: what, Instead: instead})
}

// ghListCommandsHint points at the commands gw gh serves.
const ghListCommandsHint = `"gw gh --help" lists the commands gw gh serves`

// refuseGHCommand refuses a gh command or subcommand gw gh does not serve.
func refuseGHCommand(stderr io.Writer, words ...string) int {
	return refuseGH(stderr, "gh "+strings.Join(words, " "), ghListCommandsHint)
}

// refuseGHPrompt refuses an invocation on which gh would prompt for input.
func refuseGHPrompt(stderr io.Writer, cmd, instead string) int {
	return refuseGH(stderr, "prompting for input on "+cmd, instead)
}

// ghCommandHelpHint points at a command's gw gh help.
func ghCommandHelpHint(cmd string) string {
	return fmt.Sprintf("%q lists the flags gw gh serves", "gw "+cmd+" --help")
}

// ghFlagAlternative is the supported alternative for a gh flag gw gh does
// not serve on cmd.
func ghFlagAlternative(cmd, flag string) string {
	switch flag {
	case "web", "w":
		if ghCommandTakesJSON(cmd) {
			return "print the URL with --json url"
		}
	case "editor", "e":
		return "pass the text with --body or --body-file"
	case "fill", "fill-first", "fill-verbose", "f":
		return "pass --title and --body"
	}
	return ghCommandHelpHint(cmd)
}

func ghCommandTakesJSON(cmd string) bool {
	group, sub, _ := strings.Cut(strings.TrimPrefix(cmd, "gh "), " ")
	return ghJSONAllowlist(group, sub) != nil
}

// reportGHFlagParseError reports an error pflag returned while parsing
// cmd's flags. A flag gw gh does not register is unsupported; any other
// error is gh's own flag error (the same pflag error, so the same message),
// printed without the usage gh adds after it, with exit status 1. A
// missing --json value is gh's JSONFlagError listing knownJSON.
func reportGHFlagParseError(stderr io.Writer, cmd string, err error, knownJSON []string) int {
	var notExist *pflag.NotExistError
	if errors.As(err, &notExist) {
		name := notExist.GetSpecifiedName()
		flag := "--" + name
		if short := notExist.GetSpecifiedShortnames(); short != "" {
			name = short[:1]
			flag = "-" + name
		}
		return refuseGH(stderr, fmt.Sprintf("the flag %s on %s", flag, cmd), ghFlagAlternative(cmd, name))
	}
	var required *pflag.ValueRequiredError
	if errors.As(err, &required) && required.GetFlag() != nil && required.GetFlag().Name == "json" && knownJSON != nil {
		// cli/cli v2.107.0 pkg/cmdutil/json_flags.go setupJsonFlags.
		fmt.Fprintf(stderr, "Specify one or more comma-separated fields for `--json`:\n  %s\n", strings.Join(knownJSON, "\n  "))
		return exitGHError
	}
	fmt.Fprintln(stderr, err)
	return exitGHError
}

// ghArgsRule is the positional argument validator (cobra Args) of a gh
// 2.107.0 command.
type ghArgsRule struct {
	kind ghArgsKind
	n    int
	// msg is cmdutil.ExactArgs' message for too few arguments.
	msg string
}

type ghArgsKind int

const (
	ghArgsMaxN            ghArgsKind = iota // cobra.MaximumNArgs(n)
	ghArgsExactN                            // cobra.ExactArgs(n)
	ghArgsMinN                              // cobra.MinimumNArgs(n)
	ghArgsNoArgs                            // cobra.NoArgs
	ghArgsNoQuoteReminder                   // cmdutil.NoArgsQuoteReminder
	ghArgsExactMsg                          // cmdutil.ExactArgs(n, msg)
)

// ghArgsRuleFor is the Args validator of each gateway-routed command in
// cli/cli v2.107.0 pkg/cmd.
func ghArgsRuleFor(fullCmd string) ghArgsRule {
	switch fullCmd {
	case "pr create", "pr list", "issue create", "issue list":
		return ghArgsRule{kind: ghArgsNoQuoteReminder}
	case "run list":
		return ghArgsRule{kind: ghArgsNoArgs}
	case "pr close":
		return ghArgsRule{kind: ghArgsExactMsg, n: 1, msg: "cannot close pull request: number, url, or branch required"}
	case "pr reopen", "issue view", "issue comment", "issue close", "issue reopen":
		return ghArgsRule{kind: ghArgsExactN, n: 1}
	case "issue edit":
		return ghArgsRule{kind: ghArgsMinN, n: 1}
	default:
		return ghArgsRule{kind: ghArgsMaxN, n: 1}
	}
}

// check returns gh's error for args, or "" when gh accepts them. fs holds
// the parsed flags (cmdutil.NoArgsQuoteReminder looks at the set ones).
func (r ghArgsRule) check(fullCmd string, args []string, fs *pflag.FlagSet) string {
	switch r.kind {
	case ghArgsMaxN:
		if len(args) > r.n {
			return fmt.Sprintf("accepts at most %d arg(s), received %d", r.n, len(args))
		}
	case ghArgsExactN:
		if len(args) != r.n {
			return fmt.Sprintf("accepts %d arg(s), received %d", r.n, len(args))
		}
	case ghArgsMinN:
		if len(args) < r.n {
			return fmt.Sprintf("requires at least %d arg(s), only received %d", r.n, len(args))
		}
	case ghArgsNoArgs:
		if len(args) > 0 {
			return fmt.Sprintf("unknown command %q for %q", args[0], "gh "+fullCmd)
		}
	case ghArgsNoQuoteReminder:
		if len(args) == 0 {
			return ""
		}
		msg := fmt.Sprintf("unknown argument %q", args[0])
		if len(args) > 1 {
			msg = fmt.Sprintf("unknown arguments %q", args)
		}
		hasValueFlag := false
		fs.Visit(func(f *pflag.Flag) {
			if f.Value.Type() != "bool" {
				hasValueFlag = true
			}
		})
		if hasValueFlag {
			msg += "; please quote all values that have spaces"
		}
		return msg
	case ghArgsExactMsg:
		if len(args) > r.n {
			return "too many arguments"
		}
		if len(args) < r.n {
			return r.msg
		}
	}
	return ""
}

// refuseGHItemSelector refuses a pull request or issue selected other than
// by its number: by the current branch (no argument), a branch name or a
// URL.
func refuseGHItemSelector(stderr io.Writer, pf *ghCommandFlags) int {
	item := "pull request"
	if strings.HasPrefix(pf.cmd, "gh issue ") {
		item = "issue"
	}
	instead := fmt.Sprintf("pass the %s number", item)
	if len(pf.positional) == 0 {
		return refuseGH(stderr, fmt.Sprintf("%s without a %s number (the current branch's %s)", pf.cmd, item, item), instead)
	}
	return refuseGH(stderr, fmt.Sprintf("the selector %q on %s", pf.positional[0], pf.cmd), instead)
}

// refuseGHRunID refuses a run selector that is not a positive run ID.
func refuseGHRunID(stderr io.Writer, pf *ghCommandFlags) int {
	return refuseGH(stderr, fmt.Sprintf("the run ID %q on %s", pf.positional[0], pf.cmd), "pass the run's numeric ID (gw gh run list shows them)")
}

// ghRepoSelectorUnsupported is the refusal of a repository selector gw gh
// does not resolve: outside gh 2.107.0's exact github.com syntax.
func ghRepoSelectorUnsupported(sel, cmd string) *ghUnsupportedError {
	return &ghUnsupportedError{
		What:    fmt.Sprintf("the repository selector %q on %s", sel, cmd),
		Instead: "name the repository as OWNER/REPO or https://github.com/OWNER/REPO",
	}
}

// refuseGHFilter refuses a list filter the gateway's validation rejects.
func refuseGHFilter(stderr io.Writer, cmd string, err error) int {
	var refErr *githubpolicy.RefNameError
	if errors.As(err, &refErr) {
		return refuseGH(stderr, fmt.Sprintf("the branch name %q on %s", refErr.Value, cmd), "pass a valid git branch name")
	}
	var filterErr *githubpolicy.FilterError
	if !errors.As(err, &filterErr) {
		return refuseGH(stderr, "this filter on "+cmd, ghCommandHelpHint(cmd))
	}
	switch filterErr.Reason {
	case githubpolicy.FilterReasonStateOrLimit, githubpolicy.FilterReasonRunLimit:
		return refuseGH(stderr, "--limit above 100 on "+cmd, "pass --limit 100 or less")
	case githubpolicy.FilterReasonMilestone:
		return refuseGH(stderr, "a milestone number that is not a positive 32-bit number on "+cmd, "pass the milestone's number or title")
	case githubpolicy.FilterReasonSearchKeywords:
		return refuseGH(stderr, "search qualifiers, quotes, parentheses, control characters or @me in --search on "+cmd, "pass plain keywords to --search and use the filter flags")
	case githubpolicy.FilterReasonBooleanOperator:
		return refuseGH(stderr, "AND, OR and NOT in --search on "+cmd, "pass plain keywords to --search")
	case githubpolicy.FilterReasonViewerRelative:
		return refuseGH(stderr, "@me in a filter on "+cmd, "name the login")
	case githubpolicy.FilterReasonWorkflowSelector:
		return refuseGH(stderr, "this --workflow value on "+cmd, "pass the workflow's name, positive ID or file name")
	case githubpolicy.FilterReasonSearchOrLabels:
		return refuseGH(stderr, "more than 100 labels on "+cmd, "pass at most 100 --label values")
	default:
		// FilterReasonSearchFilter, LabelFilter, BranchSearch,
		// RunFilterValue.
		return refuseGH(stderr, "a filter value that is blank, longer than 256 bytes, or has quotes, backslashes or control characters on "+cmd, "pass a plain value")
	}
}

// refuseGHViewerFilter refuses @me in a login filter (the gateway
// account's own login, which grants do not name); flags pairs flag names
// with their values.
func refuseGHViewerFilter(stderr io.Writer, cmd string, flags ...[2]string) (int, bool) {
	for _, f := range flags {
		if githubpolicy.IsViewerRelative(f[1]) {
			return refuseGH(stderr, fmt.Sprintf("@me in --%s on %s", f[0], cmd), "name the login"), true
		}
	}
	return 0, false
}
