package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// gh 2.107.0 checks most flag combinations in a command's PreRunE or RunE,
// after its root PersistentPreRunE has required credentials
// (internal/ghcmd, pkg/cmd/root/root.go). Native gh without credentials
// therefore answers a misused command with "To get started with GitHub
// CLI, please run: gh auth login" (exit 4) instead of the usage error, and
// an agent using bx gh usually has no gh credentials of its own. So bx gh
// refuses these combinations itself, before handing anything to native gh
// or contacting Bxtion, with gh's message and exit status 1.
//
// gh follows the message of a flag error (cmdutil.FlagError) with a blank
// line and the command's usage, or its full help when it detects an
// agent from the environment (internal/agents). bx gh prints only the
// message here: the trailer depends on gh's agent detection and help text,
// which bx gh mirrors only for the project subcommands
// (gh_project_ghhelp.go). An unknown --json field (cmdutil.JSONFlagError) has
// no trailer, so that refusal is gh's output byte for byte.
//
// Errors gh raises while parsing flags or checking the argument count
// (cobra) come before the credential check, so native gh prints those
// itself; checkGHUsage leaves them alone. It also leaves alone what depends
// on gh's configuration file (prompt, prefer_editor_prompt), which bx gh
// does not read.

// ghUsageArgs is the positional argument count a command's cobra Args
// validator accepts in gh 2.107.0.
type ghUsageArgs int

const (
	ghArgsNone       ghUsageArgs = iota // cobra.NoArgs, cmdutil.NoArgsQuoteReminder
	ghArgsAtMostOne                     // cobra.MaximumNArgs(1)
	ghArgsExactlyOne                    // cobra.ExactArgs(1), cmdutil.ExactArgs(1, ...)
)

func ghUsageArgsFor(fullCmd string) ghUsageArgs {
	switch fullCmd {
	case "pr create", "pr list", "issue list", "issue create", "run list":
		return ghArgsNone
	case "issue view", "issue comment", "issue close", "issue reopen", "pr close", "pr reopen":
		return ghArgsExactlyOne
	default:
		return ghArgsAtMostOne
	}
}

func (a ghUsageArgs) accepts(n int) bool {
	switch a {
	case ghArgsNone:
		return n == 0
	case ghArgsExactlyOne:
		return n == 1
	default:
		return n <= 1
	}
}

// ghBodyPeek is what gh would read as a review body, learned without
// consuming input that native gh may still need.
type ghBodyPeek int

const (
	ghBodyUnknown ghBodyPeek = iota // stdin, or a body file bx gh cannot stat as a regular file
	ghBodyEmpty
	ghBodyNonEmpty
)

func peekGHBody(pf *ghCommandFlags, opts cliOptions) ghBodyPeek {
	if pf.bodyFile == "" {
		if pf.body == "" {
			return ghBodyEmpty
		}
		return ghBodyNonEmpty
	}
	if pf.bodyFile == "-" {
		return ghBodyUnknown
	}
	path := pf.bodyFile
	if opts.cwd != "" && !filepath.IsAbs(path) {
		path = filepath.Join(opts.cwd, path)
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ghBodyUnknown
	}
	// Read rather than trust the size: some files (for example under /proc)
	// report size 0 but have content, and gh reads the file.
	f, err := os.Open(path)
	if err != nil {
		return ghBodyUnknown
	}
	defer f.Close()
	var one [1]byte
	n, err := f.Read(one[:])
	switch {
	case n > 0:
		return ghBodyNonEmpty
	case errors.Is(err, io.EOF):
		return ghBodyEmpty
	default:
		return ghBodyUnknown
	}
}

// bodyFileReadable reports whether gh would read --body-file without an
// error of its own (which gh prints before the checks that follow it).
func bodyFileReadable(pf *ghCommandFlags, opts cliOptions) bool {
	return pf.bodyFile == "" || pf.bodyFile == "-" || peekGHBody(pf, opts) != ghBodyUnknown
}

// checkGHUsage refuses, with gh 2.107.0's message, a Bxtion-routed command
// that gh would refuse in PreRunE or RunE before any request. It reports
// handled == false when gh would accept the flags or when bx gh cannot tell
// (gh may prompt, or must first read input), so routing continues as before.
func checkGHUsage(ctx context.Context, group, canonSub string, pf *ghCommandFlags, opts cliOptions, ioState ghIO) (code exitCode, handled bool) {
	fullCmd := group + " " + canonSub
	if !ghUsageArgsFor(fullCmd).accepts(len(pf.positional)) {
		return 0, false
	}
	refuse := func(msg string) (exitCode, bool) {
		fmt.Fprintln(opts.stderr, msg)
		return exitGHError, true
	}

	// cli/cli v2.107.0 pkg/cmdutil/json_flags.go setupJsonFlags: PreRunE
	// rejects the first unknown field, listing the fields sorted.
	if known := ghKnownJSONFields(group, canonSub); known != nil && pf.changed("json") {
		for _, f := range pf.jsonFields {
			if !slices.Contains(known, f) {
				return refuse(fmt.Sprintf("Unknown JSON field: %q\nAvailable fields:\n  %s", f, strings.Join(known, "\n  ")))
			}
		}
	}

	// gh prompts when stdin and stdout are terminals and prompting is not
	// disabled (iostreams.CanPrompt). GH_FORCE_TTY changes what gh counts
	// as a terminal, so bx gh decides nothing that depends on it then.
	noPrompt := !ioState.canPrompt && !opts.envPresent("GH_FORCE_TTY")
	repoNoArg := pf.repo != "" && len(pf.positional) == 0

	switch fullCmd {
	case "pr view", "issue view":
		// cli/cli v2.107.0 pkg/cmd/pr/view/view.go, pkg/cmd/issue/view/view.go RunE.
		if pf.comments && pf.changed("json") {
			return refuse("specify only one of --comments or --json")
		}
		if fullCmd == "pr view" && repoNoArg {
			return refuse("argument required when using the --repo flag")
		}
	case "pr checks":
		// cli/cli v2.107.0 pkg/cmd/pr/checks/checks.go RunE.
		if repoNoArg {
			return refuse("argument required when using the `--repo` flag")
		}
	case "pr diff":
		// cli/cli v2.107.0 pkg/cmd/pr/diff/diff.go RunE: the enum flag
		// accepts any case, the switch only lowercase.
		if repoNoArg {
			return refuse("argument required when using the `--repo` flag")
		}
		switch pf.color {
		case "always", "never", "auto":
		default:
			return refuse(fmt.Sprintf("unsupported color %q", pf.color))
		}
	case "pr ready":
		// cli/cli v2.107.0 pkg/cmd/pr/ready/ready.go RunE.
		if repoNoArg {
			return refuse("argument required when using the --repo flag")
		}
	case "pr merge":
		// cli/cli v2.107.0 pkg/cmd/pr/merge/merge.go RunE.
		if repoNoArg {
			return refuse("argument required when using the --repo flag")
		}
		if countTrue(pf.merge, pf.rebase, pf.squash) > 1 {
			return refuse("only one of --merge, --rebase, or --squash can be enabled")
		}
	case "pr list":
		// cli/cli v2.107.0 pkg/cmd/pr/list/list.go RunE.
		if pf.limit < 1 {
			return refuse(fmt.Sprintf("invalid value for --limit: %v", pf.limit))
		}
	case "issue list", "run list":
		// cli/cli v2.107.0 pkg/cmd/issue/list/list.go, pkg/cmd/run/list/list.go RunE.
		if pf.limit < 1 {
			return refuse(fmt.Sprintf("invalid limit: %v", pf.limit))
		}
	case "pr create", "issue create":
		// cli/cli v2.107.0 pkg/cmd/pr/create/create.go, pkg/cmd/issue/create/create.go
		// RunE: gh reads --body-file first.
		if !bodyFileReadable(pf, opts) {
			return 0, false
		}
		if noPrompt && (!pf.changed("title") || !(pf.changed("body") || pf.bodyFile != "")) {
			if fullCmd == "pr create" {
				return refuse("must provide `--title` and `--body` (or `--fill` or `fill-first` or `--fillverbose`) when not running interactively")
			}
			return refuse("must provide `--title` and `--body` when not running interactively")
		}
	case "pr edit":
		// cli/cli v2.107.0 pkg/cmd/pr/edit/edit.go RunE.
		if pf.changed("body") && pf.bodyFile != "" {
			return refuse("specify only one of `--body` or `--body-file`")
		}
		if !bodyFileReadable(pf, opts) {
			return 0, false
		}
		if noPrompt && !pf.changed("title") && !pf.changed("body") && pf.bodyFile == "" &&
			!pf.changed("add-project") && !pf.changed("remove-project") {
			return refuse("--title, --body, --reviewer, --assignee, --label, --project, or --milestone required when not running interactively")
		}
	case "issue edit":
		// cli/cli v2.107.0 pkg/cmd/issue/edit/edit.go RunE (cobra requires
		// an issue argument first).
		if len(pf.positional) > 0 && noPrompt && !pf.changed("add-project") && !pf.changed("remove-project") {
			return refuse("field to edit flag required when not running interactively")
		}
	case "pr comment", "issue comment":
		// cli/cli v2.107.0 pkg/cmd/pr/comment/comment.go PreRunE and
		// pkg/cmd/pr/shared/commentable.go CommentablePreRun.
		if fullCmd == "pr comment" && repoNoArg {
			return refuse("argument required when using the --repo flag")
		}
		inputs := countTrue(pf.changed("body"), pf.changed("body-file"))
		if inputs == 0 && noPrompt {
			return refuse("flags required when not running interactively")
		}
		if inputs > 1 {
			return refuse("specify only one of `--body`, `--body-file`, `--editor`, or `--web`")
		}
	case "pr review":
		return checkGHReviewUsage(ctx, pf, opts, noPrompt, repoNoArg)
	case "run view":
		// cli/cli v2.107.0 pkg/cmd/run/view/view.go RunE.
		if len(pf.positional) == 0 && pf.job == "" && noPrompt {
			return refuse("run or job ID required when not running interactively")
		}
		if pf.log && pf.logFailed {
			return refuse("specify only one of --log or --log-failed")
		}
	case "run rerun":
		// cli/cli v2.107.0 pkg/cmd/run/rerun/rerun.go RunE (bx gh routes no --job).
		if len(pf.positional) == 0 && noPrompt {
			return refuse("`<run-id>` or `--job` required when not running interactively")
		}
	case "run watch":
		// cli/cli v2.107.0 pkg/cmd/run/watch/watch.go RunE.
		if len(pf.positional) == 0 && noPrompt {
			return refuse("run ID required when not running interactively")
		}
	}
	return 0, false
}

// checkGHReviewUsage mirrors cli/cli v2.107.0 pkg/cmd/pr/review/review.go
// RunE, in its order.
func checkGHReviewUsage(ctx context.Context, pf *ghCommandFlags, opts cliOptions, noPrompt, repoNoArg bool) (exitCode, bool) {
	refuse := func(msg string) (exitCode, bool) {
		fmt.Fprintln(opts.stderr, msg)
		return exitGHError, true
	}
	if repoNoArg {
		return refuse("argument required when using the --repo flag")
	}
	if pf.changed("body") && pf.bodyFile != "" {
		return refuse("specify only one of `--body` or `--body-file`")
	}
	if !bodyFileReadable(pf, opts) {
		return 0, false
	}
	found := countTrue(pf.approve, pf.requestChanges, pf.reviewComment)
	if found > 1 {
		return refuse("need exactly one of --approve, --request-changes, or --comment")
	}
	body := peekGHBody(pf, opts)
	if found == 0 {
		if body == ghBodyUnknown {
			// Standard input: gh refuses either way when it cannot prompt,
			// so reading it here takes nothing native gh would need.
			if !noPrompt {
				return 0, false
			}
			text, _, bCode := readGHBodyInput(ctx, pf, opts)
			if bCode != exitOK {
				return bCode, true
			}
			body = ghBodyEmpty
			if text != "" {
				body = ghBodyNonEmpty
			}
		}
		if body == ghBodyNonEmpty {
			return refuse("--body unsupported without --approve, --request-changes, or --comment")
		}
		if noPrompt {
			return refuse("--approve, --request-changes, or --comment required when not running interactively")
		}
		return 0, false
	}
	if body == ghBodyEmpty {
		if msg := ghBlankReviewMessage(pf); msg != "" {
			return refuse(msg)
		}
	}
	return 0, false
}

// ghBlankReviewMessage is gh's refusal of an empty body for the selected
// review type, or "" for an approval (which may be empty).
func ghBlankReviewMessage(pf *ghCommandFlags) string {
	switch {
	case pf.requestChanges:
		return "body cannot be blank for request-changes review"
	case pf.reviewComment:
		return "body cannot be blank for comment review"
	default:
		return ""
	}
}

func countTrue(bs ...bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}
