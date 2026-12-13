package main

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	ghtext "github.com/cli/go-gh/v2/pkg/text"
)

// gh 2.107.0 follows the message of a flag error (cmdutil.FlagError) with a
// blank line and the command's usage, or with the command's full help when
// it detects an agent driving it (internal/ghcmd printError). The project
// subcommands mirror both: the usage line, Long and Example texts below are
// cli/cli v2.107.0 pkg/cmd/project/<sub>'s, and the flag list is pflag's
// FlagUsages over the flags newGHProjectFlagSet registers with gh's usage
// texts, as cobra lists them.

type ghProjectHelpText struct {
	useLine, long, example string
}

// ghProjectFlagErr is a refusal gh raises as a cmdutil.FlagError.
type ghProjectFlagErr struct{ msg string }

func (e *ghProjectFlagErr) Error() string { return e.msg }

// printGHProjectError is cli/cli v2.107.0 internal/ghcmd printError for a
// project subcommand: the message, then for a flag error a blank line and
// the usage, or the full help when an agent is detected.
func printGHProjectError(opts cliOptions, cs ghColorScheme, sub string, pf *ghProjectFlags, err error) {
	w := opts.stderr
	fmt.Fprintln(w, err)
	if _, ok := err.(*ghProjectFlagErr); !ok {
		return
	}
	if !strings.HasSuffix(err.Error(), "\n") {
		fmt.Fprintln(w)
	}
	if ghAgentDetected(opts.getenv) {
		writeGHProjectFullHelp(w, cs, sub, pf)
		return
	}
	writeGHProjectUsage(w, sub, pf)
	fmt.Fprintln(w)
}

// ghProjectLocalFlagUsages is cobra's LocalFlags().FlagUsages().
func ghProjectLocalFlagUsages(pf *ghProjectFlags) string {
	return pf.fs.FlagUsages()
}

// writeGHProjectUsage is cli/cli v2.107.0 pkg/cmd/root/help.go
// rootUsageFunc.
func writeGHProjectUsage(w io.Writer, sub string, pf *ghProjectFlags) {
	fmt.Fprintf(w, "Usage:  %s", ghProjectGHHelpText[sub].useLine)
	if flagUsages := ghProjectLocalFlagUsages(pf); flagUsages != "" {
		fmt.Fprintln(w, "\n\nFlags:")
		fmt.Fprint(w, ghtext.Indent(ghHelpDedent(flagUsages), "  "))
	}
}

// writeGHProjectFullHelp is cli/cli v2.107.0 pkg/cmd/root/help.go
// WriteHelp for a project subcommand.
func writeGHProjectFullHelp(w io.Writer, cs ghColorScheme, sub string, pf *ghProjectFlags) {
	h := ghProjectGHHelpText[sub]
	type entry struct{ title, body string }
	long := strings.TrimRight(h.long, "\n") + "\n\nFor more information about output formatting flags, see `gh help formatting`."
	entries := []entry{{"", long}, {"USAGE", h.useLine}}
	if sub == "list" {
		entries = append(entries, entry{"ALIASES", "gh project ls\n"})
	}
	if flagUsages := ghProjectLocalFlagUsages(pf); flagUsages != "" {
		entries = append(entries, entry{"FLAGS", ghHelpDedent(flagUsages)})
	}
	entries = append(entries,
		entry{"INHERITED FLAGS", "--help[=true|false]   Show help for command\n"},
		entry{"EXAMPLES", h.example},
		entry{"LEARN MORE", "Use `gh <command> <subcommand> --help` for more information about a command.\n" +
			"Read the manual at https://cli.github.com/manual\n" +
			"Learn about exit codes using `gh help exit-codes`\n" +
			"Learn about accessibility experiences using `gh help accessibility`\n"})
	for _, e := range entries {
		if e.title != "" {
			fmt.Fprintln(w, cs.bold(e.title))
			fmt.Fprintln(w, ghtext.Indent(strings.Trim(e.body, "\r\n"), "  "))
		} else {
			fmt.Fprintln(w, e.body)
		}
		fmt.Fprintln(w)
	}
}

// ghHelpDedent is cli/cli v2.107.0 pkg/cmd/root/help.go dedent.
func ghHelpDedent(s string) string {
	lines := strings.Split(s, "\n")
	minIndent := -1
	for _, l := range lines {
		if len(l) == 0 {
			continue
		}
		indent := len(l) - len(strings.TrimLeft(l, " "))
		if minIndent == -1 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent <= 0 {
		return s
	}
	var buf strings.Builder
	for _, l := range lines {
		fmt.Fprintln(&buf, strings.TrimPrefix(l, strings.Repeat(" ", minIndent)))
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

var ghValidAgentName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// ghAgentDetected reports whether cli/cli v2.107.0 internal/agents Detect
// names an agent from the environment.
func ghAgentDetected(getenv func(string) string) bool {
	if getenv == nil {
		return false
	}
	set := func(key string) bool { return getenv(key) != "" }
	if v := getenv("AI_AGENT"); v != "" && ghValidAgentName.MatchString(v) {
		return true
	}
	path := getenv("PATH")
	return getenv("AGENT") == "amp" ||
		set("CODEX_SANDBOX") || set("CODEX_CI") || set("CODEX_THREAD_ID") ||
		set("GEMINI_CLI") || set("COPILOT_CLI") || set("OPENCODE") ||
		set("ANTIGRAVITY_AGENT") || set("AUGMENT_AGENT") || set("REPL_ID") ||
		set("CLAUDE_CODE_IS_COWORK") || set("CLAUDECODE") || set("CLAUDE_CODE") ||
		set("CURSOR_TRACE_ID") || set("CURSOR_AGENT") || getenv("CURSOR_EXTENSION_HOST_ROLE") == "agent-exec" ||
		getenv("TERM_PROGRAM") == "kiro" ||
		strings.Contains(path, "/.pi/agent") || strings.Contains(path, `\.pi\agent`) ||
		set("GOOSE_PROVIDER")
}

// ghProjectGHHelpText is gh 2.107.0's help text for the gateway-routed project
// subcommands: Long, Example and the usage line of cli/cli v2.107.0
// pkg/cmd/project/<sub>, as `gh project <sub> --help` prints them.

var ghProjectGHHelpText = map[string]ghProjectHelpText{
	"list": {
		useLine: "gh project list [flags]",
		long:    `List the projects for an owner`,
		example: `# List the current user's projects
$ gh project list

# List the projects for org github including closed projects
$ gh project list --owner github --closed`,
	},
	"view": {
		useLine: "gh project view [<number>] [flags]",
		long:    `View a project`,
		example: `# View the current user's project "1"
$ gh project view 1

# Open user monalisa's project "1" in the browser
$ gh project view 1 --owner monalisa --web`,
	},
	"field-list": {
		useLine: "gh project field-list [<number>] [flags]",
		long:    `List the fields in a project`,
		example: `# List fields in the current user's project "1"
$ gh project field-list 1 --owner "@me"`,
	},
	"item-list": {
		useLine: "gh project item-list [<number>] [flags]",
		long: `List the items in a project.

If supported by the API host, the --query option can be used to perform
advanced search. For the full syntax, see:
https://docs.github.com/en/issues/planning-and-tracking-with-projects/customizing-views-in-your-project/filtering-projects`,
		example: `# List the items in the current users's project "1"
$ gh project item-list 1 --owner "@me"

# List items assigned to a specific user
$ gh project item-list 1 --owner "@me" --query "assignee:monalisa"

# List open issues assigned to yourself
$ gh project item-list 1 --owner "@me" --query "assignee:@me is:issue is:open"

# List items with the "bug" label that are not done
$ gh project item-list 1 --owner "@me" --query "label:bug -status:Done"

# Show the "Status" and "Priority" field values as extra columns
$ gh project item-list 1 --owner "@me" --field "Status" --field "Priority"`,
	},
	"item-add": {
		useLine: "gh project item-add [<number>] [flags]",
		long:    `Add a pull request or an issue to a project`,
		example: `# Add an item to monalisa's project "1"
$ gh project item-add 1 --owner monalisa --url https://github.com/monalisa/myproject/issues/23`,
	},
	"item-create": {
		useLine: "gh project item-create [<number>] [flags]",
		long:    `Create a draft issue item in a project`,
		example: `# Create a draft issue in the current user's project "1"
$ gh project item-create 1 --owner "@me" --title "new item" --body "new item body"`,
	},
	"item-edit": {
		useLine: "gh project item-edit [<number>] [flags]",
		long: `Edit a draft issue or a project item.

The usual way to select the item and field is by name: pass the project
` + "`" + `number` + "`" + ` plus ` + "`" + `--owner` + "`" + `, point at the item with its issue or pull
request ` + "`" + `--url` + "`" + `, and name the field with ` + "`" + `--field` + "`" + `. For single-select
fields, ` + "`" + `--value` + "`" + ` is the option name.

For scripts and machine use, you can also pass GraphQL node IDs directly with
` + "`" + `--id` + "`" + `, ` + "`" + `--field-id` + "`" + ` and ` + "`" + `--project-id` + "`" + ` (and, for single-select
fields, ` + "`" + `--single-select-option-id` + "`" + `).

Note that ` + "`" + `--url` + "`" + ` is the issue or pull request URL, not a project URL, so its
owner may differ from the project's; ` + "`" + `--owner` + "`" + ` selects the project.

For non-draft issues, only a single field value can be updated per invocation.

Remove a project item field value with ` + "`" + `--clear` + "`" + `.`,
		example: `# Set the "Status" field to "In Progress" for an issue on monalisa's project 1
$ gh project item-edit 1 --owner monalisa --url https://github.com/monalisa/myproject/issues/23 --field "Status" --value "In Progress"

# Edit an item's text field value by node ID (machine / scripted use)
$ gh project item-edit --id <item-id> --field-id <field-id> --project-id <project-id> --text "new text"

# Clear an item's field value by node ID
$ gh project item-edit --id <item-id> --field-id <field-id> --project-id <project-id> --clear`,
	},
	"item-archive": {
		useLine: "gh project item-archive [<number>] [flags]",
		long:    `Archive an item in a project`,
		example: `# Archive an item in the current user's project "1"
$ gh project item-archive 1 --owner "@me" --id <item-ID>`,
	},
	"item-delete": {
		useLine: "gh project item-delete [<number>] [flags]",
		long:    `Delete an item from a project by ID`,
		example: `# Delete an item in the current user's project "1"
$ gh project item-delete 1 --owner "@me" --id <item-id>`,
	},
	"edit": {
		useLine: "gh project edit [<number>] [flags]",
		long:    `Edit a project`,
		example: `# Edit the title of monalisa's project "1"
$ gh project edit 1 --owner monalisa --title "New title"`,
	},
	"close": {
		useLine: "gh project close [<number>] [flags]",
		long:    `Close a project`,
		example: `# Close project "1" owned by monalisa
$ gh project close 1 --owner monalisa

# Reopen closed project "1" owned by github
$ gh project close 1 --owner github --undo`,
	},
}
