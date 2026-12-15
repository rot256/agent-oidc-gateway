package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	ghjq "github.com/cli/go-gh/v2/pkg/jq"
	ghmarkdown "github.com/cli/go-gh/v2/pkg/markdown"
	ghtemplate "github.com/cli/go-gh/v2/pkg/template"
	"github.com/spf13/pflag"
	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghtext"
	ghsvc "github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// bx gh project reimplements the GitHub Projects (v2) commands of gh
// 2.107.0 (cli/cli pkg/cmd/project) on Bxtion's project operations.
// Flags are parsed with gh's pflag definitions; output is gh's, byte for
// byte, for the table, Markdown (project view), --format json (colored on a
// color terminal), --jq and --template modes, and for gh's refusals.
//
// Not routed (native gh, which without gh credentials of its own refuses):
// create, delete, copy, link, unlink, mark-template, field-create and
// field-delete; --web; an owner of "@me" or none (Bxtion's own account,
// which grants do not name); interactive prompts; item-list --query (GitHub
// filters on item content the agent may not be allowed to read); limits
// above 1000; and environment overrides of gh's terminal output
// (hasGHTerminalOverrideEnv), as for every bx gh command.

// ghProjectRouted maps each Bxtion-routed project subcommand, aliases
// included, to its canonical name.
var ghProjectRouted = map[string]string{
	"list": "list", "ls": "list",
	"view": "view", "field-list": "field-list", "item-list": "item-list",
	"item-add": "item-add", "item-create": "item-create", "item-edit": "item-edit",
	"item-archive": "item-archive", "item-delete": "item-delete",
	"edit": "edit", "close": "close",
}

// ghProjectFlags holds the gh 2.107.0 flags of one project subcommand.
type ghProjectFlags struct {
	fs         *pflag.FlagSet
	help       bool
	owner      string
	closed     bool
	web        bool
	format     string
	jq         string
	template   string
	limit      int
	query      string
	fields     []string
	fieldIDs   []string
	url        string
	title      string
	body       string
	itemID     string
	undo       bool
	field      string
	value      string
	fieldID    string
	projectID  string
	text       string
	number     float64
	date       string
	optionID   string
	iteration  string
	clear      bool
	readme     string
	visibility string
	desc       string
	positional []string
}

func (pf *ghProjectFlags) changed(name string) bool { return pf.fs.Changed(name) }

// addGHFormatFlags is cli/cli v2.107.0 pkg/cmdutil/json_flags.go
// AddFormatFlags.
func addGHFormatFlags(fs *pflag.FlagSet, pf *ghProjectFlags) {
	ghProjectEnumFlag(fs, &pf.format, "format", []string{"json"}, "Output format")
	fs.StringVarP(&pf.jq, "jq", "q", "", "Filter JSON output using a jq `expression`")
	fs.StringVarP(&pf.template, "template", "t", "", "Format JSON output using a Go template; see \"gh help formatting\"")
}

// ghProjectEnumFlag is cli/cli v2.107.0 pkg/cmdutil/flags.go StringEnumFlag
// with its usage text.
func ghProjectEnumFlag(fs *pflag.FlagSet, p *string, name string, options []string, usage string) {
	ghStringEnumFlag(fs, p, name, "", "", options)
	fs.Lookup(name).Usage = fmt.Sprintf("%s: {%s}", usage, strings.Join(options, "|"))
}

// ghProjectOwnerUsage is the --owner usage of most project subcommands.
const ghProjectOwnerUsage = "Login of the owner. Use \"@me\" for the current user."

// newGHProjectFlagSet registers the flags of cli/cli v2.107.0
// pkg/cmd/project/<sub>, with gh's usage texts, which gh's usage and help
// list. --help is gh's root persistent flag, so it is hidden from the
// subcommand's own flags.
func newGHProjectFlagSet(sub string) *ghProjectFlags {
	fs := newSilentGHFlagSet("project " + sub)
	pf := &ghProjectFlags{fs: fs}
	fs.BoolVar(&pf.help, "help", false, "Show help for command")
	_ = fs.MarkHidden("help")
	switch sub {
	case "list":
		// pkg/cmd/project/list/list.go NewCmdList
		fs.StringVar(&pf.owner, "owner", "", "Login of the owner")
		fs.BoolVar(&pf.closed, "closed", false, "Include closed projects")
		fs.BoolVarP(&pf.web, "web", "w", false, "Open projects list in the browser")
		addGHFormatFlags(fs, pf)
		fs.IntVarP(&pf.limit, "limit", "L", 30, "Maximum number of projects to fetch")
	case "view":
		// pkg/cmd/project/view/view.go NewCmdView
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		fs.BoolVarP(&pf.web, "web", "w", false, "Open a project in the browser")
		addGHFormatFlags(fs, pf)
	case "field-list":
		// pkg/cmd/project/field-list/field_list.go NewCmdList
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		addGHFormatFlags(fs, pf)
		fs.IntVarP(&pf.limit, "limit", "L", 30, "Maximum number of fields to fetch")
	case "item-list":
		// pkg/cmd/project/item-list/item_list.go NewCmdList
		fs.StringVar(&pf.owner, "owner", "", "Login of the owner. Use \"@me\" for the current user")
		fs.StringVar(&pf.query, "query", "", `Filter items using the Projects filter syntax, e.g. "assignee:octocat -status:Done"`)
		fs.StringArrayVar(&pf.fields, "field", nil, "Name of a field to show as an extra column")
		fs.StringArrayVar(&pf.fieldIDs, "field-id", nil, "ID of a field to show as an extra column")
		addGHFormatFlags(fs, pf)
		fs.IntVarP(&pf.limit, "limit", "L", 30, "Maximum number of items to fetch")
	case "item-add":
		// pkg/cmd/project/item-add/item_add.go NewCmdAddItem
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		fs.StringVar(&pf.url, "url", "", "URL of the issue or pull request to add to the project")
		addGHFormatFlags(fs, pf)
	case "item-create":
		// pkg/cmd/project/item-create/item_create.go NewCmdCreateItem
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		fs.StringVar(&pf.title, "title", "", "Title for the draft issue")
		fs.StringVar(&pf.body, "body", "", "Body for the draft issue")
		addGHFormatFlags(fs, pf)
	case "item-edit":
		// pkg/cmd/project/item-edit/item_edit.go NewCmdEditItem
		fs.StringVar(&pf.itemID, "id", "", "ID of the item to edit")
		addGHFormatFlags(fs, pf)
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		fs.StringVar(&pf.url, "url", "", "URL of the issue or pull request whose project item to edit")
		fs.StringVar(&pf.field, "field", "", "Name of the field to update")
		fs.StringVar(&pf.value, "value", "", "Value to set on the field named by `--field`")
		fs.StringVar(&pf.title, "title", "", "Title of the draft issue item")
		fs.StringVar(&pf.body, "body", "", "Body of the draft issue item")
		fs.StringVar(&pf.fieldID, "field-id", "", "ID of the field to update")
		fs.StringVar(&pf.projectID, "project-id", "", "ID of the project to which the field belongs to")
		fs.StringVar(&pf.text, "text", "", "Text value for the field")
		fs.Float64Var(&pf.number, "number", 0, "Number value for the field")
		fs.StringVar(&pf.date, "date", "", "Date value for the field (YYYY-MM-DD)")
		fs.StringVar(&pf.optionID, "single-select-option-id", "", "ID of the single select option value to set on the field")
		fs.StringVar(&pf.iteration, "iteration-id", "", "ID of the iteration value to set on the field")
		fs.BoolVar(&pf.clear, "clear", false, "Remove field value")
	case "item-archive":
		// pkg/cmd/project/item-archive/item_archive.go NewCmdArchiveItem
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		fs.StringVar(&pf.itemID, "id", "", "ID of the item to archive")
		fs.BoolVar(&pf.undo, "undo", false, "Unarchive an item")
		addGHFormatFlags(fs, pf)
	case "item-delete":
		// pkg/cmd/project/item-delete/item_delete.go NewCmdDeleteItem
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		fs.StringVar(&pf.itemID, "id", "", "ID of the item to delete")
		addGHFormatFlags(fs, pf)
	case "edit":
		// pkg/cmd/project/edit/edit.go NewCmdEdit
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		ghProjectEnumFlag(fs, &pf.visibility, "visibility", []string{"PUBLIC", "PRIVATE"}, "Change project visibility")
		fs.StringVar(&pf.title, "title", "", "New title for the project")
		fs.StringVar(&pf.readme, "readme", "", "New readme for the project")
		fs.StringVarP(&pf.desc, "description", "d", "", "New description of the project")
		addGHFormatFlags(fs, pf)
	case "close":
		// pkg/cmd/project/close/close.go NewCmdClose
		fs.StringVar(&pf.owner, "owner", "", ghProjectOwnerUsage)
		fs.BoolVar(&pf.undo, "undo", false, "Reopen a closed project")
		addGHFormatFlags(fs, pf)
	}
	return pf
}

// ghRequiredProjectFlag is the flag cobra requires (MarkFlagRequired) for
// sub; cobra refuses its absence before gh's credential check, so native gh
// prints that error itself.
func ghRequiredProjectFlag(sub string) string {
	switch sub {
	case "item-add":
		return "url"
	case "item-create":
		return "title"
	case "item-archive", "item-delete":
		return "id"
	}
	return ""
}

// runGHProject routes `gh project <sub>`. args is the full gh argv,
// afterFirst the argv after "project".
func runGHProject(ctx context.Context, args, afterFirst []string, opts cliOptions, nonGHHost string) exitCode {
	groupFS := newSilentGHFlagSet("project")
	var groupHelp bool
	groupFS.BoolVar(&groupHelp, "help", false, "")
	groupCmds := stripGHFlags(afterFirst, groupFS)
	if len(groupCmds) == 0 {
		err := groupFS.Parse(afterFirst)
		if errors.Is(err, pflag.ErrHelp) || (err == nil && len(groupFS.Args()) == 0) {
			if opts.invokedAs == "gh" {
				return execNativeGH(args, opts)
			}
			return emitGHHelp(opts, func(w io.Writer) { printGHGroupHelp(w, "project") })
		}
		return execNativeGHOrRejectHost(args, opts, nonGHHost)
	}
	rawSub := groupCmds[0]
	sub, ok := ghProjectRouted[rawSub]
	if !ok {
		return execNativeGHOrRejectHost(args, opts, nonGHHost)
	}
	pf := newGHProjectFlagSet(sub)
	if err := pf.fs.Parse(ghArgsMinusFirstX(afterFirst, rawSub, groupFS)); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			if opts.invokedAs == "gh" {
				return execNativeGH(args, opts)
			}
			return emitGHHelp(opts, func(w io.Writer) { printGHSubcommandHelp(w, "project", sub) })
		}
		return execNativeGHOrRejectHost(args, opts, nonGHHost)
	}
	pf.positional = pf.fs.Args()
	if pf.help {
		if opts.invokedAs == "gh" {
			return execNativeGH(args, opts)
		}
		return emitGHHelp(opts, func(w io.Writer) { printGHSubcommandHelp(w, "project", sub) })
	}
	// gh's project client talks to GH_HOST (pkg/cmd/project/shared/client).
	if nonGHHost != "" {
		return reportUnsupportedGHHost(opts.stderr, &gwclient.NonGitHubHostError{Host: nonGHHost})
	}
	// cobra checks the argument count (MaximumNArgs(1); list has no Args
	// check and ignores its arguments) and required flags before gh's
	// credential check: native gh prints those errors.
	if len(pf.positional) > 1 && sub != "list" {
		return execNativeGH(args, opts)
	}
	if req := ghRequiredProjectFlag(sub); req != "" && !pf.changed(req) {
		return execNativeGH(args, opts)
	}

	ioState := detectGHIO(opts)
	routedOpts := opts
	if ioState.cs.enabled {
		if f, ok := opts.stdout.(fdProvider); ok {
			term := ""
			if opts.getenv != nil {
				term = opts.getenv("TERM")
			}
			probe := newGHThemeProbe(int(f.Fd()), term)
			routedOpts.ghTheme = probe
			routedOpts.stdout = ghThemeTriggerWriter{w: opts.stdout, probe: probe}
			routedOpts.stderr = ghThemeTriggerWriter{w: opts.stderr, probe: probe}
			ioState.cs.theme = probe
		}
	}
	// gh asks a color terminal for its theme at startup, before any
	// refusal: the probe runs on bx's first write.
	if code, handled := checkGHProjectUsage(sub, pf, routedOpts, ioState); handled {
		return code
	}
	if hasGHTerminalOverrideEnv(opts, ioState) || pf.web || pf.query != "" {
		return execNativeGH(args, opts)
	}
	p := &ghProjectRun{sub: sub, pf: pf, opts: routedOpts, io: ioState}
	var res ghResult
	switch sub {
	case "list":
		res = p.list(ctx)
	case "view":
		res = p.view(ctx)
	case "field-list":
		res = p.fieldList(ctx)
	case "item-list":
		res = p.itemList(ctx)
	case "item-add":
		res = p.itemAdd(ctx)
	case "item-create":
		res = p.itemCreate(ctx)
	case "item-edit":
		res = p.itemEdit(ctx)
	case "item-archive":
		res = p.itemArchive(ctx)
	case "item-delete":
		res = p.itemDelete(ctx)
	case "edit", "close":
		res = p.edit(ctx, sub == "close")
	}
	if res.fallback {
		return execNativeGH(args, opts)
	}
	return res.code
}

// checkGHProjectUsage refuses, with gh's message, what gh 2.107.0 refuses
// in PreRunE (cmdutil.AddFormatFlags) and in RunE before any request.
func checkGHProjectUsage(sub string, pf *ghProjectFlags, opts cliOptions, ioState ghIO) (exitCode, bool) {
	refuse := func(msg string) (exitCode, bool) {
		fmt.Fprintln(opts.stderr, msg)
		return exitGHError, true
	}
	refuseFlag := func(msg string) (exitCode, bool) {
		printGHProjectError(opts, ioState.cs, sub, pf, &ghProjectFlagErr{msg})
		return exitGHError, true
	}
	// pkg/cmdutil/json_flags.go checkFormatFlags.
	switch {
	case pf.changed("format"):
		if pf.web {
			return refuse("cannot use `--web` with `--format`")
		}
	case pf.changed("jq") && pf.format != "json":
		return refuse("cannot use `--jq` without specifying `--format json`")
	case pf.changed("template") && pf.format != "json":
		return refuse("cannot use `--template` without specifying `--format json`")
	}
	// list takes no number: gh ignores its positional arguments.
	if sub != "list" && len(pf.positional) == 1 {
		if _, err := strconv.ParseInt(pf.positional[0], 10, 32); err != nil {
			return refuseFlag(fmt.Sprintf("invalid number: %v", pf.positional[0]))
		}
	}
	switch sub {
	case "item-list":
		if len(pf.fields) > 0 && len(pf.fieldIDs) > 0 {
			return refuseFlag("only one of `--field` or `--field-id` may be used")
		}
		if pf.changed("format") && (len(pf.fields) > 0 || len(pf.fieldIDs) > 0) {
			return refuseFlag("cannot use `--format` with `--field` or `--field-id`")
		}
	case "item-edit":
		if countTrue(pf.text != "", pf.changed("number"), pf.date != "", pf.optionID != "", pf.iteration != "", pf.changed("value")) > 1 {
			return refuseFlag("only one of `--text`, `--number`, `--date`, `--single-select-option-id`, `--iteration-id` or `--value` may be used")
		}
		if pf.field != "" && pf.fieldID != "" {
			return refuseFlag("only one of `--field` or `--field-id` may be used")
		}
		if pf.url != "" && pf.itemID != "" {
			return refuseFlag("only one of `--url` or `--id` may be used")
		}
		if (pf.text != "" || pf.changed("number") || pf.date != "" || pf.optionID != "" || pf.iteration != "" || pf.changed("value")) && pf.clear {
			return refuseFlag("cannot use `--text`, `--number`, `--date`, `--single-select-option-id`, `--iteration-id` or `--value` in conjunction with `--clear`")
		}
		if pf.changed("value") && pf.fieldID != "" {
			return refuseFlag("`--value` cannot be used with `--field-id`; name the field with `--field` to use `--value`")
		}
		if pf.field != "" && pf.itemID != "" {
			return refuseFlag("`--field` cannot be used with `--id`; use `--url` to address the item when editing by name")
		}
		if pf.changed("value") && pf.field == "" {
			return refuseFlag("`--value` requires `--field`")
		}
		if pf.itemID == "" && pf.url == "" {
			return refuseFlag("specify the item to edit with `--id` or `--url`")
		}
		if (pf.url != "" || pf.field != "" || pf.changed("value")) && len(pf.positional) == 0 {
			return refuseFlag("provide the project number as an argument when using `--url`, `--field`, or `--value`")
		}
	case "edit":
		if pf.title == "" && pf.desc == "" && pf.readme == "" && pf.visibility == "" {
			return refuse("no fields to edit")
		}
	}
	return 0, false
}

type ghProjectRun struct {
	sub  string
	pf   *ghProjectFlags
	opts cliOptions
	io   ghIO
}

func (p *ghProjectRun) refuse(msg string) exitCode {
	fmt.Fprintln(p.opts.stderr, msg)
	return exitGHError
}

// refuseFlag refuses with what gh raises as a cmdutil.FlagError.
func (p *ghProjectRun) refuseFlag(msg string) exitCode {
	printGHProjectError(p.opts, p.io.cs, p.sub, p.pf, &ghProjectFlagErr{msg})
	return exitGHError
}

// projectNumber is the positional project number, 0 when none was given.
func (p *ghProjectRun) projectNumber() int {
	if len(p.pf.positional) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(p.pf.positional[0], 10, 32)
	return int(n)
}

// owner applies cli/cli v2.107.0 pkg/cmd/project/shared/queries NewOwner:
// it returns the owner login, or ok == false with the exit code. A viewer
// owner ("@me", or none when gh may prompt) and a login gh would look up
// but no GitHub account can have are native gh's.
func (p *ghProjectRun) owner() (string, ghResult, bool) {
	login := p.pf.owner
	switch {
	case login == "@me":
		return "", ghFallback(), false
	case login == "":
		if p.io.canPrompt {
			return "", ghFallback(), false
		}
		return "", ghDone(p.refuse("owner is required when not running interactively")), false
	case !githubpolicy.ValidOwnerLogin(login):
		return "", ghFallback(), false
	}
	return login, ghResult{}, true
}

// target applies NewOwner and NewProject's number checks for a command on
// one project.
func (p *ghProjectRun) target() (string, int, ghResult, bool) {
	login, res, ok := p.owner()
	if !ok {
		return "", 0, res, false
	}
	number := p.projectNumber()
	switch {
	case number == 0 && p.io.canPrompt:
		return "", 0, ghFallback(), false
	case number == 0:
		return "", 0, ghDone(p.refuse("project number is required when not running interactively")), false
	case number < 0:
		return "", 0, ghFallback(), false
	}
	return login, number, ghResult{}, true
}

// limit is gh's limit: 0 means the default. A negative limit (GitHub
// refuses it) or one above Bxtion's maximum is native gh's.
func (p *ghProjectRun) limit() (int, bool) {
	switch n := p.pf.limit; {
	case n == 0:
		return 30, true
	case n < 0 || n > githubapi.MaxProjectLimit:
		return 0, false
	default:
		return n, true
	}
}

func (p *ghProjectRun) call(ctx context.Context, op string, in, out any) exitCode {
	err := callGHGatewayErr(ctx, p.opts, op, in, out)
	if err == nil {
		return exitOK
	}
	var apiErr *gwclient.RemoteAPIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		if msg, ok := p.notFoundMessage(apiErr.Code); ok {
			fmt.Fprintln(p.opts.stderr, msg)
			return exitGHError
		}
	}
	return reportGHError(p.opts.stderr, err)
}

// notFoundMessage is gh 2.107.0's message for what Bxtion reports
// GitHub does not resolve, with the values the agent supplied. GraphQL
// errors print as cli/cli api.GraphQLError does ("GraphQL: " message
// " (" path ")"), with GitHub's own message and the field gh queried.
func (p *ghProjectRun) notFoundMessage(code errcode.Code) (string, bool) {
	pf := p.pf
	unresolvedNode := func(id, path string) string {
		return fmt.Sprintf("GraphQL: Could not resolve to a node with the global id of '%s' (%s)", id, path)
	}
	switch code {
	case errcode.OrgProjectNotFound, errcode.UserProjectNotFound:
		field := "organization"
		if code == errcode.UserProjectNotFound {
			field = "user"
		}
		return fmt.Sprintf("GraphQL: Could not resolve to a ProjectV2 with the number %d. (%s.projectV2)", p.projectNumber(), field), true
	case errcode.ProjectOwnerUnknown:
		// pkg/cmd/project/shared/queries Client.OwnerIDAndType.
		return "unknown owner type", true
	case errcode.ProjectResourceNotFound:
		// queries Client.IssueOrPullRequestID (item-add) and
		// Client.ProjectItemIDByURL (item-edit --url).
		if p.sub == "item-edit" {
			return "resource not found, please check the URL: " + pf.url, true
		}
		return "resource not found, please check the URL", true
	case errcode.ProjectItemNotFound:
		switch {
		case p.sub == "item-archive" && pf.undo:
			return unresolvedNode(pf.itemID, "unarchiveProjectV2Item"), true
		case p.sub == "item-archive":
			return unresolvedNode(pf.itemID, "archiveProjectV2Item"), true
		case p.sub == "item-delete":
			return unresolvedNode(pf.itemID, "deleteProjectV2Item"), true
		}
	case errcode.ProjectDraftNotFound:
		// item-edit reads the draft issue (node) before updating it.
		return unresolvedNode(pf.itemID, "node"), true
	case errcode.ProjectIDNotFound:
		if pf.clear {
			return unresolvedNode(pf.projectID, "clearProjectV2ItemFieldValue"), true
		}
		return unresolvedNode(pf.projectID, "updateProjectV2ItemFieldValue"), true
	}
	return "", false
}

func (p *ghProjectRun) write(data []byte, committed string) exitCode {
	if !writeCheckedGHOutput(p.opts.stdout, p.opts.stderr, "bx gh project", data, committed) {
		return exitGHError
	}
	return exitOK
}

// noResults is gh's handling of a cmdutil.NoResultsError: the message on
// stderr on a terminal, nothing otherwise, and exit status 0.
func (p *ghProjectRun) noResults(msg string) exitCode {
	if p.io.stdoutTTY {
		fmt.Fprintln(p.opts.stderr, msg)
	}
	return exitOK
}

// ghTerminalWidth is go-gh v2.17.1 pkg/term Term.Size as gh's
// IOStreams.TerminalWidth uses it: stdout's width on a terminal, else the
// controlling terminal's, else 80.
func ghTerminalWidth(ioState ghIO) int {
	if ioState.stdoutTTY {
		return ioState.width
	}
	f, err := os.Open("/dev/tty")
	if err != nil {
		return 80
	}
	defer f.Close()
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 {
		return 80
	}
	return int(ws.Col)
}

// export is cli/cli v2.107.0 pkg/cmdutil/json_flags.go jsonExporter.Write
// for the format flags: the data as JSON (HTML characters unescaped),
// filtered with --jq or formatted with --template.
func (p *ghProjectRun) export(data any, committed string) exitCode {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ghExportData(reflect.ValueOf(data))); err != nil {
		return p.refuse(err.Error())
	}
	var out bytes.Buffer
	switch {
	case p.pf.jq != "":
		indent := ""
		if p.io.stdoutTTY {
			indent = "  "
		}
		if err := ghjq.EvaluateFormatted(&buf, &out, p.pf.jq, indent, p.io.cs.enabled); err != nil {
			p.write(out.Bytes(), committed)
			return p.refuse(err.Error())
		}
	case p.pf.template != "":
		t := ghtemplate.New(&out, ghTerminalWidth(p.io), p.io.cs.enabled)
		if err := t.Parse(p.pf.template); err != nil {
			return p.refuse(err.Error())
		}
		if err := t.Execute(&buf); err != nil {
			p.write(out.Bytes(), committed)
			return p.refuse(err.Error())
		}
		if err := t.Flush(); err != nil {
			p.write(out.Bytes(), committed)
			return p.refuse(err.Error())
		}
	case p.io.cs.enabled:
		if err := writeGHJSONColor(&out, &buf, "  "); err != nil {
			return p.refuse(err.Error())
		}
	default:
		out = buf
	}
	return p.write(out.Bytes(), committed)
}

// ghExportData is cli/cli v2.107.0 pkg/cmdutil/json_flags.go
// jsonExporter.exportData for plain values: maps and slices are copied
// element by element, and a map entry whose value is a nil interface is
// dropped (reflect's SetMapIndex with the zero Value deletes the key), so
// an item without content has no "content" key.
func ghExportData(v reflect.Value) any {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			return ghExportData(v.Elem())
		}
	case reflect.Slice:
		a := make([]any, v.Len())
		for i := 0; i < v.Len(); i++ {
			a[i] = ghExportData(v.Index(i))
		}
		return a
	case reflect.Map:
		t := reflect.MapOf(v.Type().Key(), reflect.TypeFor[[]any]().Elem())
		m := reflect.MakeMapWithSize(t, v.Len())
		iter := v.MapRange()
		for iter.Next() {
			m.SetMapIndex(iter.Key(), reflect.ValueOf(ghExportData(iter.Value())))
		}
		return m.Interface()
	}
	if !v.IsValid() {
		return nil
	}
	return v.Interface()
}

// The project data bx renders, read as gh reads it: go-gh's API transport
// rewrites control characters in GitHub's JSON responses
// (ghtext.APIString).

func sanitizeGHProject(pr *githubapi.Project) {
	for _, s := range []*string{&pr.URL, &pr.ShortDescription, &pr.Title, &pr.ID, &pr.Readme, &pr.OwnerType, &pr.OwnerLogin} {
		*s = ghtext.APIString(*s)
	}
	for i := range pr.Fields {
		sanitizeGHProjectField(&pr.Fields[i])
	}
	for i := range pr.Items {
		sanitizeGHProjectItem(&pr.Items[i])
	}
}

func sanitizeGHProjectField(f *githubapi.ProjectField) {
	for _, s := range []*string{&f.Type, &f.ID, &f.Name, &f.DataType} {
		*s = ghtext.APIString(*s)
	}
	for i := range f.Options {
		f.Options[i].ID, f.Options[i].Name = ghtext.APIString(f.Options[i].ID), ghtext.APIString(f.Options[i].Name)
	}
}

func sanitizeGHStrings(list []string) {
	for i := range list {
		list[i] = ghtext.APIString(list[i])
	}
}

func sanitizeGHProjectItem(it *githubapi.ProjectV2Item) {
	for _, s := range []*string{&it.ID, &it.ContentType, &it.Title, &it.Body, &it.URL, &it.Repository, &it.DraftID} {
		*s = ghtext.APIString(*s)
	}
	for i := range it.FieldValues {
		v := &it.FieldValues[i]
		sanitizeGHProjectField(&v.Field)
		for _, s := range []*string{&v.Type, &v.Date, &v.Text, &v.Name, &v.Title, &v.StartDate, &v.IterationID, &v.Repository} {
			*s = ghtext.APIString(*s)
		}
		sanitizeGHStrings(v.Labels)
		sanitizeGHStrings(v.PullRequests)
		sanitizeGHStrings(v.Users)
		if v.Milestone != nil {
			v.Milestone.Title, v.Milestone.Description, v.Milestone.DueOn =
				ghtext.APIString(v.Milestone.Title), ghtext.APIString(v.Milestone.Description), ghtext.APIString(v.Milestone.DueOn)
		}
		for j := range v.Reviewers {
			v.Reviewers[j].Type, v.Reviewers[j].Name = ghtext.APIString(v.Reviewers[j].Type), ghtext.APIString(v.Reviewers[j].Name)
		}
	}
}

// exportGHProject is cli/cli v2.107.0 queries.Project.ExportData (and
// ProjectMutationQuery.ExportData, which has the same keys).
func exportGHProject(pr githubapi.Project) map[string]any {
	return map[string]any{
		"number":           pr.Number,
		"url":              pr.URL,
		"shortDescription": pr.ShortDescription,
		"public":           pr.Public,
		"closed":           pr.Closed,
		"title":            pr.Title,
		"id":               pr.ID,
		"readme":           pr.Readme,
		"items":            map[string]any{"totalCount": pr.ItemCount},
		"fields":           map[string]any{"totalCount": pr.FieldCount},
		"owner":            map[string]any{"type": pr.OwnerType, "login": pr.OwnerLogin},
	}
}

// exportGHProjectField is queries.ProjectField.ExportData.
func exportGHProjectField(f githubapi.ProjectField) map[string]any {
	v := map[string]any{"id": f.ID, "name": f.Name, "type": f.Type}
	if f.Type == "ProjectV2SingleSelectField" && len(f.Options) > 0 {
		options := make([]map[string]any, len(f.Options))
		for i, o := range f.Options {
			options[i] = map[string]any{"id": o.ID, "name": o.Name}
		}
		v["options"] = options
	}
	return v
}

// exportGHProjectItem is queries.ProjectItem.ExportData.
func exportGHProjectItem(it githubapi.ProjectV2Item) map[string]any {
	v := map[string]any{"id": it.ID, "title": it.Title, "body": it.Body, "type": it.ContentType}
	if it.URL != "" {
		v["url"] = it.URL
	}
	return v
}

// exportGHProjectContent is queries.ProjectItem.DetailedItem().ExportData,
// nil for an item without content gh knows.
func exportGHProjectContent(it githubapi.ProjectV2Item) any {
	switch it.ContentType {
	case "DraftIssue":
		v := map[string]any{"title": it.Title, "body": it.Body, "type": "DraftIssue"}
		if it.DraftID != "" {
			v["id"] = it.DraftID
		}
		return v
	case "Issue", "PullRequest":
		return map[string]any{"type": it.ContentType, "body": it.Body, "title": it.Title,
			"number": it.Number, "repository": it.Repository, "url": it.URL}
	}
	return nil
}

// ghFieldValueID is queries.FieldValueNodes.ID: the value's field ID for
// the value types gh reads, "" otherwise.
func ghFieldValueID(v githubapi.ProjectFieldValue) string {
	switch v.Type {
	case "ProjectV2ItemFieldDateValue", "ProjectV2ItemFieldIterationValue", "ProjectV2ItemFieldNumberValue",
		"ProjectV2ItemFieldSingleSelectValue", "ProjectV2ItemFieldTextValue", "ProjectV2ItemFieldMilestoneValue",
		"ProjectV2ItemFieldLabelValue", "ProjectV2ItemFieldPullRequestValue", "ProjectV2ItemFieldRepositoryValue",
		"ProjectV2ItemFieldUserValue", "ProjectV2ItemFieldReviewerValue":
		return v.Field.ID
	}
	return ""
}

// ghFieldValueData is queries.projectFieldValueData.
func ghFieldValueData(v githubapi.ProjectFieldValue) any {
	nonNil := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	switch v.Type {
	case "ProjectV2ItemFieldDateValue":
		return v.Date
	case "ProjectV2ItemFieldIterationValue":
		return map[string]any{"title": v.Title, "startDate": v.StartDate, "duration": v.Duration, "iterationId": v.IterationID}
	case "ProjectV2ItemFieldNumberValue":
		return v.Number
	case "ProjectV2ItemFieldSingleSelectValue":
		return v.Name
	case "ProjectV2ItemFieldTextValue":
		return v.Text
	case "ProjectV2ItemFieldMilestoneValue":
		m := githubapi.ProjectMilestone{}
		if v.Milestone != nil {
			m = *v.Milestone
		}
		return map[string]any{"title": m.Title, "description": m.Description, "dueOn": m.DueOn}
	case "ProjectV2ItemFieldLabelValue":
		return nonNil(v.Labels)
	case "ProjectV2ItemFieldPullRequestValue":
		return nonNil(v.PullRequests)
	case "ProjectV2ItemFieldRepositoryValue":
		return v.Repository
	case "ProjectV2ItemFieldUserValue":
		return nonNil(v.Users)
	case "ProjectV2ItemFieldReviewerValue":
		names := make([]string, 0)
		for _, r := range v.Reviewers {
			if r.Type == "Team" || r.Type == "User" {
				names = append(names, r.Name)
			}
		}
		return names
	}
	return nil
}

// ghFieldDisplayValue is queries.FieldValueNodes.DisplayValue.
func ghFieldDisplayValue(v githubapi.ProjectFieldValue) string {
	var value string
	switch data := ghFieldValueData(v).(type) {
	case nil:
		return ""
	case string:
		value = data
	case float64:
		value = strconv.FormatFloat(data, 'f', -1, 64)
	case []string:
		value = strings.Join(data, ", ")
	case map[string]any:
		title, _ := data["title"].(string)
		value = title
	default:
		value = fmt.Sprintf("%v", data)
	}
	return strings.ReplaceAll(strings.ReplaceAll(value, "\r", ""), "\n", " ")
}

// ghCamelCase is queries.camelCase.
func ghCamelCase(s string) string {
	if len(s) == 0 {
		return ""
	}
	if len(s) == 1 {
		return strings.ToLower(s)
	}
	return strings.ToLower(s[0:1]) + s[1:]
}

// exportGHProjectItems is queries.Project.DetailedItems.
func exportGHProjectItems(pr githubapi.Project) map[string]any {
	names := make(map[string]string, len(pr.Fields))
	for _, f := range pr.Fields {
		names[f.ID] = ghCamelCase(f.Name)
	}
	items := make([]map[string]any, 0, len(pr.Items))
	for _, it := range pr.Items {
		o := map[string]any{"id": it.ID, "content": exportGHProjectContent(it)}
		for _, v := range it.FieldValues {
			o[names[ghFieldValueID(v)]] = ghFieldValueData(v)
		}
		items = append(items, o)
	}
	return map[string]any{"items": items, "totalCount": pr.ItemCount}
}

func (p *ghProjectRun) list(ctx context.Context) ghResult {
	if p.pf.owner == "" {
		// gh lists "@me": Bxtion account's own projects.
		return ghFallback()
	}
	login, fail, ok := p.owner()
	if !ok {
		return fail
	}
	limit, ok := p.limit()
	if !ok {
		return ghFallback()
	}
	var res githubapi.ProjectListResult
	if code := p.call(ctx, githubapi.ProjectList, githubapi.ProjectListInput{Owner: login, Limit: limit}, &res); code != exitOK {
		return ghDone(code)
	}
	// pkg/cmd/project/list/list.go filterProjects.
	projects := make([]githubapi.Project, 0, len(res.Projects))
	for _, pr := range res.Projects {
		sanitizeGHProject(&pr)
		if !p.pf.closed && pr.Closed {
			continue
		}
		projects = append(projects, pr)
	}
	if p.pf.changed("format") {
		nodes := make([]map[string]any, len(projects))
		for i, pr := range projects {
			nodes[i] = exportGHProject(pr)
		}
		return ghDone(p.export(map[string]any{"projects": nodes, "totalCount": res.TotalCount}, ""))
	}
	if len(projects) == 0 {
		return ghDone(p.noResults(fmt.Sprintf("No projects found for %s", login)))
	}
	tbl := newGHTable(p.io, "Number", "Title", "State", "ID")
	for _, pr := range projects {
		state, color := "open", "green"
		if pr.Closed {
			state, color = "closed", "gray"
		}
		tbl.addFieldRaw(strconv.Itoa(pr.Number), nil, nil, nil)
		tbl.addField(pr.Title, nil)
		tbl.addField(state, p.io.cs.colorFromString(color))
		tbl.addFieldRaw(pr.ID, nil, nil, nil)
		tbl.endRow()
	}
	return ghDone(p.write([]byte(tbl.render()), ""))
}

func (p *ghProjectRun) view(ctx context.Context) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	var pr githubapi.Project
	if code := p.call(ctx, githubapi.ProjectView, githubapi.ProjectViewInput{Owner: login, Number: number, IncludeFields: true}, &pr); code != exitOK {
		return ghDone(code)
	}
	sanitizeGHProject(&pr)
	if p.pf.changed("format") {
		return ghDone(p.export(exportGHProject(pr), ""))
	}
	// pkg/cmd/project/view/view.go printResults.
	var sb strings.Builder
	sb.WriteString("# Title\n")
	sb.WriteString(pr.Title)
	sb.WriteString("\n")
	sb.WriteString("## Description\n")
	if pr.ShortDescription == "" {
		sb.WriteString(" -- ")
	} else {
		sb.WriteString(pr.ShortDescription)
	}
	sb.WriteString("\n")
	sb.WriteString("## Visibility\n")
	if pr.Public {
		sb.WriteString("Public")
	} else {
		sb.WriteString("Private")
	}
	sb.WriteString("\n")
	sb.WriteString("## URL\n")
	sb.WriteString(pr.URL)
	sb.WriteString("\n")
	sb.WriteString("## Item count\n")
	fmt.Fprintf(&sb, "%d", pr.ItemCount)
	sb.WriteString("\n")
	sb.WriteString("## Readme\n")
	if pr.Readme == "" {
		sb.WriteString(" -- ")
	} else {
		sb.WriteString(pr.Readme)
	}
	sb.WriteString("\n")
	sb.WriteString("## Field Name (Field Type)\n")
	for _, f := range pr.Fields {
		fmt.Fprintf(&sb, "%s (%s)\n\n", f.Name, f.Type)
	}
	// cli/cli v2.107.0 pkg/markdown WithWrap: at most GH_MDWIDTH (120 by
	// default) columns. The theme is IOStreams.TerminalTheme: the terminal
	// background on a color terminal, else "none" (a GLAMOUR_STYLE other
	// than "auto", which also makes it "none", is native gh's).
	theme := "none"
	if p.io.cs.theme != nil {
		theme = p.io.cs.theme.resolve()
	}
	width := ghTerminalWidth(p.io)
	maxWidth, err := strconv.Atoi(p.getenv("GH_MDWIDTH"))
	if err != nil {
		maxWidth = 120
	}
	width = min(width, maxWidth)
	out, err := ghmarkdown.Render(sb.String(), ghmarkdown.WithTheme(theme), ghmarkdown.WithWrap(width))
	if err != nil {
		return ghDone(p.refuse(err.Error()))
	}
	return ghDone(p.write([]byte(out), ""))
}

func (p *ghProjectRun) getenv(key string) string {
	if p.opts.getenv == nil {
		return ""
	}
	return p.opts.getenv(key)
}

func (p *ghProjectRun) fieldList(ctx context.Context) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	limit, ok := p.limit()
	if !ok {
		return ghFallback()
	}
	var pr githubapi.Project
	if code := p.call(ctx, githubapi.ProjectFieldList, githubapi.ProjectListPageInput{Owner: login, Number: number, Limit: limit}, &pr); code != exitOK {
		return ghDone(code)
	}
	sanitizeGHProject(&pr)
	if p.pf.changed("format") {
		fields := make([]map[string]any, len(pr.Fields))
		for i, f := range pr.Fields {
			fields[i] = exportGHProjectField(f)
		}
		return ghDone(p.export(map[string]any{"fields": fields, "totalCount": pr.FieldCount}, ""))
	}
	if len(pr.Fields) == 0 {
		return ghDone(p.noResults(fmt.Sprintf("Project %d for owner %s has no fields", number, login)))
	}
	tbl := newGHTable(p.io, "Name", "Data type", "ID")
	for _, f := range pr.Fields {
		tbl.addField(f.Name, nil)
		tbl.addField(f.Type, nil)
		tbl.addFieldRaw(f.ID, nil, nil, nil)
		tbl.endRow()
	}
	return ghDone(p.write([]byte(tbl.render()), ""))
}

// ghFieldNotFoundError etc. are the errors of cli/cli v2.107.0
// pkg/cmd/project/shared/queries/resolve_fields.go and resolve.go.

func resolveGHFieldByName(fields []githubapi.ProjectField, name string) (githubapi.ProjectField, error) {
	var matches []githubapi.ProjectField
	for _, f := range fields {
		if strings.EqualFold(f.Name, name) {
			matches = append(matches, f)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		names := make([]string, 0, len(fields))
		for _, f := range fields {
			names = append(names, f.Name)
		}
		sort.Strings(names)
		if len(names) == 0 {
			return githubapi.ProjectField{}, fmt.Errorf("field %q not found in project; the project has no fields", name)
		}
		return githubapi.ProjectField{}, fmt.Errorf("field %q not found in project; available fields: %s", name, strings.Join(names, ", "))
	default:
		ids := make([]string, 0, len(matches))
		for _, f := range matches {
			ids = append(ids, f.ID)
		}
		sort.Strings(ids)
		return githubapi.ProjectField{}, fmt.Errorf("field %q is ambiguous; multiple fields share this name (use --field-id with one of: %s)", name, strings.Join(ids, ", "))
	}
}

func resolveGHFieldByID(fields []githubapi.ProjectField, id string) (githubapi.ProjectField, error) {
	for _, f := range fields {
		if f.ID == id {
			return f, nil
		}
	}
	candidates := make([]string, 0, len(fields))
	for _, f := range fields {
		candidates = append(candidates, fmt.Sprintf("%s (%s)", f.Name, f.ID))
	}
	sort.Strings(candidates)
	if len(candidates) == 0 {
		return githubapi.ProjectField{}, fmt.Errorf("field with ID %q not found in project; the project has no fields", id)
	}
	return githubapi.ProjectField{}, fmt.Errorf("field with ID %q not found in project; available fields: %s", id, strings.Join(candidates, ", "))
}

func resolveGHSingleSelectOption(field githubapi.ProjectField, name string) (string, error) {
	if field.Type != "ProjectV2SingleSelectField" {
		return "", fmt.Errorf("field %q has data type %q, but %q was expected", field.Name, field.DataType, "SINGLE_SELECT")
	}
	var matches []string
	for _, o := range field.Options {
		if strings.EqualFold(o.Name, name) {
			matches = append(matches, o.ID)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		if len(field.Options) == 0 {
			return "", fmt.Errorf("option %q not found on field %q; the field has no options", name, field.Name)
		}
		names := make([]string, 0, len(field.Options))
		for _, o := range field.Options {
			names = append(names, o.Name)
		}
		return "", fmt.Errorf("option %q not found on field %q; available options: %s", name, field.Name, strings.Join(names, ", "))
	default:
		return "", fmt.Errorf("option %q is ambiguous on field %q; multiple options share this name (use --single-select-option-id with one of: %s)", name, field.Name, strings.Join(matches, ", "))
	}
}

func (p *ghProjectRun) itemList(ctx context.Context) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	limit, ok := p.limit()
	if !ok {
		return ghFallback()
	}
	var pr githubapi.Project
	if code := p.call(ctx, githubapi.ProjectItemList, githubapi.ProjectListPageInput{Owner: login, Number: number, Limit: limit}, &pr); code != exitOK {
		return ghDone(code)
	}
	sanitizeGHProject(&pr)
	if p.pf.changed("format") {
		return ghDone(p.export(exportGHProjectItems(pr), ""))
	}
	fields := pr.Fields
	if (len(p.pf.fields) > 0 || len(p.pf.fieldIDs) > 0) && pr.FieldsHasNextPage {
		all := min(max(pr.FieldCount, 1), githubapi.MaxProjectLimit)
		var withFields githubapi.Project
		if code := p.call(ctx, githubapi.ProjectFieldList, githubapi.ProjectListPageInput{Owner: login, Number: number, Limit: all}, &withFields); code != exitOK {
			return ghDone(code)
		}
		sanitizeGHProject(&withFields)
		fields = withFields.Fields
	}
	type column struct{ header, fieldID string }
	var columns []column
	for _, name := range p.pf.fields {
		f, err := resolveGHFieldByName(fields, name)
		if err != nil {
			return ghDone(p.refuse(err.Error()))
		}
		columns = append(columns, column{f.Name, f.ID})
	}
	for _, id := range p.pf.fieldIDs {
		f, err := resolveGHFieldByID(fields, id)
		if err != nil {
			return ghDone(p.refuse(err.Error()))
		}
		columns = append(columns, column{f.Name, f.ID})
	}
	if len(pr.Items) == 0 {
		return ghDone(p.noResults(fmt.Sprintf("Project %d for owner %s has no items", number, login)))
	}
	headers := []string{"Type", "Title", "Number", "Repository", "ID"}
	for _, c := range columns {
		headers = append(headers, c.header)
	}
	tbl := newGHTable(p.io, headers...)
	for _, it := range pr.Items {
		tbl.addField(it.ContentType, nil)
		tbl.addField(it.Title, nil)
		num := ""
		if it.Number != 0 {
			num = strconv.Itoa(it.Number)
		}
		tbl.addField(num, nil)
		tbl.addField(it.Repository, nil)
		tbl.addFieldRaw(it.ID, nil, nil, nil)
		for _, c := range columns {
			value := ""
			for _, v := range it.FieldValues {
				if ghFieldValueID(v) == c.fieldID {
					value = ghFieldDisplayValue(v)
					break
				}
			}
			tbl.addField(value, nil)
		}
		tbl.endRow()
	}
	return ghDone(p.write([]byte(tbl.render()), ""))
}

// itemURL is the issue or pull request URL item-add and item-edit send;
// another form (GitHub accepts several) is native gh's.
func (p *ghProjectRun) itemURL() bool {
	_, err := ghsvc.ParseItemURL(p.pf.url)
	return err == nil
}

func (p *ghProjectRun) itemAdd(ctx context.Context) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	if !p.itemURL() {
		return ghFallback()
	}
	var res githubapi.ProjectV2ItemResult
	if code := p.call(ctx, githubapi.ProjectItemAdd, githubapi.ProjectItemAddInput{Owner: login, Number: number, URL: p.pf.url}, &res); code != exitOK {
		return ghDone(code)
	}
	sanitizeGHProjectItem(&res.Item)
	committed := "the item was added to the project"
	if p.pf.changed("format") {
		return ghDone(p.export(exportGHProjectItem(res.Item), committed))
	}
	if p.io.stdoutTTY {
		return ghDone(p.write([]byte("Added item\n"), committed))
	}
	return ghDone(p.write([]byte(res.Item.ID+"\n"), committed))
}

func (p *ghProjectRun) itemCreate(ctx context.Context) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	var res githubapi.ProjectV2ItemResult
	if code := p.call(ctx, githubapi.ProjectItemCreate, githubapi.ProjectItemCreateInput{Owner: login, Number: number, Title: p.pf.title, Body: p.pf.body}, &res); code != exitOK {
		return ghDone(code)
	}
	sanitizeGHProjectItem(&res.Item)
	committed := "the draft issue was created"
	if p.pf.changed("format") {
		return ghDone(p.export(exportGHProjectItem(res.Item), committed))
	}
	if !p.io.stdoutTTY {
		return ghDone(exitOK)
	}
	return ghDone(p.write([]byte("Created item\n"), committed))
}

func (p *ghProjectRun) itemArchive(ctx context.Context) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	var res githubapi.ProjectV2ItemResult
	if code := p.call(ctx, githubapi.ProjectItemArchive, githubapi.ProjectItemInput{Owner: login, Number: number, ItemID: p.pf.itemID, Undo: p.pf.undo}, &res); code != exitOK {
		return ghDone(code)
	}
	sanitizeGHProjectItem(&res.Item)
	msg, committed := "Archived item\n", "the item was archived"
	if p.pf.undo {
		msg, committed = "Unarchived item\n", "the item was unarchived"
	}
	if p.pf.changed("format") {
		return ghDone(p.export(exportGHProjectItem(res.Item), committed))
	}
	if !p.io.stdoutTTY {
		return ghDone(exitOK)
	}
	return ghDone(p.write([]byte(msg), committed))
}

func (p *ghProjectRun) itemDelete(ctx context.Context) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	var res githubapi.ProjectItemDeleteResult
	if code := p.call(ctx, githubapi.ProjectItemDelete, githubapi.ProjectItemInput{Owner: login, Number: number, ItemID: p.pf.itemID}, &res); code != exitOK {
		return ghDone(code)
	}
	committed := "the item was deleted"
	if p.pf.changed("format") {
		return ghDone(p.export(map[string]any{"id": ghtext.APIString(res.DeletedItemID)}, committed))
	}
	if !p.io.stdoutTTY {
		return ghDone(exitOK)
	}
	return ghDone(p.write([]byte("Deleted item\n"), committed))
}

func (p *ghProjectRun) edit(ctx context.Context, closeCmd bool) ghResult {
	login, number, fail, ok := p.target()
	if !ok {
		return fail
	}
	in := githubapi.ProjectEditInput{Owner: login, Number: number}
	if closeCmd {
		in.Closed = new(!p.pf.undo)
	} else {
		// pkg/cmd/project/edit/edit.go editArgs: empty values and a
		// visibility in another case than PUBLIC or PRIVATE change nothing.
		if p.pf.title != "" {
			in.Title = &p.pf.title
		}
		if p.pf.desc != "" {
			in.ShortDescription = &p.pf.desc
		}
		if p.pf.readme != "" {
			in.Readme = &p.pf.readme
		}
		switch p.pf.visibility {
		case "PUBLIC":
			in.Public = new(true)
		case "PRIVATE":
			in.Public = new(false)
		}
	}
	var pr githubapi.Project
	if code := p.call(ctx, githubapi.ProjectEdit, in, &pr); code != exitOK {
		return ghDone(code)
	}
	sanitizeGHProject(&pr)
	committed := "the project was updated"
	if p.pf.changed("format") {
		return ghDone(p.export(exportGHProject(pr), committed))
	}
	if !p.io.stdoutTTY {
		return ghDone(exitOK)
	}
	return ghDone(p.write([]byte(pr.URL+"\n"), committed))
}

// itemEdit is cli/cli v2.107.0 pkg/cmd/project/item-edit runEditItem.
func (p *ghProjectRun) itemEdit(ctx context.Context) ghResult {
	pf := p.pf
	projectID, itemID, fieldID := pf.projectID, pf.itemID, pf.fieldID
	text, date, optionID := pf.text, pf.date, pf.optionID
	number, numberChanged := pf.number, pf.changed("number")
	if pf.url != "" || pf.field != "" {
		login, fail, ok := p.owner()
		if !ok {
			return fail
		}
		projectNumber := p.projectNumber()
		if projectNumber <= 0 {
			return ghFallback()
		}
		if !p.itemURL() {
			return ghFallback()
		}
		var project githubapi.Project
		if code := p.call(ctx, githubapi.ProjectFieldList, githubapi.ProjectListPageInput{Owner: login, Number: projectNumber, Limit: 100}, &project); code != exitOK {
			return ghDone(code)
		}
		sanitizeGHProject(&project)
		projectID = project.ID
		var field githubapi.ProjectField
		if pf.field != "" {
			f, err := resolveGHFieldByName(project.Fields, pf.field)
			if err != nil {
				return ghDone(p.refuse(err.Error()))
			}
			field, fieldID = f, f.ID
		}
		var found githubapi.ProjectItemFindResult
		if code := p.call(ctx, githubapi.ProjectItemFind, githubapi.ProjectItemFindInput{Owner: login, Number: projectNumber, URL: pf.url}, &found); code != exitOK {
			return ghDone(code)
		}
		if !found.InProject {
			return ghDone(p.refuse(fmt.Sprintf("%s is not an item in project %d; add it first with `gh project item-add`", pf.url, projectNumber)))
		}
		itemID = ghtext.APIString(found.ItemID)
		if pf.field != "" && pf.changed("value") {
			switch field.DataType {
			case "SINGLE_SELECT":
				id, err := resolveGHSingleSelectOption(field, pf.value)
				if err != nil {
					return ghDone(p.refuse(err.Error()))
				}
				optionID = id
			case "TEXT":
				text = pf.value
			case "NUMBER":
				n, err := strconv.ParseFloat(pf.value, 64)
				if err != nil {
					return ghDone(p.refuseFlag(fmt.Sprintf("invalid number value %q for field %q", pf.value, field.Name)))
				}
				number, numberChanged = n, true
			case "DATE":
				date = pf.value
			case "ITERATION":
				return ghDone(p.refuseFlag("setting an iteration field by name is not supported; use `--iteration-id`"))
			default:
				return ghDone(p.refuseFlag(fmt.Sprintf("field %q has data type %q which is not supported with `--value`", field.Name, field.DataType)))
			}
		}
	}
	presence := func() (exitCode, bool) {
		switch {
		case fieldID == "" && projectID == "":
			return p.refuseFlag("field-id and project-id must be provided"), false
		case fieldID == "":
			return p.refuseFlag("field-id must be provided"), false
		case projectID == "":
			return p.refuseFlag("project-id must be provided"), false
		}
		return exitOK, true
	}
	editItem := func(in githubapi.ProjectItemEditInput) exitCode {
		if code, ok := presence(); !ok {
			return code
		}
		in.ProjectID, in.ItemID, in.FieldID = projectID, itemID, fieldID
		var res githubapi.ProjectV2ItemResult
		if code := p.call(ctx, githubapi.ProjectItemEdit, in, &res); code != exitOK {
			return code
		}
		sanitizeGHProjectItem(&res.Item)
		committed := "the item was edited"
		if pf.changed("format") {
			return p.export(exportGHProjectItem(res.Item), committed)
		}
		if !p.io.stdoutTTY {
			return exitOK
		}
		return p.write(fmt.Appendf(nil, "Edited item %q\n", res.Item.Title), committed)
	}
	switch {
	case pf.clear:
		return ghDone(editItem(githubapi.ProjectItemEditInput{Clear: true}))
	case pf.changed("title") || pf.changed("body"):
		if !strings.HasPrefix(itemID, "DI_") {
			return ghDone(p.refuseFlag("ID must be the ID of the draft issue content which is prefixed with `DI_`"))
		}
		in := githubapi.ProjectDraftEditInput{DraftID: itemID}
		if pf.changed("title") {
			in.Title = &pf.title
		}
		if pf.changed("body") {
			in.Body = &pf.body
		}
		var res githubapi.ProjectDraftResult
		if code := p.call(ctx, githubapi.ProjectDraftEdit, in, &res); code != exitOK {
			return ghDone(code)
		}
		res.ID, res.Title, res.Body = ghtext.APIString(res.ID), ghtext.APIString(res.Title), ghtext.APIString(res.Body)
		committed := "the draft issue was edited"
		if pf.changed("format") {
			v := map[string]any{"title": res.Title, "body": res.Body, "type": "DraftIssue"}
			if res.ID != "" {
				v["id"] = res.ID
			}
			return ghDone(p.export(v, committed))
		}
		if !p.io.stdoutTTY {
			return ghDone(exitOK)
		}
		return ghDone(p.write(fmt.Appendf(nil, "Edited draft issue %q\n", res.Title), committed))
	case text != "" || numberChanged || date != "" || optionID != "" || pf.iteration != "":
		if code, ok := presence(); !ok {
			return ghDone(code)
		}
		var in githubapi.ProjectItemEditInput
		switch {
		case text != "":
			in.Text = &text
		case numberChanged:
			in.Number = &number
		case date != "":
			if _, err := time.Parse("2006-01-02", date); err != nil {
				return ghDone(p.refuse(err.Error()))
			}
			in.Date = &date
		case optionID != "":
			in.SingleSelectOptionID = &optionID
		default:
			in.IterationID = &pf.iteration
		}
		return ghDone(editItem(in))
	}
	fmt.Fprintln(p.opts.stderr, "error: no changes to make")
	return ghDone(exitGHError)
}

// ghProjectHelp is the usage, summary and flags of each Bxtion-routed
// project subcommand.
var ghProjectHelp = map[string]struct {
	summary, usage string
	flags          []string
}{
	"list": {"List the projects of an owner that you may read.", "bx gh project list --owner <login> [flags]", []string{
		"      --closed                   Include closed projects",
		"  -L, --limit int                Maximum number of projects to fetch (default 30)",
		"      --owner string             Login of the owner",
	}},
	"view": {"View a project.", "bx gh project view <number> --owner <login> [flags]", []string{
		"      --owner string             Login of the owner",
	}},
	"field-list": {"List the fields in a project.", "bx gh project field-list <number> --owner <login> [flags]", []string{
		"  -L, --limit int                Maximum number of fields to fetch (default 30)",
		"      --owner string             Login of the owner",
	}},
	"item-list": {"List the items in a project.", "bx gh project item-list <number> --owner <login> [flags]", []string{
		"      --field stringArray        Name of a field to show as an extra column",
		"      --field-id stringArray     ID of a field to show as an extra column",
		"  -L, --limit int                Maximum number of items to fetch (default 30)",
		"      --owner string             Login of the owner",
	}},
	"item-add": {"Add a pull request or an issue to a project.", "bx gh project item-add <number> --owner <login> --url <url> [flags]", []string{
		"      --owner string             Login of the owner",
		"      --url string               URL of the issue or pull request to add to the project",
	}},
	"item-create": {"Create a draft issue item in a project.", "bx gh project item-create <number> --owner <login> --title <title> [flags]", []string{
		"      --body string              Body for the draft issue",
		"      --owner string             Login of the owner",
		"      --title string             Title for the draft issue",
	}},
	"item-edit": {"Edit a draft issue or a project item.", "bx gh project item-edit [<number>] [flags]", []string{
		"      --body string              Body of the draft issue item",
		"      --clear                    Remove field value",
		"      --date string              Date value for the field (YYYY-MM-DD)",
		"      --field string             Name of the field to update",
		"      --field-id string          ID of the field to update",
		"      --id string                ID of the item to edit",
		"      --iteration-id string      ID of the iteration value to set on the field",
		"      --number float             Number value for the field",
		"      --owner string             Login of the owner",
		"      --project-id string        ID of the project to which the field belongs to",
		"      --single-select-option-id string   ID of the single select option value to set on the field",
		"      --text string              Text value for the field",
		"      --title string             Title of the draft issue item",
		"      --url string               URL of the issue or pull request whose project item to edit",
		"      --value string             Value to set on the field named by --field",
	}},
	"item-archive": {"Archive an item in a project.", "bx gh project item-archive <number> --owner <login> --id <item-id> [flags]", []string{
		"      --id string                ID of the item to archive",
		"      --owner string             Login of the owner",
		"      --undo                     Unarchive an item",
	}},
	"item-delete": {"Delete an item from a project by ID.", "bx gh project item-delete <number> --owner <login> --id <item-id> [flags]", []string{
		"      --id string                ID of the item to delete",
		"      --owner string             Login of the owner",
	}},
	"edit": {"Edit a project.", "bx gh project edit <number> --owner <login> [flags]", []string{
		"  -d, --description string       New description of the project",
		"      --owner string             Login of the owner",
		"      --readme string            New readme for the project",
		"      --title string             New title for the project",
		"      --visibility string        Change project visibility: {PUBLIC|PRIVATE}",
	}},
	"close": {"Close a project.", "bx gh project close <number> --owner <login> [flags]", []string{
		"      --owner string             Login of the owner",
		"      --undo                     Reopen a closed project",
	}},
}

func printGHProjectHelp(w io.Writer, sub string) {
	h := ghProjectHelp[sub]
	fmt.Fprintln(w, h.summary)
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "USAGE")
	fmt.Fprintln(w, "  "+h.usage)
	if sub == "list" {
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "ALIASES")
		fmt.Fprintln(w, "  ls")
	}
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "FLAGS")
	for _, f := range h.flags {
		fmt.Fprintln(w, f)
	}
	fmt.Fprintln(w, "      --format string            Output format: {json}")
	fmt.Fprintln(w, "  -q, --jq expression            Filter JSON output using a jq expression")
	fmt.Fprintln(w, "  -t, --template string          Format JSON output using a Go template")
	fmt.Fprintln(w, "  -h, --help                     Show help for command")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "NOTES")
	fmt.Fprintln(w, "  Needs github:projects:read=OWNER/NUMBER (or github:projects:write=OWNER/NUMBER")
	fmt.Fprintln(w, "  to change the project). Items from repositories you may not read show without")
	fmt.Fprintln(w, "  their content; adding an issue or pull request needs read of it.")
}
