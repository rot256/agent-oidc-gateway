package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/spf13/pflag"
)

// ghUnsupportedError is an invocation gw gh cannot serve through the
// gateway: a flag, form or mode the gateway has no operation for. gw gh
// never runs native gh for it (native gh has no credentials of its own and
// would only look like the real thing); it fails with this error, naming
// what is unsupported and what to run instead.
type ghUnsupportedError struct {
	Command     string // the gh command, such as "repo create"
	What        string // what is unsupported, such as "--clone"
	Alternative string // the supported alternative, as a sentence
}

func (e *ghUnsupportedError) Error() string {
	msg := e.What + " is not supported through the gateway"
	if e.Alternative != "" {
		msg += ". " + e.Alternative
	}
	return msg
}

// exitGHUnsupported is gw gh's exit status for a ghUnsupportedError: 1,
// as gh exits for a usage error.
const exitGHUnsupported = exitGHError

// reportGHUnsupported prints err and returns exitGHUnsupported. It is the
// one way gw gh refuses what the gateway cannot serve.
func reportGHUnsupported(stderr io.Writer, err *ghUnsupportedError) int {
	fmt.Fprintf(stderr, "gw gh %s: %s\n", err.Command, gwclient.SanitizeDisplayText(err.Error()))
	return exitGHUnsupported
}

// ghRepoCreateFlags holds gh 2.107.0's `repo create` flags.
type ghRepoCreateFlags struct {
	description        string
	homepage           string
	team               string
	template           string
	public             bool
	private            bool
	internal           bool
	gitignore          string
	license            string
	source             string
	remote             string
	push               bool
	clone              bool
	disableIssues      bool
	disableWiki        bool
	includeAllBranches bool
	addReadme          bool
	hashAlgorithm      string
	confirm            bool
	enableIssues       bool
	enableWiki         bool
}

// registerGHRepoCreateFlags registers cli/cli v2.107.0
// pkg/cmd/repo/create/create.go#L205-L230, deprecated flags included. -h
// is --homepage there, so --help has no shorthand.
func registerGHRepoCreateFlags(fs *pflag.FlagSet, f *ghRepoCreateFlags) {
	fs.StringVarP(&f.description, "description", "d", "", "")
	fs.StringVarP(&f.homepage, "homepage", "h", "", "")
	fs.StringVarP(&f.team, "team", "t", "", "")
	fs.StringVarP(&f.template, "template", "p", "", "")
	fs.BoolVar(&f.public, "public", false, "")
	fs.BoolVar(&f.private, "private", false, "")
	fs.BoolVar(&f.internal, "internal", false, "")
	fs.StringVarP(&f.gitignore, "gitignore", "g", "", "")
	fs.StringVarP(&f.license, "license", "l", "", "")
	fs.StringVarP(&f.source, "source", "s", "", "")
	fs.StringVarP(&f.remote, "remote", "r", "", "")
	fs.BoolVar(&f.push, "push", false, "")
	fs.BoolVarP(&f.clone, "clone", "c", false, "")
	fs.BoolVar(&f.disableIssues, "disable-issues", false, "")
	fs.BoolVar(&f.disableWiki, "disable-wiki", false, "")
	fs.BoolVar(&f.includeAllBranches, "include-all-branches", false, "")
	fs.BoolVar(&f.addReadme, "add-readme", false, "")
	ghStringEnumFlag(fs, &f.hashAlgorithm, "hash-algorithm", "", "", []string{"sha1", "sha256"})
	fs.BoolVarP(&f.confirm, "confirm", "y", false, "")
	fs.BoolVar(&f.enableIssues, "enable-issues", true, "")
	fs.BoolVar(&f.enableWiki, "enable-wiki", true, "")
	_ = fs.MarkDeprecated("confirm", "Pass any argument to skip confirmation prompt")
	_ = fs.MarkDeprecated("enable-issues", "Disable issues with `--disable-issues`")
	_ = fs.MarkDeprecated("enable-wiki", "Disable wiki with `--disable-wiki`")
}

func printGHRepoCreateHelp(w io.Writer) {
	fmt.Fprintln(w, "Create a new GitHub repository through the gateway.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "USAGE")
	fmt.Fprintln(w, "  gw gh repo create <owner/name> (--public | --private | --internal) [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "ALIASES")
	fmt.Fprintln(w, "  new")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "FLAGS")
	fmt.Fprintln(w, "      --add-readme               Add a README file to the new repository")
	fmt.Fprintln(w, "  -d, --description string       Description of the repository")
	fmt.Fprintln(w, "      --disable-issues           Disable issues in the new repository")
	fmt.Fprintln(w, "      --disable-wiki             Disable wiki in the new repository")
	fmt.Fprintln(w, "  -g, --gitignore string         Specify a gitignore template for the repository")
	fmt.Fprintln(w, "      --hash-algorithm string    Git object hash algorithm for the new repository: {sha1|sha256}")
	fmt.Fprintln(w, "  -h, --homepage URL             Repository home page URL")
	fmt.Fprintln(w, "      --include-all-branches     Include all branches from template repository")
	fmt.Fprintln(w, "      --internal                 Make the new repository internal")
	fmt.Fprintln(w, "  -l, --license string           Specify an Open Source License for the repository")
	fmt.Fprintln(w, "      --private                  Make the new repository private")
	fmt.Fprintln(w, "      --public                   Make the new repository public")
	fmt.Fprintln(w, "  -t, --team name                The name of the organization team to be granted access")
	fmt.Fprintln(w, "  -p, --template repository      Make the new repository based on a template repository (owner/name)")
	fmt.Fprintln(w, "      --help                     Show help for command")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "PERMISSION")
	fmt.Fprintln(w, "  github:repos:create=OWNER/NAME[ public|private|internal][ template=OWNER/REPO][ init]")
	fmt.Fprintln(w, "  (init: --add-readme, --license or --gitignore). A template also needs")
	fmt.Fprintln(w, "  github:contents:read on it. Creating gives no access to the new repository.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Interactive mode, a name without OWNER/, --clone and --source/--push/--remote")
	fmt.Fprintln(w, "are not supported through the gateway and fail without running native gh.")
}

// runGHRepoCreate runs `gh repo create` through the gateway, matching gh
// 2.107.0 (pkg/cmd/repo/create) for its non-interactive forms. args are
// the arguments after `repo create`.
func runGHRepoCreate(ctx context.Context, args []string, opts cliOptions) int {
	unsupported := func(what, alternative string) int {
		return reportGHUnsupported(opts.stderr, &ghUnsupportedError{Command: "repo create", What: what, Alternative: alternative})
	}
	pf := newGHSubcommandFlagSet("repo", "create")
	f := &pf.repoCreate
	var deprecations bytes.Buffer
	pf.fs.SetOutput(&deprecations)
	err := pf.fs.Parse(args)
	// cobra prints a deprecated flag's notice while parsing, before anything else.
	_, _ = opts.stderr.Write(deprecations.Bytes())
	if err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return emitGHHelp(opts, printGHRepoCreateHelp)
		}
		// gh's flag parse error message (cobra follows it with usage).
		fmt.Fprintln(opts.stderr, err.Error())
		return exitGHError
	}
	if pf.help {
		return emitGHHelp(opts, printGHRepoCreateHelp)
	}
	pos := pf.fs.Args()
	if len(pos) > 1 {
		// cobra.MaximumNArgs(1)
		fmt.Fprintf(opts.stderr, "accepts at most 1 arg(s), received %d\n", len(pos))
		return exitGHError
	}

	ioState := detectGHIO(opts)
	isTTY := ioState.stdoutTTY || opts.envPresent("GH_FORCE_TTY")
	canPrompt := isTTY && ioState.stdinTTY && !opts.envPresent("GH_PROMPT_DISABLED")
	refuse := func(msg string) int {
		fmt.Fprintln(opts.stderr, msg)
		return exitGHError
	}

	// cli/cli v2.107.0 pkg/cmd/repo/create/create.go RunE, in its order.
	name := ""
	if len(pos) == 1 {
		name = pos[0]
	}
	if len(pos) == 0 && pf.fs.NFlag() == 0 {
		if !canPrompt {
			return refuse("at least one argument required in non-interactive mode")
		}
		return unsupported("Interactive mode", "Name the repository and its visibility, for example: gw gh repo create OWNER/NAME --private")
	}
	visibility := ""
	switch countTrue(f.public, f.private, f.internal) {
	case 0:
		return refuse("`--public`, `--private`, or `--internal` required when not running interactively")
	case 1:
		switch {
		case f.public:
			visibility = githubpolicy.VisibilityPublic
		case f.private:
			visibility = githubpolicy.VisibilityPrivate
		default:
			visibility = githubpolicy.VisibilityInternal
		}
	default:
		return refuse("expected exactly one of `--public`, `--private`, or `--internal`")
	}
	if f.source == "" {
		switch {
		case f.remote != "":
			return refuse("the `--remote` option can only be used with `--source`")
		case f.push:
			return refuse("the `--push` option can only be used with `--source`")
		case name == "":
			return refuse("name argument required to create new remote repository")
		}
	} else if f.clone || f.gitignore != "" || f.license != "" || f.template != "" {
		return refuse("the `--source` option is not supported with `--clone`, `--template`, `--license`, or `--gitignore`")
	}
	if f.template != "" && (f.gitignore != "" || f.license != "") {
		return refuse(".gitignore and license templates are not added when template is provided")
	}
	if f.template != "" && f.addReadme {
		return refuse("the `--add-readme` option is not supported with `--template`")
	}
	hash := strings.ToLower(f.hashAlgorithm)
	if f.template != "" && hash != "" {
		return refuse("the `--hash-algorithm` option is not supported with `--template`")
	}
	disableIssues, disableWiki := f.disableIssues, f.disableWiki
	if pf.changed("enable-issues") {
		disableIssues = !f.enableIssues
	}
	if pf.changed("enable-wiki") {
		disableWiki = !f.enableWiki
	}
	if f.template != "" && f.team != "" {
		return refuse("the `--template` option is not supported with `--team`")
	}
	if f.template == "" && f.includeAllBranches {
		return refuse("the `--include-all-branches` option is only supported when using `--template`")
	}

	// What gh would do next that the gateway cannot.
	switch {
	case f.source != "":
		return unsupported("--source", "Create the repository without --source, then add it as a remote and push with gw git (pushing needs github:contents:write on it)")
	case f.clone:
		return unsupported("--clone", "Create the repository without --clone, then clone it with gw git clone https://github.com/OWNER/NAME.git (cloning needs github:contents:read on it)")
	case !strings.Contains(name, "/"):
		return unsupported("A repository name without OWNER/", "Name the owner: gw gh repo create OWNER/"+name)
	case f.template != "" && !strings.Contains(f.template, "/"):
		return unsupported("A template without OWNER/", "Name the template's owner: --template OWNER/"+f.template)
	case f.template != "" && visibility == githubpolicy.VisibilityInternal:
		return unsupported("--internal with --template", "Use --private or --public with --template")
	}
	repo, err := gwclient.ResolveGitHubRepoSpec(name, opts.getenv)
	var hostErr *gwclient.NonGitHubHostError
	_, repoName, _ := strings.Cut(repo, "/")
	switch {
	case errors.As(err, &hostErr):
		return reportUnsupportedGHHost(opts.stderr, hostErr)
	case err != nil:
		// gh accepts any non-empty OWNER/REPO or HOST/OWNER/REPO parts
		// (go-gh v2 pkg/repository Parse); GitHub then rewrites a name it
		// does not keep, and has no such account for an invalid owner.
		parts := strings.SplitN(name, "/", 4)
		if strings.Contains(name, ":") || len(parts) < 2 || len(parts) > 3 || slices.Contains(parts, "") {
			return refuse(fmt.Sprintf("argument error: expected the \"[HOST/]OWNER/REPO\" format, got %q", name))
		}
		repoOwner := parts[len(parts)-2]
		repoName = parts[len(parts)-1]
		if githubpolicy.ValidRepoName(repoName) {
			return unsupported(fmt.Sprintf("The owner %q", repoOwner), "Name a GitHub account: letters, digits and '-'")
		}
	}
	if !githubpolicy.ValidRepoName(repoName) {
		return unsupported(fmt.Sprintf("The repository name %q", repoName), "GitHub would rename it; use only letters, digits, '.', '-' and '_'")
	}
	template := ""
	if f.template != "" {
		template, err = gwclient.ResolveGitHubRepoSpec(f.template, opts.getenv)
		switch {
		case errors.As(err, &hostErr):
			return reportUnsupportedGHHost(opts.stderr, hostErr)
		case err != nil:
			return refuse(fmt.Sprintf("argument error: expected the \"[HOST/]OWNER/REPO\" format, got %q", f.template))
		}
	}
	// gh 2.107.0 asks a color terminal for its theme at startup; gw asks
	// once it commits to the gateway, as runGH does.
	if ioState.cs.enabled {
		if fd, ok := opts.stdout.(fdProvider); ok {
			term := ""
			if opts.getenv != nil {
				term = opts.getenv("TERM")
			}
			probe := newGHThemeProbe(int(fd.Fd()), term)
			opts.ghTheme = probe
			opts.stdout = ghThemeTriggerWriter{w: opts.stdout, probe: probe}
			opts.stderr = ghThemeTriggerWriter{w: opts.stderr, probe: probe}
		}
	}

	var res githubapi.RepoCreateResult
	if code := callGHGateway(ctx, opts, githubapi.RepoCreate, githubapi.RepoCreateInput{
		Repo:               repo,
		Visibility:         visibility,
		Description:        f.description,
		Homepage:           f.homepage,
		Team:               f.team,
		Template:           template,
		IncludeAllBranches: f.includeAllBranches,
		DisableIssues:      disableIssues,
		DisableWiki:        disableWiki,
		AddReadme:          f.addReadme,
		LicenseTemplate:    f.license,
		GitignoreTemplate:  f.gitignore,
		HashAlgorithm:      hash,
	}, &res); code != exitOK {
		return code
	}

	full := gwclient.SanitizeDisplayText(res.Owner + "/" + res.Name)
	url := gwclient.SanitizeDisplayText(res.HTMLURL)
	out := url + "\n"
	if isTTY {
		// go-gh term.FromEnv: color is forced by CLICOLOR_FORCE, turned off
		// by NO_COLOR or CLICOLOR=0, and otherwise on for a terminal.
		color := !ghColorDisabled(opts)
		if !opts.envPresent("GH_FORCE_TTY") {
			color = ghColorForced(opts) || color && ioState.stdoutTTY
		}
		cs := ghColorScheme{enabled: color}
		out = fmt.Sprintf("%s Created repository %s on github.com\n  %s\n", cs.successIcon(), full, url)
	}
	if !writeCheckedGHOutput(opts.stdout, opts.stderr, "gw gh repo create", []byte(out), "repository "+full+" was created on GitHub") {
		return exitGHError
	}
	fmt.Fprintf(opts.stderr, "gw gh repo create: github:repos:create gives no access to %s; reading and pushing it need grants or standing access as for any repository (see gw caps).\n", full)
	return exitOK
}

// ghColorDisabled and ghColorForced are go-gh v2 pkg/term IsColorDisabled
// and IsColorForced.
func ghColorDisabled(opts cliOptions) bool {
	return ghEnv(opts, "NO_COLOR") != "" || ghEnv(opts, "CLICOLOR") == "0"
}

func ghColorForced(opts cliOptions) bool {
	v := ghEnv(opts, "CLICOLOR_FORCE")
	return v != "" && v != "0"
}

func ghEnv(opts cliOptions, key string) string {
	if opts.getenv == nil {
		return ""
	}
	return opts.getenv(key)
}
