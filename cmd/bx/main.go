package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/term"
)

const (
	exitOK           = 0
	exitError        = 1
	exitUsage        = 2
	exitMissingGrant = 4
	exitPending      = 10
	exitDeclined     = 11
	exitExpired      = 12
	exitPendingGone  = 13
)

type cliOptions struct {
	cwd           string
	getenv        gwclient.GetenvFunc
	lookupEnv     func(string) (string, bool)
	stdin         io.Reader
	stdout        io.Writer
	stderr        io.Writer
	nowFn         func() time.Time
	resolveAutoIP func(context.Context, gwclient.GetenvFunc) (string, error)
	invokedAs     string
	legacyWarner  *gwclient.LegacyWarner
	// ghTheme is set by bx gh for Bastion-routed commands on a color
	// terminal; see ghThemeProbe.
	ghTheme *ghThemeProbe
}

func (o cliOptions) envPresent(key string) bool {
	if o.lookupEnv != nil {
		_, ok := o.lookupEnv(key)
		return ok
	}
	if o.getenv != nil {
		return o.getenv(key) != ""
	}
	return false
}

func main() {
	recordInheritedIgnoredSignals()
	var sigpipeCh chan os.Signal
	if !signal.Ignored(syscall.SIGPIPE) {
		sigpipeCh = make(chan os.Signal, 1)
		signal.Notify(sigpipeCh, syscall.SIGPIPE)
	}
	ctx := context.Background()
	stop := func() {}
	var cancelSignals []os.Signal
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		if !signal.Ignored(sig) {
			cancelSignals = append(cancelSignals, sig)
		}
	}
	if len(cancelSignals) != 0 {
		ctx, stop = signal.NotifyContext(ctx, cancelSignals...)
	}
	unregister := context.AfterFunc(ctx, stop)
	code := runMainWithLookup(ctx, os.Args, "", commandGetenv, os.LookupEnv, os.Stdout, os.Stderr, time.Now)
	unregister()
	stop()
	if sigpipeCh != nil {
		signal.Stop(sigpipeCh)
	}
	os.Exit(code)
}

// isWrappedToolName reports whether name matches a tool subcommand wrapped by
// bx, so invoking bx through a symlink with that basename runs `bx <name> ...`.
func isWrappedToolName(name string) bool {
	switch name {
	case "aws", "cf", "gh", "git", "hcloud", "ssh":
		return true
	default:
		return false
	}
}

func runMain(
	ctx context.Context,
	argv []string,
	cwd string,
	getenv gwclient.GetenvFunc,
	stdout, stderr io.Writer,
	nowFn func() time.Time,
) int {
	return runMainWithLookup(ctx, argv, cwd, getenv, nil, stdout, stderr, nowFn)
}

func runMainWithLookup(
	ctx context.Context,
	argv []string,
	cwd string,
	getenv gwclient.GetenvFunc,
	lookupEnv func(string) (string, bool),
	stdout, stderr io.Writer,
	nowFn func() time.Time,
) int {
	warner := gwclient.NewLegacyWarner(stderr)
	wrappedGetenv := gwclient.WrapLegacyEnv(getenv, lookupEnv, warner)
	runArgs := func(args []string, invokedAs string) int {
		return runWithOptions(ctx, args, cliOptions{
			cwd:          cwd,
			getenv:       wrappedGetenv,
			lookupEnv:    lookupEnv,
			stdin:        os.Stdin,
			stdout:       stdout,
			stderr:       stderr,
			nowFn:        nowFn,
			invokedAs:    invokedAs,
			legacyWarner: warner,
		})
	}
	var base string
	if len(argv) > 0 {
		base = filepath.Base(argv[0])
		if base == gwclient.LegacyBinaryName {
			gwclient.WarnLegacyBinary(stderr)
		}
	}
	if err := checkGWDirSet(lookupEnv); err != nil {
		fmt.Fprintf(stderr, "bx: %s\n", err.Error())
		return exitUsage
	}
	if len(argv) == 0 {
		return runArgs(nil, "")
	}
	switch {
	case isWrappedToolName(base):
		args := make([]string, 0, len(argv))
		args = append(args, base)
		args = append(args, argv[1:]...)
		return runArgs(args, base)
	case len(argv) > 1 && argv[1] == "-Y":
		return runSignHelper(ctx, argv[1:], stderr)
	default:
		return runArgs(argv[1:], "")
	}
}

// errEmptyGWDir reports a BX_DIR (or legacy BX_DIR) that is set but empty. It
// is refused rather than treated as unset, so a launcher that meant to supply
// a private state directory never silently falls back to a workspace .bx/.bx.
var errEmptyGWDir = errors.New(gwclient.EnvDir + " is set but empty; unset it or set it to an absolute path")

func checkGWDirSet(lookupEnv func(string) (string, bool)) error {
	if lookupEnv == nil {
		return nil
	}
	if v, ok := lookupEnv(gwclient.EnvDir); ok {
		if v == "" {
			return errEmptyGWDir
		}
		return nil
	}
	if legacy, ok := gwclient.LegacyEnvAlias(gwclient.EnvDir); ok {
		if v, present := lookupEnv(legacy); present && v == "" {
			return errors.New(legacy + " is set but empty; unset it or set " + gwclient.EnvDir + " to an absolute path")
		}
	}
	return nil
}

func commandGetenv(key string) string {
	value, set := os.LookupEnv(key)
	if key == "PATH" && !set {
		return "/bin:/usr/bin"
	}
	return value
}

func run(
	ctx context.Context,
	args []string,
	cwd string,
	getenv gwclient.GetenvFunc,
	stdout, stderr io.Writer,
	nowFn func() time.Time,
) int {
	return runWithOptions(ctx, args, cliOptions{
		cwd:    cwd,
		getenv: getenv,
		stdin:  os.Stdin,
		stdout: stdout,
		stderr: stderr,
		nowFn:  nowFn,
	})
}

func runWithOptions(ctx context.Context, args []string, opts cliOptions) int {
	if opts.legacyWarner == nil {
		opts.legacyWarner = gwclient.NewLegacyWarner(opts.stderr)
	}
	opts.getenv = gwclient.WrapLegacyEnv(opts.getenv, opts.lookupEnv, opts.legacyWarner)
	if len(args) == 0 {
		printUsage(opts.stderr)
		return exitUsage
	}

	// Dispatch strictly on the first token. Fixed usage diagnostics never echo
	// raw user arguments onto stderr.
	switch args[0] {
	case "--help", "-h", "help":
		if len(args) > 1 {
			if args[0] == "help" && len(args) == 2 {
				if printTopicHelp(opts.stdout, args[1]) {
					return exitOK
				}
				fmt.Fprintln(opts.stderr, "bx: unknown help topic; run \"bx --help\" for usage")
				return exitUsage
			}
			fmt.Fprintln(opts.stderr, "bx: unexpected argument; run \"bx --help\" for usage")
			return exitUsage
		}
		printUsage(opts.stdout)
		return exitOK

	case "--version":
		if len(args) > 1 {
			fmt.Fprintln(opts.stderr, "bx: unexpected argument; run \"bx --help\" for usage")
			return exitUsage
		}
		fmt.Fprintf(opts.stdout, "bx %s\n", buildinfo.Version)
		return exitOK

	case gwclient.GitSSHInternalFlag:
		return runGitSSHHelper(ctx, args[1:], opts)

	case gwclient.AWSCredentialProcessInternalFlag, gwclient.LegacyAWSCredentialProcessInternalFlag:
		return runAWSHelper(ctx, args[1:], opts)

	case gwclient.GitHubProxyBrowserInternalFlag:
		return runGHBrowserHelper(args[1:], opts)

	default:
		cmd, ok := gwCommands[args[0]]
		if !ok {
			fmt.Fprintln(opts.stderr, "bx: unknown command; run \"bx --help\" for usage")
			return exitUsage
		}
		return cmd.run(ctx, args[1:], opts)
	}
}

// gwCommand is one public bx command: its handler and bx's own long flags
// (wrapped tools take their native flags, so they list none).
type gwCommand struct {
	run   func(context.Context, []string, cliOptions) int
	flags []string
}

// gwCommands is the public command table. Dispatch reads it, and the agent
// skill drift test (skill_test.go) checks every command and flag against
// skill/.
var gwCommands = map[string]gwCommand{
	"init":              {run: runInitCommand, flags: initFlagNames()},
	"migrate-workspace": {run: runMigrateWorkspace},
	"add":               {run: runAdd, flags: flagSpecNames(addFlagSpecs)},
	"intent":            {run: runIntent, flags: flagSpecNames(intentFlagSpecs)},
	"wait":              {run: runWait},
	"clear":             {run: runClear},
	"status":            {run: runStatus, flags: flagSpecNames(statusFlagSpecs)},
	"rm":                {run: runRm, flags: flagSpecNames(rmFlagSpecs)},
	"caps":              {run: runCaps, flags: flagSpecNames(capsFlagSpecs)},
	"docs":              {run: runDocs},
	"logs":              {run: runLogs},
	"tokenize":          {run: runTokenize, flags: tokenizeFlagNames},
	"run":               {run: runProgram},
	"skill":             {run: runSkill},
	"aws": {run: func(ctx context.Context, args []string, opts cliOptions) int {
		return runAWS(ctx, args, opts.sessionOptions(), opts.stderr)
	}},
	"hcloud": {run: func(ctx context.Context, args []string, opts cliOptions) int {
		return runHCloud(ctx, args, opts.sessionOptions(), opts.stderr)
	}},
	"cf": {run: func(ctx context.Context, args []string, opts cliOptions) int {
		return runCF(ctx, args, opts.sessionOptions(), opts.stderr)
	}},
	"ssh": {run: runSSH},
	"git": {run: runGit},
	"gh":  {run: runGH},
}

func printTopicHelp(w io.Writer, cmd string) bool {
	switch cmd {
	case "init":
		printInitUsage(w)
		return true
	case "migrate-workspace":
		printMigrateWorkspaceUsage(w)
		return true
	case "add":
		printAddUsage(w)
		return true
	case "intent":
		printIntentUsage(w)
		return true
	case "wait":
		printWaitUsage(w)
		return true
	case "clear":
		printClearUsage(w)
		return true
	case "status":
		printStatusUsage(w)
		return true
	case "rm":
		printRmUsage(w)
		return true
	case "caps":
		printCapsUsage(w)
		return true
	case "docs":
		printDocsUsage(w)
		return true
	case "logs":
		printLogsUsage(w)
		return true
	case "tokenize":
		printTokenizeUsage(w)
		return true
	case "skill":
		printSkillUsage(w)
		return true
	case "run":
		fmt.Fprintln(w, runUsage)
		fmt.Fprintln(w, "  BX_ALLOW_MISSING=1  Omit environment variables whose raw grants or stored secrets are unavailable")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Running \"bx run gh\" or \"bx run git\" starts Bastion's local HTTPS GitHub proxy")
		fmt.Fprintln(w, "(scoped read grants work for supported gh views; other operations need github:token).")
		fmt.Fprintln(w, "Explicit AWS or Hetzner selectors require Bastion, even for version checks.")
		fmt.Fprintln(w, "Local commands work offline with provider selectors and references unset.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Raw references are redeemed before exec. A child failure still spends the use,")
		fmt.Fprintln(w, "including when aws or hcloud reports a missing provider grant after launch.")
		fmt.Fprintln(w, "Request provider grants first and check remaining raw redemptions with \"bx caps --full\".")
		return true
	case "aws":
		fmt.Fprintln(w, "Usage: bx aws [<aws args>]")
		fmt.Fprintln(w, "Run the native AWS CLI with an isolated home and Bastion credentials.")
		return true
	case "ssh":
		printSSHUsage(w)
		return true
	case "hcloud":
		fmt.Fprintln(w, "Usage: bx hcloud [<hcloud args>]")
		fmt.Fprintln(w, "Run the native hcloud CLI with Bastion credentials and isolated config.")
		return true
	case "cf":
		fmt.Fprintln(w, "Usage: bx cf [<cf args>]")
		fmt.Fprintln(w, "Run the Cloudflare cf CLI with its API requests sent through Bastion.")
		fmt.Fprintln(w, "  BX_CLOUDFLARE_GRANT=<scope>@<zone>|<scope>@account  Grant to use when several are live")
		return true
	case "git":
		printGitUsage(w)
		return true
	case "gh":
		printGHRootHelp(w)
		return true
	default:
		return false
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx <command> [options]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  init [--replace]                       Enroll this workspace (commands also enroll on first use)")
	fmt.Fprintln(w, "  migrate-workspace                      Rename a legacy .gw workspace to .bx atomically")
	fmt.Fprintln(w, "  add <permission>[=<target>]...         Add permissions (granted if standing, instant, or auto-approved; else pending)")
	fmt.Fprintln(w, "  intent <text> | list | rm <id>         Submit, list, or revoke an automatic-decision intent")
	fmt.Fprintln(w, "  wait                                   Wait for the pending request to be decided")
	fmt.Fprintln(w, "  clear                                  Cancel the pending request (grants untouched)")
	fmt.Fprintln(w, "  rm <permission>[=<target>]... | --grant <id> [--grant <id> ...] | --all")
	fmt.Fprintln(w, "                                         Release active grants")
	fmt.Fprintln(w, "  status [--full | <request_id>]         List grants and requests, or check one request")
	fmt.Fprintln(w, "  caps [--full] [--json]                 Show workspace identity, catalog, and live grants")
	fmt.Fprintln(w, "  docs [<topic>]                         Show Bastion documentation (default: overview)")
	fmt.Fprintln(w, "  logs                                   Print Bastion's log of the last 24 hours (needs gateway:logs)")
	fmt.Fprintln(w, "  tokenize [--description <text>]        Store a secret from stdin and print its bxref:stored/<id>")
	fmt.Fprintln(w, "  tokenize --list                        List stored secrets you stored or hold a grant on")
	fmt.Fprintln(w, "  tokenize --delete <ref>... | --all     Delete stored secrets (needs token:delete)")
	fmt.Fprintln(w, "  run PROG [ARGS...]                     Run a program with Bastion access")
	fmt.Fprintln(w, "  skill [install <dir>]                  Print the bx agent skill, or install it as <dir>")
	fmt.Fprintln(w, "  aws [<aws args>]                       Run the AWS CLI with Bastion credentials")
	fmt.Fprintln(w, "  ssh [<ssh args>]                       Run SSH exec via Bastion or native ssh")
	fmt.Fprintln(w, "  hcloud [<hcloud args>]                 Run the hcloud CLI with Bastion credentials")
	fmt.Fprintln(w, "  cf [<cf args>]                         Run the Cloudflare cf CLI with Bastion credentials")
	fmt.Fprintln(w, "  git [<git args>]                       Run git with Bastion routing for GitHub remotes")
	fmt.Fprintln(w, "  gh [<gh args>]                         Run GitHub CLI commands via Bastion or native gh")
	fmt.Fprintln(w, "  help <command>                         Show usage for a command (use \"bx help run\" for bx run)")
	fmt.Fprintln(w, "  --help                                 Show this usage text")
	fmt.Fprintln(w, "  --version                              Show version")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exit codes:")
	fmt.Fprintln(w, "  0   Approved or command completed")
	fmt.Fprintln(w, "  1   Operational, policy, or canceled-request error")
	fmt.Fprintln(w, "  2   Invalid command or flag usage")
	fmt.Fprintln(w, "  3   Unsupported host for bx gh (github.com only)")
	fmt.Fprintln(w, "  4   No matching provider grant (or authentication required for bx gh)")
	fmt.Fprintln(w, "  10  Request is pending human approval")
	fmt.Fprintln(w, "  11  Request was declined")
	fmt.Fprintln(w, "  12  Request expired")
	fmt.Fprintln(w, "  13  Pending request is no longer available (run bx wait again)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Environment:")
	fmt.Fprintln(w, "  BX_ORIGIN               Bastion origin (https://host[:port])")
	fmt.Fprintln(w, "  BX_SERVER_CERT          Absolute path to pinned server leaf certificate PEM")
	fmt.Fprintln(w, "  BX_CLIENT_TOKEN         Bootstrap token for enrolling (exclusive with BX_CLIENT_TOKEN_FILE)")
	fmt.Fprintln(w, "  BX_CLIENT_TOKEN_FILE    Path to bootstrap token file for enrolling")
	fmt.Fprintln(w, "  BX_DIR                  Absolute path of the state directory (used exactly; no .bx search)")
	fmt.Fprintln(w, "  BX_CEILING_DIRECTORIES  Colon-separated absolute paths that stop upward .bx search")
	fmt.Fprintln(w, "  BX_AWS_TARGET           Select an AWS template or template@arn")
	fmt.Fprintln(w, "  BX_AWS_SOURCE_IP        Source IP bound to the AWS grant")
	fmt.Fprintln(w, "  BX_HCLOUD_PROJECT       Select a Hetzner project")
	fmt.Fprintln(w, "  BX_CLOUDFLARE_GRANT     Select a Cloudflare grant for bx cf (<scope>@<zone> or <scope>@account)")
	fmt.Fprintln(w, "  BX_CA_FILE              Bastion service CA file or system for bearer tools")
	fmt.Fprintln(w, "  BX_ALLOW_MISSING        Set to 1 to omit variables with unavailable raw grants or stored secrets (bx run)")
	fmt.Fprintln(w, "  BX_SSH_HOST             Optional Bastion SSH host when distinct from BX_ORIGIN")
	fmt.Fprintln(w, "  BX_KNOWN_HOSTS_FILE     Optional absolute path to pinned Bastion known_hosts file")
	fmt.Fprintln(w, "  HTTPS_PROXY / NO_PROXY  Optional HTTP/HTTPS CONNECT proxy settings")
	fmt.Fprintln(w, "  BX_PROXY_CA_FILE        Optional CA bundle for an HTTPS CONNECT proxy")
}

func printInitUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx init [--replace]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Enroll with Bastion using BX_ORIGIN, BX_SERVER_CERT, and either")
	fmt.Fprintln(w, "BX_CLIENT_TOKEN or BX_CLIENT_TOKEN_FILE. Bastion chooses the agent's")
	fmt.Fprintln(w, "name. Any bx command that needs Bastion enrolls the same way on first")
	fmt.Fprintln(w, "use, so bx init is optional. The state goes to BX_DIR, or .bx in the current")
	fmt.Fprintln(w, "directory.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "An identity Bastion accepts is kept (status: unchanged). One Bastion")
	fmt.Fprintln(w, "rejects (expired, client CA rotated, client cut off or removed) is replaced.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --replace   Also replace an enrollment for another Bastion origin, or a")
	fmt.Fprintln(w, "              rejected one found in a parent directory")
}

func printMigrateWorkspaceUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx migrate-workspace")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Rename a legacy .gw workspace directory to .bx atomically under the")
	fmt.Fprintln(w, "workspace lock and update its generation record path. Refuses if .bx")
	fmt.Fprintln(w, "already exists or if another command holds the workspace lock.")
}

func runMigrateWorkspace(ctx context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx migrate-workspace: %s; run \"bx migrate-workspace --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printMigrateWorkspaceUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) != 0 {
		fmt.Fprintln(opts.stderr, "bx migrate-workspace: unexpected positional argument; run \"bx migrate-workspace --help\" for usage")
		return exitUsage
	}
	res, err := gwclient.MigrateWorkspace(ctx, opts.cwd, opts.getenv)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "bx migrate-workspace: interrupted")
			return exitError
		}
		fmt.Fprintf(opts.stderr, "bx migrate-workspace: %s\n", gwclient.FormatClientError(err))
		return exitError
	}
	var outBuf bytes.Buffer
	fmt.Fprintf(&outBuf, "migrated: %s -> %s\n", gwclient.SanitizeDisplayText(res.FromPath), gwclient.SanitizeDisplayText(res.ToPath))
	if res.Generation != "" {
		fmt.Fprintf(&outBuf, "generation: %s\n", gwclient.SanitizeDisplayText(res.Generation))
	}
	if res.ExplicitSelector {
		fmt.Fprintf(&outBuf, "next: set %s=%s and unset GW_DIR, or unset both to use discovery\n",
			gwclient.EnvDir, gwclient.SanitizeDisplayText(res.ToPath))
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx migrate-workspace", outBuf.Bytes(), "workspace was migrated") {
		return exitError
	}
	return exitOK
}

// newInitFlagSet returns the bx init flag set and its --replace value.
func newInitFlagSet() (*flag.FlagSet, *bool) {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	replace := fs.Bool("replace", false, "replace an enrollment for another origin or in a parent directory")
	return fs, replace
}

func initFlagNames() []string {
	fs, _ := newInitFlagSet()
	var names []string
	fs.VisitAll(func(f *flag.Flag) { names = append(names, f.Name) })
	return names
}

func runInitCommand(ctx context.Context, args []string, opts cliOptions) int {
	return runInitWithWarner(ctx, args, opts.cwd, opts.getenv, opts.stdout, opts.stderr, opts.nowFn, opts.legacyWarner)
}

func runInitWithWarner(
	ctx context.Context,
	args []string,
	cwd string,
	getenv gwclient.GetenvFunc,
	stdout, stderr io.Writer,
	nowFn func() time.Time,
	warner *gwclient.LegacyWarner,
) int {
	if warner == nil {
		warner = gwclient.NewLegacyWarner(stderr)
	}
	getenv = gwclient.WrapLegacyEnv(getenv, nil, warner)
	fs, replace := newInitFlagSet()

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printInitUsage(stdout)
			return exitOK
		}
		fmt.Fprintln(stderr, "bx init: invalid flags; run \"bx init --help\" for usage")
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "bx init: unexpected positional argument; run \"bx init --help\" for usage")
		return exitUsage
	}

	res, err := gwclient.Init(ctx, gwclient.InitOptions{
		Cwd:          cwd,
		Replace:      *replace,
		Getenv:       getenv,
		Now:          nowFn,
		Warnings:     stderr,
		LegacyWarner: warner,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "bx init: interrupted")
			return exitError
		}
		fmt.Fprintf(stderr, "bx init: %s\n", gwclient.FormatClientError(err))
		return exitError
	}

	if res.Outcome == gwclient.InitReplaced {
		fmt.Fprintln(stderr, gwclient.EnrollmentNotice(res))
	}
	var outBuf bytes.Buffer
	fmt.Fprintf(&outBuf, "status: %s\n", initStatus(res.Outcome))
	fmt.Fprintf(&outBuf, "name: %s\n", gwclient.SanitizeDisplayText(res.Name))
	fmt.Fprintf(&outBuf, "client: %s\n", gwclient.SanitizeDisplayText(res.Client))
	fmt.Fprintf(&outBuf, "origin: %s\n", gwclient.SanitizeDisplayText(res.Origin))
	fmt.Fprintf(&outBuf, "principal_id: %s\n", gwclient.SanitizeDisplayText(res.PrincipalID))
	fmt.Fprintf(&outBuf, "workspace: %s\n", gwclient.SanitizeDisplayText(res.WorkspacePath))
	fmt.Fprintf(&outBuf, "not_after: %s\n", res.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(&outBuf, "enrollment_expires_at: %s\n", res.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	if !writeCheckedOutput(stdout, stderr, "bx init", outBuf.Bytes(), "enrollment was saved locally") {
		return exitError
	}
	return exitOK
}

// initStatus names an InitOutcome in bx init's output.
func initStatus(o gwclient.InitOutcome) string {
	switch o {
	case gwclient.InitKept:
		return "unchanged"
	case gwclient.InitReplaced:
		return "replaced"
	default:
		return "enrolled"
	}
}

func writeCheckedOutput(stdout, stderr io.Writer, prefix string, data []byte, committedNote string) bool {
	if _, err := stdout.Write(data); err != nil {
		if committedNote != "" {
			fmt.Fprintf(stderr, "%s: write output: %s (%s; run \"bx status\" to inspect)\n",
				prefix, gwclient.FormatClientError(err), committedNote)
		} else {
			fmt.Fprintf(stderr, "%s: write output: %s\n", prefix, gwclient.FormatClientError(err))
		}
		return false
	}
	return true
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	return ok && f != nil && term.IsTerminal(int(f.Fd()))
}
