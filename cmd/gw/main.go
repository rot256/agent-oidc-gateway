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
	// ghTheme is set by gw gh for gateway-routed commands on a color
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
// gw, so invoking gw through a symlink with that basename runs `gw <name> ...`.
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
	runArgs := func(args []string, invokedAs string) int {
		return runWithOptions(ctx, args, cliOptions{
			cwd:       cwd,
			getenv:    getenv,
			lookupEnv: lookupEnv,
			stdin:     os.Stdin,
			stdout:    stdout,
			stderr:    stderr,
			nowFn:     nowFn,
			invokedAs: invokedAs,
		})
	}
	if err := checkGWDirSet(lookupEnv); err != nil {
		fmt.Fprintf(stderr, "gw: %s\n", errEmptyGWDir.Error())
		return exitUsage
	}
	if len(argv) == 0 {
		return runArgs(nil, "")
	}
	base := filepath.Base(argv[0])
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

// errEmptyGWDir reports a GW_DIR that is set but empty. It is refused rather
// than treated as unset, so a launcher that meant to supply a private state
// directory never silently falls back to a workspace .gw.
var errEmptyGWDir = errors.New(gwclient.EnvDir + " is set but empty; unset it or set it to an absolute path")

func checkGWDirSet(lookupEnv func(string) (string, bool)) error {
	if lookupEnv == nil {
		return nil
	}
	if v, ok := lookupEnv(gwclient.EnvDir); ok && v == "" {
		return errEmptyGWDir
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
				fmt.Fprintln(opts.stderr, "gw: unknown help topic; run \"gw --help\" for usage")
				return exitUsage
			}
			fmt.Fprintln(opts.stderr, "gw: unexpected argument; run \"gw --help\" for usage")
			return exitUsage
		}
		printUsage(opts.stdout)
		return exitOK

	case "--version":
		if len(args) > 1 {
			fmt.Fprintln(opts.stderr, "gw: unexpected argument; run \"gw --help\" for usage")
			return exitUsage
		}
		fmt.Fprintf(opts.stdout, "gw %s\n", buildinfo.Version)
		return exitOK

	case gwclient.GitSSHInternalFlag:
		return runGitSSHHelper(ctx, args[1:], opts)

	case gwclient.AWSCredentialProcessInternalFlag:
		return runAWSHelper(ctx, args[1:], opts)

	default:
		cmd, ok := gwCommands[args[0]]
		if !ok {
			fmt.Fprintln(opts.stderr, "gw: unknown command; run \"gw --help\" for usage")
			return exitUsage
		}
		return cmd.run(ctx, args[1:], opts)
	}
}

// gwCommand is one public gw command: its handler and gw's own long flags
// (wrapped tools take their native flags, so they list none).
type gwCommand struct {
	run   func(context.Context, []string, cliOptions) int
	flags []string
}

// gwCommands is the public command table. Dispatch reads it, and the agent
// skill drift test (skill_test.go) checks every command and flag against
// skill/.
var gwCommands = map[string]gwCommand{
	"init":     {run: runInitCommand, flags: initFlagNames()},
	"add":      {run: runAdd, flags: flagSpecNames(addFlagSpecs)},
	"wait":     {run: runWait},
	"clear":    {run: runClear},
	"status":   {run: runStatus, flags: flagSpecNames(statusFlagSpecs)},
	"rm":       {run: runRm, flags: flagSpecNames(rmFlagSpecs)},
	"caps":     {run: runCaps, flags: flagSpecNames(capsFlagSpecs)},
	"docs":     {run: runDocs},
	"logs":     {run: runLogs},
	"tokenize": {run: runTokenize, flags: tokenizeFlagNames},
	"run":      {run: runProgram},
	"skill":    {run: runSkill},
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
	case "add":
		printAddUsage(w)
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
		fmt.Fprintln(w, "  GW_ALLOW_MISSING=1  Omit environment variables whose raw grants or stored secrets are unavailable")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Explicit AWS or Hetzner selectors require the gateway, even for version checks.")
		fmt.Fprintln(w, "Local commands work offline with provider selectors and references unset.")
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Raw references are redeemed before exec. A child failure still spends the use,")
		fmt.Fprintln(w, "including when aws or hcloud reports a missing provider grant after launch.")
		fmt.Fprintln(w, "Request provider grants first and check remaining raw redemptions with \"gw caps --full\".")
		return true
	case "aws":
		fmt.Fprintln(w, "Usage: gw aws [<aws args>]")
		fmt.Fprintln(w, "Run the native AWS CLI with an isolated home and gateway credentials.")
		return true
	case "ssh":
		printSSHUsage(w)
		return true
	case "hcloud":
		fmt.Fprintln(w, "Usage: gw hcloud [<hcloud args>]")
		fmt.Fprintln(w, "Run the native hcloud CLI with gateway credentials and isolated config.")
		return true
	case "cf":
		fmt.Fprintln(w, "Usage: gw cf [<cf args>]")
		fmt.Fprintln(w, "Run the Cloudflare cf CLI with its API requests sent through the gateway.")
		fmt.Fprintln(w, "  GW_CLOUDFLARE_GRANT=<scope>@<zone>|<scope>@account  Grant to use when several are live")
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
	fmt.Fprintln(w, "Usage: gw <command> [options]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  init [--replace]                       Enroll this workspace (commands also enroll on first use)")
	fmt.Fprintln(w, "  add <permission>[=<target>]...         Add permissions to the pending request (or start one)")
	fmt.Fprintln(w, "  wait                                   Wait for the pending request to be decided")
	fmt.Fprintln(w, "  clear                                  Cancel the pending request (grants untouched)")
	fmt.Fprintln(w, "  rm <permission>[=<target>]... | --grant <id> [--grant <id> ...] | --all")
	fmt.Fprintln(w, "                                         Release active grants")
	fmt.Fprintln(w, "  status [<request_id>]                  List grants and requests, or check one request")
	fmt.Fprintln(w, "  caps [--json]                          Show workspace identity, catalog, and live grants")
	fmt.Fprintln(w, "  docs [<topic>]                         Show gateway documentation (default: overview)")
	fmt.Fprintln(w, "  logs                                   Print the gateway's log of the last 24 hours (needs gateway:logs)")
	fmt.Fprintln(w, "  tokenize [--description <text>]        Store a secret from stdin and print its gwref:stored/<id>")
	fmt.Fprintln(w, "  tokenize --list                        List stored secrets you stored or hold a grant on")
	fmt.Fprintln(w, "  tokenize --delete <ref>... | --all     Delete stored secrets (needs token:delete)")
	fmt.Fprintln(w, "  run PROG [ARGS...]                     Run a program with gateway access")
	fmt.Fprintln(w, "  skill [install <dir>]                  Print the gw agent skill, or install it as <dir>")
	fmt.Fprintln(w, "  aws [<aws args>]                       Run the AWS CLI with gateway credentials")
	fmt.Fprintln(w, "  ssh [<ssh args>]                       Run SSH exec via the gateway or native ssh")
	fmt.Fprintln(w, "  hcloud [<hcloud args>]                 Run the hcloud CLI with gateway credentials")
	fmt.Fprintln(w, "  cf [<cf args>]                         Run the Cloudflare cf CLI with gateway credentials")
	fmt.Fprintln(w, "  git [<git args>]                       Run git with gateway routing for GitHub remotes")
	fmt.Fprintln(w, "  gh [<gh args>]                         Run GitHub CLI commands via the gateway or native gh")
	fmt.Fprintln(w, "  --help                                 Show this usage text")
	fmt.Fprintln(w, "  --version                              Show version")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exit codes:")
	fmt.Fprintln(w, "  0   Approved or command completed")
	fmt.Fprintln(w, "  1   Operational, policy, or canceled-request error")
	fmt.Fprintln(w, "  2   Invalid command or flag usage")
	fmt.Fprintln(w, "  3   Unsupported host for gw gh (github.com only)")
	fmt.Fprintln(w, "  4   No matching provider grant (or authentication required for gw gh)")
	fmt.Fprintln(w, "  10  Request is pending human approval")
	fmt.Fprintln(w, "  11  Request was declined")
	fmt.Fprintln(w, "  12  Request expired")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Environment:")
	fmt.Fprintln(w, "  GW_ORIGIN               Gateway origin (https://host[:port])")
	fmt.Fprintln(w, "  GW_SERVER_CERT          Absolute path to pinned server leaf certificate PEM")
	fmt.Fprintln(w, "  GW_CLIENT_TOKEN         Bootstrap token for enrolling (exclusive with GW_CLIENT_TOKEN_FILE)")
	fmt.Fprintln(w, "  GW_CLIENT_TOKEN_FILE    Path to bootstrap token file for enrolling")
	fmt.Fprintln(w, "  GW_DIR                  Absolute path of the state directory (used exactly; no .gw search)")
	fmt.Fprintln(w, "  GW_CEILING_DIRECTORIES  Colon-separated absolute paths that stop upward .gw search")
	fmt.Fprintln(w, "  GW_AWS_TARGET           Select an AWS template or template@arn")
	fmt.Fprintln(w, "  GW_AWS_SOURCE_IP        Source IP bound to the AWS grant")
	fmt.Fprintln(w, "  GW_HCLOUD_PROJECT       Select a Hetzner project")
	fmt.Fprintln(w, "  GW_CLOUDFLARE_GRANT     Select a Cloudflare grant for gw cf (<scope>@<zone> or <scope>@account)")
	fmt.Fprintln(w, "  GW_CA_FILE              Gateway service CA file or system for bearer tools")
	fmt.Fprintln(w, "  GW_ALLOW_MISSING        Set to 1 to omit variables with unavailable raw grants or stored secrets (gw run)")
	fmt.Fprintln(w, "  GW_SSH_HOST             Optional gateway SSH host when distinct from GW_ORIGIN")
	fmt.Fprintln(w, "  GW_KNOWN_HOSTS_FILE     Optional absolute path to pinned gateway known_hosts file")
	fmt.Fprintln(w, "  HTTPS_PROXY / NO_PROXY  Optional HTTP/HTTPS CONNECT proxy settings")
	fmt.Fprintln(w, "  GW_PROXY_CA_FILE        Optional CA bundle for an HTTPS CONNECT proxy")
}

func printInitUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw init [--replace]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Enroll with the gateway using GW_ORIGIN, GW_SERVER_CERT, and either")
	fmt.Fprintln(w, "GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE. The gateway chooses the agent's")
	fmt.Fprintln(w, "name. Any gw command that needs the gateway enrolls the same way on first")
	fmt.Fprintln(w, "use, so gw init is optional. The state goes to GW_DIR, or .gw in the current")
	fmt.Fprintln(w, "directory.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "An identity the gateway accepts is kept (status: unchanged). One the gateway")
	fmt.Fprintln(w, "rejects (expired, client CA rotated, client cut off or removed) is replaced.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --replace   Also replace an enrollment for another gateway origin, or a")
	fmt.Fprintln(w, "              rejected one found in a parent directory")
}

// newInitFlagSet returns the gw init flag set and its --replace value.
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
	return runInit(ctx, args, opts.cwd, opts.getenv, opts.stdout, opts.stderr, opts.nowFn)
}

func runInit(
	ctx context.Context,
	args []string,
	cwd string,
	getenv gwclient.GetenvFunc,
	stdout, stderr io.Writer,
	nowFn func() time.Time,
) int {
	fs, replace := newInitFlagSet()

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printInitUsage(stdout)
			return exitOK
		}
		fmt.Fprintln(stderr, "gw init: invalid flags; run \"gw init --help\" for usage")
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "gw init: unexpected positional argument; run \"gw init --help\" for usage")
		return exitUsage
	}

	res, err := gwclient.Init(ctx, gwclient.InitOptions{
		Cwd:      cwd,
		Replace:  *replace,
		Getenv:   getenv,
		Now:      nowFn,
		Warnings: stderr,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "gw init: interrupted")
			return exitError
		}
		fmt.Fprintf(stderr, "gw init: %s\n", gwclient.FormatClientError(err))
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
	if !writeCheckedOutput(stdout, stderr, "gw init", outBuf.Bytes(), "enrollment was saved locally") {
		return exitError
	}
	return exitOK
}

// initStatus names an InitOutcome in gw init's output.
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
			fmt.Fprintf(stderr, "%s: write output: %s (%s; run \"gw status\" to inspect)\n",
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
