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

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	exitOK           = 0
	exitError        = 1
	exitUsage        = 2
	exitMissingGrant = 4
	exitPending      = 10
	exitDeclined     = 11
	exitExpired      = 12
)

type cliOptions struct {
	cwd           string
	getenv        gwclient.GetenvFunc
	stdin         io.Reader
	stdout        io.Writer
	stderr        io.Writer
	nowFn         func() time.Time
	resolveAutoIP func(context.Context, gwclient.GetenvFunc) (string, error)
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
	code := runMain(ctx, os.Args, "", commandGetenv, os.Stdout, os.Stderr, time.Now)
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
	case "aws", "gh", "git", "hcloud", "ssh":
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
	if len(argv) == 0 {
		return run(ctx, nil, cwd, getenv, stdout, stderr, nowFn)
	}
	base := filepath.Base(argv[0])
	switch {
	case isWrappedToolName(base):
		args := make([]string, 0, len(argv))
		args = append(args, base)
		args = append(args, argv[1:]...)
		return run(ctx, args, cwd, getenv, stdout, stderr, nowFn)
	case len(argv) > 1 && argv[1] == "-Y":
		return runSignHelper(ctx, argv[1:], stderr)
	default:
		return run(ctx, argv[1:], cwd, getenv, stdout, stderr, nowFn)
	}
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

	case "run":
		return runProgram(ctx, args[1:], opts)

	case "aws":
		return runAWS(ctx, args[1:], opts.sessionOptions(), opts.stderr)

	case "hcloud":
		return runHCloud(ctx, args[1:], opts.sessionOptions(), opts.stderr)

	case "ssh":
		return runSSH(ctx, args[1:], opts)

	case "git":
		return runGit(ctx, args[1:], opts)

	case gwclient.GitSSHInternalFlag:
		return runGitSSHHelper(ctx, args[1:], opts)

	case gwclient.AWSCredentialProcessInternalFlag:
		return runAWSHelper(ctx, args[1:], opts)

	case "gh":
		return runGH(ctx, args[1:], opts)

	case "ci-log":
		return runCILog(ctx, args[1:], opts)

	case "env":
		if len(args) >= 2 {
			switch args[1] {
			case "token":
				return runTokenEnv(ctx, args[2:], opts)
			case "hcloud":
				return runHCloudEnv(ctx, args[2:], opts)
			case "aws":
				return runAWSEnv(ctx, args[1:], opts.sessionOptions(), opts.stdout, opts.stderr)
			}
		}
		printProviderUsage(opts.stderr, "env")
		return exitUsage

	case "init":
		return runInit(ctx, args[1:], opts.cwd, opts.getenv, opts.stdout, opts.stderr, opts.nowFn)

	case "request":
		return runRequest(ctx, args[1:], opts)

	case "status":
		return runStatus(ctx, args[1:], opts)

	case "release":
		return runRelease(ctx, args[1:], opts)

	case "caps":
		return runCaps(ctx, args[1:], opts)

	case "docs":
		return runDocs(ctx, args[1:], opts)

	case "tokenize":
		return runTokenize(ctx, args[1:], opts)

	default:
		fmt.Fprintln(opts.stderr, "gw: unknown command; run \"gw --help\" for usage")
		return exitUsage
	}
}

func printTopicHelp(w io.Writer, cmd string) bool {
	switch cmd {
	case "init":
		printInitUsage(w)
		return true
	case "request":
		printRequestUsage(w)
		return true
	case "status":
		printStatusUsage(w)
		return true
	case "release":
		printReleaseUsage(w)
		return true
	case "caps":
		printCapsUsage(w)
		return true
	case "docs":
		printDocsUsage(w)
		return true
	case "tokenize":
		printTokenizeUsage(w)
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
		fmt.Fprintln(w, "Request provider grants first and check remaining raw redemptions with \"gw caps\".")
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
	case "git":
		printGitUsage(w)
		return true
	case "gh":
		printGHRootHelp(w)
		return true
	case "ci-log":
		printCILogUsage(w)
		return true
	case "env":
		printProviderUsage(w, cmd)
		return true
	default:
		return false
	}
}

func printProviderUsage(w io.Writer, verb string) {
	printAWSUsage(w, verb)
	fmt.Fprintln(w, hcloudEnvUsage)
	fmt.Fprintln(w, tokenEnvUsage)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw <command> [options]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  init [--name <slug>]                   Enroll this workspace with the gateway")
	fmt.Fprintln(w, "  request <permission>[=<target>]...     Request access from the gateway")
	fmt.Fprintln(w, "  status [<request_id>] [--wait]         List grants and requests, or check one request")
	fmt.Fprintln(w, "  release <permission>[=<target>]... | --grant <id> [--grant <id> ...] | --all")
	fmt.Fprintln(w, "                                         Release grants or cancel pending requests")
	fmt.Fprintln(w, "  caps [--json]                          Show workspace identity, catalog, and live grants")
	fmt.Fprintln(w, "  docs [<topic>]                         Show gateway documentation (default: overview)")
	fmt.Fprintln(w, "  tokenize                               Store a secret from stdin in gateway memory")
	fmt.Fprintln(w, "  tokenize --delete <ref>... | --all     Delete stored secrets from gateway memory")
	fmt.Fprintln(w, "  run PROG [ARGS...]                     Run a program with gateway access")
	fmt.Fprintln(w, "  aws [<aws args>]                       Run the AWS CLI with gateway credentials")
	fmt.Fprintln(w, "  ssh [<ssh args>]                       Run SSH exec via the gateway or native ssh")
	fmt.Fprintln(w, "  hcloud [<hcloud args>]                 Run the hcloud CLI with gateway credentials")
	fmt.Fprintln(w, "  git [<git args>]                       Run git with gateway routing for GitHub remotes")
	fmt.Fprintln(w, "  gh <command> <subcommand> [flags]      Run supported GitHub CLI commands via the gateway")
	fmt.Fprintln(w, "  ci-log (--run <id> | --job <id>)       Show a bounded failed-log excerpt for a workflow run or job")
	fmt.Fprintln(w, "  env aws                                Write shell settings for AWS tools")
	fmt.Fprintln(w, "  env hcloud --out /absolute/path         Write a fixed bearer to a new private shell file")
	fmt.Fprintln(w, "  env token SECRET@DEST --out FILE       Write a forwarding bearer to a new private shell file")
	fmt.Fprintln(w, "  --help                                 Show this usage text")
	fmt.Fprintln(w, "  --version                              Show version")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exit codes:")
	fmt.Fprintln(w, "  0   Approved or command completed")
	fmt.Fprintln(w, "  1   Operational, policy, or canceled-request error")
	fmt.Fprintln(w, "  2   Invalid command or flag usage")
	fmt.Fprintln(w, "  4   No matching provider grant (or authentication required for gw gh)")
	fmt.Fprintln(w, "  10  Request is pending human approval")
	fmt.Fprintln(w, "  11  Request was declined")
	fmt.Fprintln(w, "  12  Request expired")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Environment:")
	fmt.Fprintln(w, "  GW_ORIGIN               Gateway origin (https://host[:port])")
	fmt.Fprintln(w, "  GW_SERVER_CERT          Absolute path to pinned server leaf certificate PEM")
	fmt.Fprintln(w, "  GW_CLIENT_TOKEN         Bootstrap token for init (exclusive with GW_CLIENT_TOKEN_FILE)")
	fmt.Fprintln(w, "  GW_CLIENT_TOKEN_FILE    Path to bootstrap token file for init")
	fmt.Fprintln(w, "  GW_DIR                  Absolute path override for workspace state directory")
	fmt.Fprintln(w, "  GW_CEILING_DIRECTORIES  Colon-separated absolute paths that stop upward .gw search")
	fmt.Fprintln(w, "  GW_AWS_TARGET           Select an AWS template or template@arn")
	fmt.Fprintln(w, "  GW_AWS_SOURCE_IP        Source IP bound to the AWS grant")
	fmt.Fprintln(w, "  GW_HCLOUD_PROJECT       Select a Hetzner project")
	fmt.Fprintln(w, "  GW_CA_FILE              Gateway service CA file or system for bearer tools")
	fmt.Fprintln(w, "  GW_ALLOW_MISSING        Set to 1 to omit variables with unavailable raw grants or stored secrets (gw run)")
	fmt.Fprintln(w, "  GW_GIT                  Optional absolute path to a trusted git binary")
	fmt.Fprintln(w, "  GW_SSH_HOST             Optional gateway SSH host when distinct from GW_ORIGIN")
	fmt.Fprintln(w, "  GW_KNOWN_HOSTS_FILE     Optional absolute path to pinned gateway known_hosts file")
	fmt.Fprintln(w, "  HTTPS_PROXY / NO_PROXY  Optional HTTP/HTTPS CONNECT proxy settings")
	fmt.Fprintln(w, "  GW_PROXY_CA_FILE        Optional CA bundle for an HTTPS CONNECT proxy")
}

func printInitUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw init [--name <slug>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Enroll the current workspace with the gateway using GW_ORIGIN, GW_SERVER_CERT,")
	fmt.Fprintln(w, "and either GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --name <slug>   Workspace name prefix (e.g. my-app; default: workspace directory name)")
}

func runInit(
	ctx context.Context,
	args []string,
	cwd string,
	getenv gwclient.GetenvFunc,
	stdout, stderr io.Writer,
	nowFn func() time.Time,
) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	name := fs.String("name", "", "workspace slug")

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

	nameProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "name" {
			nameProvided = true
		}
	})
	if nameProvided {
		if err := agentpki.ValidateSlug(*name); err != nil {
			fmt.Fprintln(stderr, "gw init: invalid --name (use lowercase letters, digits, and hyphens, 1-40 chars)")
			return exitUsage
		}
	}

	res, err := gwclient.Init(ctx, gwclient.InitOptions{
		Cwd:      cwd,
		Slug:     *name,
		Getenv:   getenv,
		Now:      nowFn,
		Warnings: stderr,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "gw init: interrupted")
			return exitError
		}
		fmt.Fprintf(stderr, "gw init: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}

	var outBuf bytes.Buffer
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

func writeCheckedOutput(stdout, stderr io.Writer, prefix string, data []byte, committedNote string) bool {
	if _, err := stdout.Write(data); err != nil {
		if committedNote != "" {
			fmt.Fprintf(stderr, "%s: write output: %s (%s; run \"gw status\" to inspect)\n",
				prefix, gwclient.SanitizeDisplayText(err.Error()), committedNote)
		} else {
			fmt.Fprintf(stderr, "%s: write output: %s\n", prefix, gwclient.SanitizeDisplayText(err.Error()))
		}
		return false
	}
	return true
}
