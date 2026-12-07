package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], "", os.Getenv, os.Stdout, os.Stderr, time.Now))
}

func run(
	ctx context.Context,
	args []string,
	cwd string,
	getenv gwclient.GetenvFunc,
	stdout, stderr io.Writer,
	nowFn func() time.Time,
) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	// Dispatch strictly on the first token. Fixed usage diagnostics never echo
	// raw user arguments onto stderr.
	switch args[0] {
	case "--help", "-h", "help":
		if len(args) > 1 {
			if args[0] == "help" && len(args) == 2 && args[1] == "init" {
				printInitUsage(stdout)
				return exitOK
			}
			fmt.Fprintln(stderr, "gw: unexpected argument; run \"gw --help\" for usage")
			return exitUsage
		}
		printUsage(stdout)
		return exitOK

	case "--version":
		if len(args) > 1 {
			fmt.Fprintln(stderr, "gw: unexpected argument; run \"gw --help\" for usage")
			return exitUsage
		}
		fmt.Fprintf(stdout, "gw %s\n", buildinfo.Version)
		return exitOK

	case "init":
		return runInit(ctx, args[1:], cwd, getenv, stdout, stderr, nowFn)

	default:
		fmt.Fprintln(stderr, "gw: unknown command; run \"gw --help\" for usage")
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw <command> [options]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  init [--name <slug>]    Enroll this workspace with the gateway")
	fmt.Fprintln(w, "  --help                  Show this usage text")
	fmt.Fprintln(w, "  --version               Show version")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Environment:")
	fmt.Fprintln(w, "  GW_ORIGIN               Gateway origin (https://host[:port])")
	fmt.Fprintln(w, "  GW_SERVER_CERT          Absolute path to pinned server leaf certificate PEM")
	fmt.Fprintln(w, "  GW_CLIENT_TOKEN         Bootstrap token for init (exclusive with GW_CLIENT_TOKEN_FILE)")
	fmt.Fprintln(w, "  GW_CLIENT_TOKEN_FILE    Path to bootstrap token file for init")
	fmt.Fprintln(w, "  GW_DIR                  Absolute path override for workspace state directory")
	fmt.Fprintln(w, "  GW_CEILING_DIRECTORIES  Colon-separated absolute paths that stop upward .gw search")
	fmt.Fprintln(w, "  GW_GIT                  Optional absolute path to a trusted git binary")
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
		Cwd:    cwd,
		Slug:   *name,
		Getenv: getenv,
		Now:    nowFn,
	})
	if err != nil {
		fmt.Fprintf(stderr, "gw init: %s\n", gwclient.ScrubSecrets(err.Error()))
		return exitError
	}

	fmt.Fprintf(stdout, "name: %s\n", res.Name)
	fmt.Fprintf(stdout, "client: %s\n", res.Client)
	fmt.Fprintf(stdout, "origin: %s\n", res.Origin)
	fmt.Fprintf(stdout, "principal_id: %s\n", res.PrincipalID)
	fmt.Fprintf(stdout, "workspace: %s\n", res.WorkspacePath)
	fmt.Fprintf(stdout, "not_after: %s\n", res.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "enrollment_expires_at: %s\n", res.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	return exitOK
}
