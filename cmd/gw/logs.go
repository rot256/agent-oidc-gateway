package main

import (
	"context"
	"fmt"
	"io"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func printLogsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw logs")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Print the gateway's log of the last 24 hours, one JSON object per line,")
	fmt.Fprintln(w, "oldest first, for all agents and repositories. Filter it yourself, for")
	fmt.Fprintln(w, "example: gw logs | grep <log id>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Needs a gateway:logs grant (gw add gateway:logs). Run \"gw docs logs\" for details.")
}

func runLogs(ctx context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "gw logs: %s; run \"gw logs --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printLogsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "gw logs: unexpected positional argument; run \"gw logs --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "gw logs", err, false)
		return exitError
	}
	defer sess.Close()

	log, err := sess.GetLogs(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "gw logs", err, false)
		if gwclient.IsMissingGrantError(err) {
			fmt.Fprintln(opts.stderr, grantval.FormatRequestHint([]grantval.HintPair{{Permission: logpolicy.PermLogs}}))
		}
		return exitError
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw logs", escapeJSONTerminalRunes(log.Lines, true), "") {
		return exitError
	}
	if log.Truncated {
		fmt.Fprintln(opts.stderr, "gw logs: the oldest entries of the last 24 hours were dropped by the gateway's size limit")
	}
	return exitOK
}
