package main

import (
	"context"
	"fmt"
	"io"
)

func printLogsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx logs")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Print Baxter's log of the last 24 hours, one JSON object per line,")
	fmt.Fprintln(w, "oldest first, for all agents and repositories. Filter it yourself, for")
	fmt.Fprintln(w, "example: bx logs | grep <log id>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Needs a gateway:logs grant (bx add gateway:logs). Run \"bx docs logs\" for details.")
}

func runLogs(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx logs: %s; run \"bx logs --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printLogsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx logs: unexpected positional argument; run \"bx logs --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx logs", err, false)
		return exitError
	}
	defer sess.Close()

	log, err := sess.GetLogs(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx logs", err, false)
		return exitError
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx logs", escapeJSONTerminalRunes(log.Lines, true), "") {
		return exitError
	}
	if log.Truncated {
		fmt.Fprintln(opts.stderr, "bx logs: the oldest entries of the last 24 hours were dropped by Baxter's size limit")
	}
	return exitOK
}
