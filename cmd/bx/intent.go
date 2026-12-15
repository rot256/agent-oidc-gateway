package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

func isInteractiveTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

var intentFlagSpecs = []flagSpec{
	{name: "scope", kind: flagStringSlice},
	{name: "lifetime", kind: flagString},
}

func printIntentUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  bx intent [--scope <owner/repo>...] [--lifetime <duration>] <text>")
	fmt.Fprintln(w, "  bx intent [--scope <owner/repo>...] [--lifetime <duration>] < plan.md")
	fmt.Fprintln(w, "  bx intent list")
	fmt.Fprintln(w, "  bx intent rm <intent_id>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --scope <owner/repo>    Restrict automatic decisions to this repository (repeatable)")
	fmt.Fprintln(w, "  --lifetime <duration>   Intent lifetime, e.g. 2h or 1d (default: 4h)")
}

func runIntent(ctx context.Context, args []string, opts cliOptions) exitCode {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return runIntentList(ctx, args[1:], opts)
		case "rm":
			return runIntentRm(ctx, args[1:], opts)
		}
	}

	pf, errMsg, ok := parseInterspersedFlags(args, intentFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx intent: %s; run \"bx intent --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printIntentUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "bx intent: expected at most one text argument (or read from stdin); run \"bx intent --help\" for usage")
		return exitUsage
	}

	var text string
	if len(pf.positional) == 1 {
		text = pf.positional[0]
	} else {
		in := opts.stdin
		if in == nil {
			in = os.Stdin
		}
		if isInteractiveTerminal(in) {
			fmt.Fprintln(opts.stderr, "bx intent: pass intent text as an argument or pipe it on stdin; run \"bx intent --help\" for usage")
			return exitUsage
		}
		raw, err := readWithContext(ctx, in, gwclient.MaxIntentBytes+1)
		if err != nil {
			printControlAPIError(opts.stderr, "bx intent", fmt.Errorf("read stdin: %w", err), false)
			return exitError
		}
		text = string(raw)
	}
	if len(text) > gwclient.MaxIntentBytes {
		fmt.Fprintf(opts.stderr, "bx intent: intent text exceeds %d-byte (16 KiB) limit\n", gwclient.MaxIntentBytes)
		return exitUsage
	}
	if !utf8.ValidString(text) {
		fmt.Fprintf(opts.stderr, "bx intent: %s\n", gwclient.ErrInvalidUTF8.Error())
		return exitUsage
	}
	normalized, err := termtext.NormalizeIntentText(text)
	if err != nil {
		fmt.Fprintf(opts.stderr, "bx intent: %s\n", err.Error())
		return exitUsage
	}
	text = normalized

	lifetime := pf.strings["lifetime"]
	if pf.stringSet["lifetime"] && lifetime == "" {
		fmt.Fprintln(opts.stderr, "bx intent: --lifetime requires a non-empty value")
		return exitUsage
	}
	if !utf8.ValidString(lifetime) {
		fmt.Fprintf(opts.stderr, "bx intent: %s\n", gwclient.ErrInvalidUTF8.Error())
		return exitUsage
	}
	scopes := pf.slices["scope"]
	for _, sc := range scopes {
		if sc == "" || !utf8.ValidString(sc) {
			fmt.Fprintln(opts.stderr, "bx intent: --scope requires a valid OWNER/REPO value")
			return exitUsage
		}
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.CreateIntent(ctx, gwclient.CreateIntentInput{
		Text:     text,
		Scope:    scopes,
		Lifetime: lifetime,
	})
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	fmt.Fprintf(&outBuf, "status: %s\n", gwclient.SanitizeDisplayText(string(res.Status)))
	fmt.Fprintf(&outBuf, "intent_id: %s\n", gwclient.SanitizeDisplayText(res.IntentID))
	fmt.Fprintf(&outBuf, "request_id: %s\n", gwclient.SanitizeDisplayText(res.RequestID))
	if res.ApprovalURL != "" {
		fmt.Fprintf(&outBuf, "approval_url: %s\n", gwclient.SanitizeDisplayText(res.ApprovalURL))
	}
	if len(res.Scope) > 0 {
		fmt.Fprintf(&outBuf, "scope: %s\n", gwclient.SanitizeDisplayText(strings.Join(res.Scope, ", ")))
	}
	if res.Lifetime != "" {
		fmt.Fprintf(&outBuf, "lifetime: %s\n", gwclient.SanitizeDisplayText(res.Lifetime))
	}
	if !res.ExpiresAt.IsZero() {
		fmt.Fprintf(&outBuf, "approval_expires_at: %s\n", res.ExpiresAt.UTC().Format(time.RFC3339))
	}
	note := fmt.Sprintf("intent %s was submitted on Bxtion", gwclient.SanitizeDisplayText(res.IntentID))
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx intent", outBuf.Bytes(), note) {
		return exitError
	}
	return exitCodeForRequestState(res.Status)
}

func runIntentList(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx intent list: %s; run \"bx intent --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printIntentUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx intent list: unexpected positional argument; run \"bx intent --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent list", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.ListIntents(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent list", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	if len(res.Intents) == 0 {
		fmt.Fprintln(&outBuf, "no active intents")
	} else {
		for _, it := range res.Intents {
			expKey := "expires_at"
			if it.Status == gwclient.RequestStatePending {
				expKey = "approval_expires_at"
			}
			line := fmt.Sprintf("%s status=%s lifetime=%s %s=%s",
				gwclient.SanitizeDisplayText(it.ID),
				gwclient.SanitizeDisplayText(string(it.Status)),
				gwclient.SanitizeDisplayText(it.Lifetime),
				expKey,
				it.ExpiresAt.UTC().Format(time.RFC3339),
			)
			if len(it.Scope) > 0 {
				line += " scope=" + gwclient.SanitizeDisplayText(strings.Join(it.Scope, ","))
			}
			if it.Status == gwclient.RequestStateApproved {
				line += fmt.Sprintf(" cached=%d", it.CachedDecisions)
			}
			fmt.Fprintln(&outBuf, line)
		}
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx intent list", outBuf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func runIntentRm(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx intent rm: %s; run \"bx intent --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printIntentUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) != 1 || strings.TrimSpace(pf.positional[0]) == "" {
		fmt.Fprintln(opts.stderr, "bx intent rm: specify one <intent_id>; run \"bx intent --help\" for usage")
		return exitUsage
	}
	id := pf.positional[0]
	if !utf8.ValidString(id) {
		fmt.Fprintf(opts.stderr, "bx intent rm: %s\n", gwclient.ErrInvalidUTF8.Error())
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent rm", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.DeleteIntent(ctx, id)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent rm", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	fmt.Fprintf(&outBuf, "intent_id: %s\n", gwclient.SanitizeDisplayText(res.ID))
	fmt.Fprintf(&outBuf, "status: %s\n", gwclient.SanitizeDisplayText(string(res.Status)))
	note := fmt.Sprintf("intent %s was %s on Bxtion", gwclient.SanitizeDisplayText(res.ID), gwclient.SanitizeDisplayText(string(res.Status)))
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx intent rm", outBuf.Bytes(), note) {
		return exitError
	}
	return exitOK
}
