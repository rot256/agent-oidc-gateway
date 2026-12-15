package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func printTokenizeUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx tokenize [--description <text>]")
	fmt.Fprintln(w, "       bx tokenize --list")
	fmt.Fprintln(w, "       bx tokenize --delete <ref>...")
	fmt.Fprintln(w, "       bx tokenize --delete --all")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Read a secret from stdin, store it in Bxtion memory, and print its")
	fmt.Fprintln(w, "bxref:stored/<id> reference for use with \"bx run\". You get a token:redeem")
	fmt.Fprintln(w, "and a token:delete grant on it at once; anyone else, and you once those")
	fmt.Fprintln(w, "grants end, asks with \"bx add token:redeem=<ref>\" (usually a human approves).")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --description <text>  Describe the secret for the people approving access to it")
	fmt.Fprintln(w, "                        (up to 200 bytes, printable characters and spaces)")
	fmt.Fprintln(w, "  --list                List the stored secrets you stored or hold a grant on")
	fmt.Fprintln(w, "  --delete <ref>        Delete stored secrets (needs a token:delete grant on each)")
	fmt.Fprintln(w, "  --all                 With --delete, delete every secret you hold a token:delete grant on")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Stdin must be a pipe or file (terminals are refused). One trailing newline")
	fmt.Fprintln(w, "(\\n or \\r\\n) is stripped; all other bytes are kept verbatim. Each value may be")
	fmt.Fprintln(w, "up to 64 KiB of UTF-8 without NUL bytes, and an identity may have stored at")
	fmt.Fprintln(w, "most 64 secrets not yet deleted. A stored secret stays until it is deleted,")
	fmt.Fprintln(w, "or Bxtion restarts or locks.")
}

func trimSingleTrailingNewline(raw []byte) []byte {
	if bytes.HasSuffix(raw, []byte("\r\n")) {
		return raw[:len(raw)-2]
	}
	if bytes.HasSuffix(raw, []byte("\n")) {
		return raw[:len(raw)-1]
	}
	return raw
}

const (
	tokenizeFlagDelete      = "delete"
	tokenizeFlagAll         = "all"
	tokenizeFlagList        = "list"
	tokenizeFlagDescription = "description"
)

// tokenizeFlagNames lists the flags parseTokenizeFlags accepts.
var tokenizeFlagNames = []string{tokenizeFlagDelete, tokenizeFlagAll, tokenizeFlagList, tokenizeFlagDescription}

type tokenizeFlags struct {
	help           bool
	deleteOpt      bool
	deleteAll      bool
	list           bool
	hasDescription bool
	description    string
	refs           []string
}

func parseTokenizeFlags(args []string) (tokenizeFlags, string, bool) {
	var out tokenizeFlags
	afterDashDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDashDash {
			out.refs = append(out.refs, arg)
			continue
		}
		if arg == "--" {
			afterDashDash = true
			continue
		}
		if arg == "-h" || arg == "--help" {
			out.help = true
			continue
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			out.refs = append(out.refs, arg)
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			return tokenizeFlags{}, "invalid flags", false
		}
		name, val, hasEq := strings.Cut(arg[2:], "=")
		switch name {
		case tokenizeFlagDelete:
			out.deleteOpt = true
			if hasEq {
				if val == "" {
					return tokenizeFlags{}, "missing value for --delete", false
				}
				out.refs = append(out.refs, val)
			}
		case tokenizeFlagAll:
			if hasEq {
				return tokenizeFlags{}, "invalid flags", false
			}
			out.deleteAll = true
		case tokenizeFlagList:
			if hasEq {
				return tokenizeFlags{}, "invalid flags", false
			}
			out.list = true
		case tokenizeFlagDescription:
			if out.hasDescription {
				return tokenizeFlags{}, "--description given more than once", false
			}
			out.hasDescription = true
			if hasEq {
				out.description = val
			} else {
				if i+1 >= len(args) {
					return tokenizeFlags{}, "missing value for --description", false
				}
				i++
				out.description = args[i]
			}
		default:
			return tokenizeFlags{}, "invalid flags", false
		}
	}
	return out, "", true
}

func runTokenize(ctx context.Context, args []string, opts cliOptions) exitCode {
	const command = "bx tokenize"
	pf, errMsg, ok := parseTokenizeFlags(args)
	if !ok {
		fmt.Fprintf(opts.stderr, "%s: %s; run \"bx tokenize --help\" for usage\n", command, errMsg)
		return exitUsage
	}
	if pf.help {
		printTokenizeUsage(opts.stdout)
		return exitOK
	}

	if pf.list {
		if pf.deleteOpt || pf.deleteAll || pf.hasDescription || len(pf.refs) > 0 {
			fmt.Fprintf(opts.stderr, "%s: --list takes no other options or arguments\n", command)
			return exitUsage
		}
		return runTokenizeList(ctx, opts)
	}
	if pf.deleteOpt {
		if pf.hasDescription {
			fmt.Fprintf(opts.stderr, "%s: --description cannot be combined with --delete\n", command)
			return exitUsage
		}
		if pf.deleteAll && len(pf.refs) > 0 {
			fmt.Fprintf(opts.stderr, "%s: --all cannot be combined with reference arguments\n", command)
			return exitUsage
		}
		if !pf.deleteAll && len(pf.refs) == 0 {
			fmt.Fprintf(opts.stderr, "%s: specify a reference or --all with --delete\n", command)
			return exitUsage
		}
		return runTokenizeDelete(ctx, pf, opts)
	}

	if pf.deleteAll {
		fmt.Fprintf(opts.stderr, "%s: --all requires --delete\n", command)
		return exitUsage
	}
	if len(pf.refs) > 0 {
		fmt.Fprintf(opts.stderr, "%s: unexpected positional argument; run \"bx tokenize --help\" for usage\n", command)
		return exitUsage
	}
	if err := secretpolicy.ValidateDescription(pf.description); err != nil {
		fmt.Fprintf(opts.stderr, "%s: invalid description: %s\n", command, err)
		return exitUsage
	}

	stdin := opts.stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	if isTerminal(stdin) {
		fmt.Fprintf(opts.stderr, "%s: stdin is a terminal; pipe the secret on stdin\n", command)
		return exitUsage
	}
	if err := gwclient.DisableCoreDumps(); err != nil {
		fmt.Fprintf(opts.stderr, "%s: could not disable core dumps\n", command)
		return exitError
	}

	// Read up to 64 KiB + 3 bytes so a 64 KiB value followed by a single "\r\n"
	// still fits after stripping one trailing newline.
	raw, err := io.ReadAll(io.LimitReader(stdin, secretpolicy.MaxStoredValueBytes+3))
	defer clear(raw)
	if err != nil {
		fmt.Fprintf(opts.stderr, "%s: read stdin: %s\n", command, gwclient.FormatClientError(err))
		return exitError
	}
	trimmed := trimSingleTrailingNewline(raw)
	if len(trimmed) == 0 {
		fmt.Fprintf(opts.stderr, "%s: stdin is empty\n", command)
		return exitUsage
	}
	if len(trimmed) > secretpolicy.MaxStoredValueBytes {
		fmt.Fprintf(opts.stderr, "%s: secret exceeds 64 KiB limit\n", command)
		return exitUsage
	}
	if !utf8.Valid(trimmed) {
		fmt.Fprintf(opts.stderr, "%s: secret must be valid UTF-8\n", command)
		return exitUsage
	}
	if bytes.IndexByte(trimmed, 0) >= 0 {
		fmt.Fprintf(opts.stderr, "%s: secret must not contain NUL bytes\n", command)
		return exitUsage
	}

	secretValue := string(trimmed)
	sess, err := gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:          opts.cwd,
		Mode:         gwclient.CallModeControl,
		Getenv:       opts.getenv,
		Now:          opts.nowFn,
		Warnings:     opts.stderr,
		Notices:      opts.stderr,
		LegacyWarner: opts.legacyWarner,
	})
	if err != nil {
		printTokenizeError(opts.stderr, err)
		return exitError
	}
	defer sess.Close()

	res, err := sess.Tokenize(ctx, secretValue, pf.description)
	if err != nil {
		printTokenizeError(opts.stderr, err)
		return exitError
	}

	if _, err := io.WriteString(opts.stdout, res.Ref+"\n"); err != nil {
		fmt.Fprintf(opts.stderr, "%s: could not write output\n", command)
		return exitError
	}
	return exitOK
}

func runTokenizeDelete(ctx context.Context, pf tokenizeFlags, opts cliOptions) exitCode {
	const command = "bx tokenize"
	ids := make([]string, 0, len(pf.refs))
	seen := make(map[string]struct{}, len(pf.refs))
	for _, rawRef := range pf.refs {
		if strings.HasPrefix(rawRef, gwclient.LegacySecretRefPrefix) {
			if opts.legacyWarner != nil {
				opts.legacyWarner.WarnOnce("secretref", fmt.Sprintf(
					"bx: warning: %q is deprecated and will be removed in a later release; use %q instead",
					gwclient.LegacySecretRefPrefix, gwclient.SecretRefPrefix,
				))
			} else {
				gwclient.WarnLegacySecretRef(opts.stderr)
			}
		}
		id, err := gwclient.ParseStoredReference(rawRef)
		if err != nil {
			fmt.Fprintf(opts.stderr, "%s: invalid reference; expected bxref:stored/<id>\n", command)
			return exitUsage
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, command, err, false)
		return exitError
	}
	defer sess.Close()

	if pf.deleteAll {
		if err := sess.DeleteAllTokenized(ctx); err != nil {
			printControlAPIError(opts.stderr, command, err, false)
			return exitError
		}
		return exitOK
	}

	failed := false
	for _, id := range ids {
		if err := sess.DeleteTokenized(ctx, grantval.StoredRefPrefix+id); err != nil {
			printControlAPIError(opts.stderr, command, err, false)
			failed = true
			var apiErr *gwclient.RemoteAPIError
			if ctx.Err() != nil || errors.Is(err, context.Canceled) || (errors.As(err, &apiErr) && apiErr.Status == http.StatusUpgradeRequired) {
				break
			}
		}
	}
	if failed {
		return exitError
	}
	return exitOK
}

func runTokenizeList(ctx context.Context, opts cliOptions) exitCode {
	const command = "bx tokenize"
	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, command, err, false)
		return exitError
	}
	defer sess.Close()
	secrets, err := sess.ListTokenized(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, command, err, false)
		return exitError
	}
	printStoredSecrets(opts.stdout, secrets)
	return exitOK
}

// printStoredSecrets lists stored secrets with their grants. A description
// is quoted: the storing agent supplied it, and Bxtion only checked
// that it is printable.
func printStoredSecrets(w io.Writer, secrets []gwclient.StoredSecret) {
	fmt.Fprintf(w, "stored_secrets: %d\n", len(secrets))
	for _, sec := range secrets {
		parts := []string{
			gwclient.SanitizeDisplayText(sec.Ref),
			"stored_by=" + gwclient.SanitizeDisplayText(sec.StoredBy),
			fmt.Sprintf("size=%d", sec.Size),
			"created_at=" + sec.CreatedAt.UTC().Format(time.RFC3339),
		}
		if !sec.LastUsedAt.IsZero() {
			parts = append(parts, "last_used_at="+sec.LastUsedAt.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		if sec.Description != "" {
			fmt.Fprintf(w, "    description: %s\n", strconv.Quote(gwclient.SanitizeDisplayText(sec.Description)))
		}
		for _, g := range sec.Grants {
			parts := []string{"grant", gwclient.SanitizeDisplayText(g.Agent), gwclient.SanitizeDisplayText(g.Permission)}
			if g.GrantID != "" {
				parts = append(parts, "grant_id="+gwclient.SanitizeDisplayText(g.GrantID))
			}
			if g.Creator {
				parts = append(parts, "creator=true")
			}
			parts = append(parts, fmt.Sprintf("refresh=%t", g.Refresh))
			if g.ExpiresAt.IsZero() {
				parts = append(parts, "expires_at=never")
			} else {
				parts = append(parts, "expires_at="+g.ExpiresAt.UTC().Format(time.RFC3339))
			}
			if !g.Deadline.IsZero() && !g.Deadline.Equal(g.ExpiresAt) {
				parts = append(parts, "deadline="+g.Deadline.UTC().Format(time.RFC3339))
			}
			fmt.Fprintf(w, "    %s\n", strings.Join(parts, " "))
		}
	}
}

func printTokenizeError(stderr io.Writer, err error) {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "bx tokenize: interrupted")
		return
	}
	var apiErr *gwclient.RemoteAPIError
	if errors.As(err, &apiErr) && apiErr.RetryAfter > 0 {
		fmt.Fprintf(stderr, "bx tokenize: %s (retry after %ds)\n", gwclient.FormatClientError(apiErr), apiErr.RetryAfter)
		return
	}
	fmt.Fprintf(stderr, "bx tokenize: %s\n", gwclient.FormatClientError(err))
}
