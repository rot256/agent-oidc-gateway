package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
	"golang.org/x/sys/unix"
)

func printTokenizeUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw tokenize [--name <slug>]")
	fmt.Fprintln(w, "       gw tokenize --delete <ref>...")
	fmt.Fprintln(w, "       gw tokenize --delete --all")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Read a secret from stdin, store it in gateway memory for this identity,")
	fmt.Fprintln(w, "and print a gwref:own/<name>-<id> reference for use with \"gw run\".")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --name <slug>      Label prefix (lowercase letters, digits, hyphens; 1-40 chars; default: secret)")
	fmt.Fprintln(w, "  --delete [<ref>]   Delete one or more stored secrets by reference")
	fmt.Fprintln(w, "  --all              With --delete, remove all stored secrets for this identity")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Stdin must be a pipe or file (terminals are refused). One trailing newline")
	fmt.Fprintln(w, "(\\n or \\r\\n) is stripped; all other bytes are kept verbatim. Each value may be")
	fmt.Fprintln(w, "up to 64 KiB of UTF-8 without NUL bytes, with at most 64 stored secrets per")
	fmt.Fprintln(w, "identity. Stored secrets expire with the identity and are lost on restart.")
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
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

type tokenizeFlags struct {
	help      bool
	name      string
	nameSet   bool
	deleteOpt bool
	deleteAll bool
	refs      []string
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
		case "name":
			if !hasEq {
				if i+1 >= len(args) {
					return tokenizeFlags{}, "missing value for --name", false
				}
				i++
				val = args[i]
			}
			out.name = val
			out.nameSet = true
		case "delete":
			out.deleteOpt = true
			if hasEq {
				if val == "" {
					return tokenizeFlags{}, "missing value for --delete", false
				}
				out.refs = append(out.refs, val)
			}
		case "all":
			if hasEq {
				return tokenizeFlags{}, "invalid flags", false
			}
			out.deleteAll = true
		default:
			return tokenizeFlags{}, "invalid flags", false
		}
	}
	return out, "", true
}

func runTokenize(ctx context.Context, args []string, opts cliOptions) int {
	const command = "gw tokenize"
	pf, errMsg, ok := parseTokenizeFlags(args)
	if !ok {
		fmt.Fprintf(opts.stderr, "%s: %s; run \"gw tokenize --help\" for usage\n", command, errMsg)
		return exitUsage
	}
	if pf.help {
		printTokenizeUsage(opts.stdout)
		return exitOK
	}

	if pf.deleteOpt {
		if pf.nameSet {
			fmt.Fprintf(opts.stderr, "%s: --name cannot be combined with --delete\n", command)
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
		fmt.Fprintf(opts.stderr, "%s: unexpected positional argument; run \"gw tokenize --help\" for usage\n", command)
		return exitUsage
	}
	if pf.nameSet {
		if err := secretpolicy.ValidateOwnTokenName(pf.name); err != nil {
			fmt.Fprintf(opts.stderr, "%s: invalid --name (use lowercase letters, digits, and hyphens, 1-40 chars)\n", command)
			return exitUsage
		}
	}

	stdin := opts.stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	if isTerminalReader(stdin) {
		fmt.Fprintf(opts.stderr, "%s: stdin is a terminal; pipe the secret on stdin\n", command)
		return exitUsage
	}
	if err := gwclient.DisableCoreDumps(); err != nil {
		fmt.Fprintf(opts.stderr, "%s: %s\n", command, gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}

	// Read up to 64 KiB + 3 bytes so a 64 KiB value followed by a single "\r\n"
	// still fits after stripping one trailing newline.
	raw, err := io.ReadAll(io.LimitReader(stdin, secretpolicy.MaxOwnTokenValueBytes+3))
	defer clear(raw)
	if err != nil {
		fmt.Fprintf(opts.stderr, "%s: read stdin: %s\n", command, gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}
	trimmed := trimSingleTrailingNewline(raw)
	if len(trimmed) == 0 {
		fmt.Fprintf(opts.stderr, "%s: stdin is empty\n", command)
		return exitUsage
	}
	if len(trimmed) > secretpolicy.MaxOwnTokenValueBytes {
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
		KnownSecrets: []string{secretValue},
	})
	if err != nil {
		printTokenizeError(opts.stderr, err, secretValue)
		return exitError
	}
	defer sess.Close()

	res, err := sess.Tokenize(ctx, pf.name, secretValue)
	if err != nil {
		printTokenizeError(opts.stderr, err, secretValue)
		return exitError
	}

	if _, err := io.WriteString(opts.stdout, res.Ref+"\n"); err != nil {
		fmt.Fprintf(opts.stderr, "%s\n", scrubLaunchDiagnostic(command+": write output: "+err.Error(), []string{secretValue}))
		return exitError
	}
	return exitOK
}

func runTokenizeDelete(ctx context.Context, pf tokenizeFlags, opts cliOptions) int {
	const command = "gw tokenize"
	ids := make([]string, 0, len(pf.refs))
	seen := make(map[string]struct{}, len(pf.refs))
	for _, rawRef := range pf.refs {
		id, err := gwclient.ParseOwnReference(rawRef)
		if err != nil {
			fmt.Fprintf(opts.stderr, "%s: invalid reference; expected gwref:own/<name>-<id>\n", command)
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
		if err := sess.DeleteTokenized(ctx, id); err != nil {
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

func printTokenizeError(stderr io.Writer, err error, secretValue string) {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "gw tokenize: interrupted")
		return
	}
	var apiErr *gwclient.RemoteAPIError
	if errors.As(err, &apiErr) && apiErr.RetryAfter > 0 {
		msg := fmt.Sprintf("gw tokenize: %s (retry after %ds)", apiErr.Error(), apiErr.RetryAfter)
		fmt.Fprintln(stderr, scrubLaunchDiagnostic(msg, []string{secretValue}))
		return
	}
	fmt.Fprintln(stderr, scrubLaunchDiagnostic("gw tokenize: "+err.Error(), []string{secretValue}))
}
