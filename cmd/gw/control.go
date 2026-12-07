package main

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const maxRequestJSONFileBytes = 256 << 10

type flagKind int

const (
	flagBool flagKind = iota
	flagString
	flagStringSlice
)

type flagSpec struct {
	name string
	kind flagKind
}

type parsedFlags struct {
	help       bool
	bools      map[string]bool
	boolSet    map[string]bool
	strings    map[string]string
	stringSet  map[string]bool
	slices     map[string][]string
	positional []string
}

// parseInterspersedFlags parses known long flags (--flag, --flag=val) and -h/--help
// anywhere before "--", collecting positional arguments in order. On error it
// returns a fixed safe diagnostic that never echoes raw user arguments.
func parseInterspersedFlags(args []string, specs []flagSpec) (parsedFlags, string, bool) {
	specMap := make(map[string]flagKind, len(specs))
	for _, s := range specs {
		specMap[s.name] = s.kind
	}
	out := parsedFlags{
		bools:     make(map[string]bool),
		boolSet:   make(map[string]bool),
		strings:   make(map[string]string),
		stringSet: make(map[string]bool),
		slices:    make(map[string][]string),
	}

	afterDashDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDashDash {
			out.positional = append(out.positional, arg)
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
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			out.positional = append(out.positional, arg)
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			return parsedFlags{}, "invalid flags", false
		}

		body := arg[2:]
		name, val, hasEq := strings.Cut(body, "=")
		kind, known := specMap[name]
		if !known {
			return parsedFlags{}, "invalid flags", false
		}

		switch kind {
		case flagBool:
			b := true
			if hasEq {
				parsed, err := strconv.ParseBool(val)
				if err != nil {
					return parsedFlags{}, fmt.Sprintf("invalid --%s boolean value", name), false
				}
				b = parsed
			}
			out.bools[name] = b
			out.boolSet[name] = true

		case flagString:
			var v string
			if hasEq {
				v = val
			} else {
				if i+1 >= len(args) {
					return parsedFlags{}, fmt.Sprintf("missing value for --%s", name), false
				}
				i++
				v = args[i]
			}
			out.strings[name] = v
			out.stringSet[name] = true

		case flagStringSlice:
			var v string
			if hasEq {
				v = val
			} else {
				if i+1 >= len(args) {
					return parsedFlags{}, fmt.Sprintf("missing value for --%s", name), false
				}
				i++
				v = args[i]
			}
			out.slices[name] = append(out.slices[name], v)
		}
	}
	return out, "", true
}

// parsePositionalPairs parses positional arguments using the single design
// grammar "perm[=target]...", splitting each argument on its first '=' so
// permissions without targets (such as sign:commit or ssh:box:account) and
// targets containing '=' (such as hcloud:write=staging[env=dev]) map 1-to-1 to
// batch indices without heuristics.
func parsePositionalPairs(pos []string) []gwclient.PairInput {
	if len(pos) == 0 {
		return nil
	}
	pairs := make([]gwclient.PairInput, len(pos))
	for i, tok := range pos {
		perm, target, _ := strings.Cut(tok, "=")
		pairs[i] = gwclient.PairInput{
			Permission: perm,
			Target:     target,
		}
	}
	return pairs
}

func printRequestUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw request <permission>[=<target>]... [options]")
	fmt.Fprintln(w, "       gw request --json <file|-> [--wait]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Request access from the gateway (for example: gw request github:read=owner/repo sign:commit).")
	fmt.Fprintln(w, "Each argument names one pair, split at the first '='. All pairs in a batch are")
	fmt.Fprintln(w, "validated together on the server; if any pair is rejected, nothing is created.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --lifetime <value>        Grant lifetime: default, never, or duration (e.g. 30m, 2h, 7d)")
	fmt.Fprintln(w, "  --refresh[=<bool>]        Refresh finite grant on admitted use (default: true)")
	fmt.Fprintln(w, "  --source-ip <ip|auto>     AWS source IP binding (auto queries IPv4 checkip.amazonaws.com)")
	fmt.Fprintln(w, "  --max-redemptions <n>     Requested raw grant redemption budget")
	fmt.Fprintln(w, "  --reason <text>           Explanation for human review (at most 500 UTF-8 bytes)")
	fmt.Fprintln(w, "  --wait                    Wait for human decision if request is pending")
	fmt.Fprintln(w, "  --json <file|->           Read exact JSON request payload from file or stdin")
}

func printStatusUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw status [<request_id>] [--wait]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show live grants and pending or recent requests for this workspace identity,")
	fmt.Fprintln(w, "or inspect one request by ID.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "With <request_id>, exits 0 when approved, 10 when pending, 11 when declined,")
	fmt.Fprintln(w, "12 when expired, and 1 when canceled or on operational error. Without")
	fmt.Fprintln(w, "<request_id>, --wait waits only if one request is currently pending (exiting 0")
	fmt.Fprintln(w, "with the summary when none is pending, or 2 when several are pending); scripts")
	fmt.Fprintln(w, "waiting on a specific submission should pass its <request_id>.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --wait   Wait until the pending request reaches a final decision")
}

func printReleaseUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw release <permission>[=<target>]... [--source-ip <ip>]")
	fmt.Fprintln(w, "       gw release --grant <grant_id> [--grant <grant_id> ...]")
	fmt.Fprintln(w, "       gw release --all")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Release active grants or cancel matching pending requests for this identity.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --all               Release all active grants and cancel all pending requests")
	fmt.Fprintln(w, "  --grant <grant_id>  Release specific live grant IDs (repeatable)")
	fmt.Fprintln(w, "  --source-ip <ip>    Limit AWS pair release to one source IP binding")
}

func printCapsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw caps [--json]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show this workspace identity, configured permission catalog, and live grants.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --json   Print JSON capabilities response")
}

func printDocsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw docs [<topic>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show gateway documentation for a topic (default: overview).")
}

func resolveAutoSourceIP(ctx context.Context, opts cliOptions) (string, error) {
	if opts.resolveAutoIP != nil {
		return opts.resolveAutoIP(ctx, opts.getenv)
	}
	return gwclient.ResolveAutoSourceIPv4(ctx, opts.getenv, "")
}

func openControlSession(ctx context.Context, opts cliOptions) (*gwclient.GatewaySession, error) {
	return gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:      opts.cwd,
		Mode:     gwclient.CallModeControl,
		Getenv:   opts.getenv,
		Now:      opts.nowFn,
		Warnings: opts.stderr,
	})
}

func exitCodeForRequestState(st gwclient.RequestState) int {
	switch st {
	case gwclient.RequestStateApproved:
		return exitOK
	case gwclient.RequestStatePending:
		return exitPending
	case gwclient.RequestStateDeclined:
		return exitDeclined
	case gwclient.RequestStateExpired:
		return exitExpired
	default:
		return exitError
	}
}

func runRequest(ctx context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, []flagSpec{
		{name: "lifetime", kind: flagString},
		{name: "refresh", kind: flagBool},
		{name: "source-ip", kind: flagString},
		{name: "max-redemptions", kind: flagString},
		{name: "reason", kind: flagString},
		{name: "wait", kind: flagBool},
		{name: "json", kind: flagString},
	})
	if !ok {
		fmt.Fprintf(opts.stderr, "gw request: %s; run \"gw request --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printRequestUsage(opts.stdout)
		return exitOK
	}

	var (
		useRawJSON bool
		rawJSON    []byte
		subInput   gwclient.RequestSubmissionInput
		flagAutoIP bool
	)

	if pf.stringSet["json"] {
		jsonSource := pf.strings["json"]
		if jsonSource == "" {
			fmt.Fprintln(opts.stderr, "gw request: --json requires a file path or \"-\"; run \"gw request --help\" for usage")
			return exitUsage
		}
		if len(pf.positional) > 0 || pf.stringSet["lifetime"] || pf.boolSet["refresh"] ||
			pf.stringSet["source-ip"] || pf.stringSet["max-redemptions"] || pf.stringSet["reason"] {
			fmt.Fprintln(opts.stderr, "gw request: --json cannot be combined with positional pairs or term flags")
			return exitUsage
		}
		loadedRaw, code := readAndValidateRequestJSON(ctx, jsonSource, opts)
		if code != exitOK {
			return code
		}
		useRawJSON = true
		rawJSON = loadedRaw
	} else {
		if len(pf.positional) == 0 {
			fmt.Fprintln(opts.stderr, "gw request: specify at least one permission[=target]; run \"gw request --help\" for usage")
			return exitUsage
		}
		if pf.stringSet["lifetime"] && pf.strings["lifetime"] == "" {
			fmt.Fprintln(opts.stderr, "gw request: --lifetime requires a non-empty value; run \"gw request --help\" for usage")
			return exitUsage
		}
		if pf.stringSet["source-ip"] && pf.strings["source-ip"] == "" {
			fmt.Fprintln(opts.stderr, "gw request: --source-ip requires a non-empty value; run \"gw request --help\" for usage")
			return exitUsage
		}

		var maxRedemptions *int
		if pf.stringSet["max-redemptions"] {
			n, err := strconv.ParseInt(pf.strings["max-redemptions"], 10, 32)
			if err != nil || n <= 0 {
				fmt.Fprintln(opts.stderr, "gw request: --max-redemptions must be an integer from 1 to 2147483647")
				return exitUsage
			}
			maxRedemptions = new(int(n))
		}

		var refreshPtr *bool
		if pf.boolSet["refresh"] {
			v := pf.bools["refresh"]
			refreshPtr = &v
		}

		sourceIP := pf.strings["source-ip"]
		if sourceIP == "auto" {
			flagAutoIP = true
			sourceIP = ""
		}

		pairs := parsePositionalPairs(pf.positional)
		lifetime := pf.strings["lifetime"]
		for i := range pairs {
			pairs[i].Lifetime = lifetime
			pairs[i].Refresh = refreshPtr
			pairs[i].SourceIP = sourceIP
			pairs[i].MaxRedemptions = maxRedemptions
		}
		subInput = gwclient.RequestSubmissionInput{
			Pairs:  pairs,
			Reason: pf.strings["reason"],
		}
	}

	// Open and validate the workspace session before any external source-IP
	// lookup so uninitialized workspaces or missing GW_ORIGIN fail locally.
	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "gw request", err, false)
		return exitError
	}
	defer sess.Close()

	resolvedIP := ""
	if flagAutoIP {
		ip, ipErr := resolveAutoSourceIP(ctx, opts)
		if ipErr != nil {
			printControlAPIError(opts.stderr, "gw request", ipErr, false)
			return exitError
		}
		resolvedIP = ip
		for i := range subInput.Pairs {
			subInput.Pairs[i].SourceIP = ip
		}
	}

	var res gwclient.RequestSubmission
	if useRawJSON {
		res, err = sess.SubmitRequestRaw(ctx, rawJSON)
	} else {
		res, err = sess.SubmitRequest(ctx, subInput)
	}
	if err != nil {
		if resolvedIP != "" {
			fmt.Fprintf(opts.stderr, "gw request: resolved source_ip: %s\n", gwclient.SanitizeDisplayText(resolvedIP))
		}
		printControlAPIError(opts.stderr, "gw request", err, true)
		return exitError
	}

	var subBuf bytes.Buffer
	if resolvedIP != "" {
		fmt.Fprintf(&subBuf, "source_ip: %s\n", gwclient.SanitizeDisplayText(resolvedIP))
	}
	// Always print the complete submission (including any auto-issued grant IDs
	// in a mixed batch) before waiting on pending approval.
	printRequestSubmission(&subBuf, res)
	committedNote := "request was committed on the gateway"
	if res.RequestID != "" {
		committedNote = fmt.Sprintf("request %s was committed on the gateway", gwclient.SanitizeDisplayText(res.RequestID))
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw request", subBuf.Bytes(), committedNote) {
		return exitError
	}

	if res.Status == gwclient.RequestStatePending && pf.bools["wait"] && res.RequestID != "" {
		view, waitErr := sess.WaitRequestStatus(ctx, res.RequestID, gwclient.MaxWaitPollSeconds)
		if waitErr != nil {
			printControlAPIError(opts.stderr, "gw request", waitErr, false)
			return exitError
		}
		var waitBuf bytes.Buffer
		printRequestView(&waitBuf, view, false)
		waitNote := fmt.Sprintf("request %s reached status %s on the gateway",
			gwclient.SanitizeDisplayText(view.RequestID),
			gwclient.SanitizeDisplayText(string(view.Status)),
		)
		if !writeCheckedOutput(opts.stdout, opts.stderr, "gw request", waitBuf.Bytes(), waitNote) {
			return exitError
		}
		return exitCodeForRequestState(view.Status)
	}

	return exitCodeForRequestState(res.Status)
}

type deadlineReader interface {
	SetReadDeadline(time.Time) error
}

func readWithContext(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		data []byte
		err  error
	}
	ch := make(chan result, 1)
	var stopDeadline func() bool
	if dl, ok := r.(deadlineReader); ok {
		stopDeadline = context.AfterFunc(ctx, func() {
			_ = dl.SetReadDeadline(time.Now())
		})
	}
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, limit))
		ch <- result{data: data, err: err}
	}()
	select {
	case <-ctx.Done():
		if stopDeadline != nil {
			stopDeadline()
		}
		return nil, ctx.Err()
	case res := <-ch:
		if stopDeadline != nil {
			stopDeadline()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return res.data, res.err
	}
}

func readAndValidateRequestJSON(ctx context.Context, src string, opts cliOptions) ([]byte, int) {
	var raw []byte
	if src == "-" {
		in := opts.stdin
		if in == nil {
			in = os.Stdin
		}
		data, err := readWithContext(ctx, in, maxRequestJSONFileBytes+1)
		if err != nil {
			printControlAPIError(opts.stderr, "gw request", fmt.Errorf("read stdin: %w", err), false)
			return nil, exitError
		}
		raw = data
	} else {
		if err := ctx.Err(); err != nil {
			printControlAPIError(opts.stderr, "gw request", err, false)
			return nil, exitError
		}
		fd, err := syscall.Open(src, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			fmt.Fprintln(opts.stderr, "gw request: cannot open --json file")
			return nil, exitError
		}
		f := os.NewFile(uintptr(fd), src)
		defer f.Close()
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			fmt.Fprintln(opts.stderr, "gw request: --json path must be a regular file")
			return nil, exitError
		}
		data, err := io.ReadAll(io.LimitReader(f, maxRequestJSONFileBytes+1))
		if err != nil {
			fmt.Fprintln(opts.stderr, "gw request: failed to read --json file")
			return nil, exitError
		}
		raw = data
	}
	if len(raw) > maxRequestJSONFileBytes {
		fmt.Fprintln(opts.stderr, "gw request: --json input exceeds 256 KiB limit")
		return nil, exitError
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		fmt.Fprintln(opts.stderr, "gw request: --json input must be a JSON object")
		return nil, exitUsage
	}
	// Use JSON v2 strict unmarshaling (matching the server's readControlJSON)
	// so unknown fields, case-mismatched fields, duplicate object keys, and
	// trailing tokens are rejected rather than collapsed.
	var in gwclient.RequestSubmissionInput
	if err := jsonv2.Unmarshal(trimmed, &in, jsonv2.RejectUnknownMembers(true)); err != nil {
		fmt.Fprintln(opts.stderr, "gw request: invalid --json request object")
		return nil, exitUsage
	}
	if invalidRedemptionLimit(in.Defaults.MaxRedemptions) || slices.ContainsFunc(in.Pairs, func(p gwclient.PairInput) bool {
		return invalidRedemptionLimit(p.MaxRedemptions)
	}) {
		fmt.Fprintln(opts.stderr, "gw request: max_redemptions must be an integer from 1 to 2147483647")
		return nil, exitUsage
	}
	if in.Defaults.SourceIP == "auto" || slices.ContainsFunc(in.Pairs, func(p gwclient.PairInput) bool { return p.SourceIP == "auto" }) {
		fmt.Fprintln(opts.stderr, "gw request: source_ip \"auto\" is not supported in --json; pass an explicit IPv4 address (from \"gw aws-ip\") or use \"gw request <pair>... --source-ip auto\"")
		return nil, exitUsage
	}
	// Forward the exact original bytes unmodified.
	return raw, exitOK
}

func invalidRedemptionLimit(limit *int) bool {
	return limit != nil && (*limit <= 0 || *limit > math.MaxInt32)
}

func runStatus(ctx context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, []flagSpec{
		{name: "wait", kind: flagBool},
	})
	if !ok {
		fmt.Fprintf(opts.stderr, "gw status: %s; run \"gw status --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printStatusUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "gw status: unexpected positional argument; run \"gw status --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "gw status", err, false)
		return exitError
	}
	defer sess.Close()

	wait := pf.bools["wait"]
	if len(pf.positional) == 1 {
		reqID := pf.positional[0]
		var view gwclient.RequestView
		if wait {
			view, err = sess.WaitRequestStatus(ctx, reqID, gwclient.MaxWaitPollSeconds)
		} else {
			view, err = sess.GetRequestStatus(ctx, reqID, 0)
		}
		if err != nil {
			printControlAPIError(opts.stderr, "gw status", err, false)
			return exitError
		}
		var outBuf bytes.Buffer
		printRequestView(&outBuf, view, true)
		if !writeCheckedOutput(opts.stdout, opts.stderr, "gw status", outBuf.Bytes(), "") {
			return exitError
		}
		return exitCodeForRequestState(view.Status)
	}

	// No request_id supplied.
	reqs, err := sess.ListAllRequests(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "gw status", err, false)
		return exitError
	}

	if wait {
		var pendingIDs []string
		for _, r := range reqs {
			if r.Status == gwclient.RequestStatePending {
				pendingIDs = append(pendingIDs, r.RequestID)
			}
		}
		if len(pendingIDs) > 1 {
			fmt.Fprintln(opts.stderr, "gw status: multiple pending requests; pass a request_id with --wait")
			return exitUsage
		}
		if len(pendingIDs) == 1 {
			view, waitErr := sess.WaitRequestStatus(ctx, pendingIDs[0], gwclient.MaxWaitPollSeconds)
			if waitErr != nil {
				printControlAPIError(opts.stderr, "gw status", waitErr, false)
				return exitError
			}
			var outBuf bytes.Buffer
			printRequestView(&outBuf, view, true)
			if !writeCheckedOutput(opts.stdout, opts.stderr, "gw status", outBuf.Bytes(), "") {
				return exitError
			}
			return exitCodeForRequestState(view.Status)
		}
	}

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "gw status", err, false)
		return exitError
	}
	var outBuf bytes.Buffer
	printOverallStatus(&outBuf, caps, reqs)
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw status", outBuf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func runRelease(ctx context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, []flagSpec{
		{name: "all", kind: flagBool},
		{name: "grant", kind: flagStringSlice},
		{name: "source-ip", kind: flagString},
	})
	if !ok {
		fmt.Fprintf(opts.stderr, "gw release: %s; run \"gw release --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printReleaseUsage(opts.stdout)
		return exitOK
	}

	all := pf.bools["all"]
	grantIDs := pf.slices["grant"]
	hasPos := len(pf.positional) > 0

	selectorKinds := 0
	if all {
		selectorKinds++
	}
	if len(grantIDs) > 0 {
		selectorKinds++
	}
	if hasPos {
		selectorKinds++
	}
	if selectorKinds != 1 {
		fmt.Fprintln(opts.stderr, "gw release: specify exactly one of <permission>[=<target>]..., --grant <id>..., or --all; run \"gw release --help\" for usage")
		return exitUsage
	}
	for _, gid := range grantIDs {
		if gid == "" {
			fmt.Fprintln(opts.stderr, "gw release: --grant requires a non-empty grant ID; run \"gw release --help\" for usage")
			return exitUsage
		}
	}
	if pf.stringSet["source-ip"] {
		if !hasPos {
			fmt.Fprintln(opts.stderr, "gw release: --source-ip can only be used with pair selectors; run \"gw release --help\" for usage")
			return exitUsage
		}
		if pf.strings["source-ip"] == "" {
			fmt.Fprintln(opts.stderr, "gw release: --source-ip requires a non-empty value; run \"gw release --help\" for usage")
			return exitUsage
		}
	}

	var relIn gwclient.ReleaseInput
	switch {
	case all:
		relIn.All = true
	case len(grantIDs) > 0:
		relIn.GrantIDs = grantIDs
	default:
		parsed := parsePositionalPairs(pf.positional)
		sourceIP := pf.strings["source-ip"]
		relPairs := make([]gwclient.ReleasePair, len(parsed))
		for i, p := range parsed {
			relPairs[i] = gwclient.ReleasePair{
				Permission: p.Permission,
				Target:     p.Target,
				SourceIP:   sourceIP,
			}
		}
		relIn.Pairs = relPairs
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "gw release", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.Release(ctx, relIn)
	if err != nil {
		printControlAPIError(opts.stderr, "gw release", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	printReleaseResponse(&outBuf, res)
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw release", outBuf.Bytes(), "release was committed on the gateway") {
		return exitError
	}
	return exitOK
}

func runCaps(ctx context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, []flagSpec{
		{name: "json", kind: flagBool},
	})
	if !ok {
		fmt.Fprintf(opts.stderr, "gw caps: %s; run \"gw caps --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printCapsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "gw caps: unexpected positional argument; run \"gw caps --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "gw caps", err, false)
		return exitError
	}
	defer sess.Close()

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "gw caps", err, false)
		return exitError
	}
	sanitized := gwclient.SanitizeCapabilities(caps)

	if pf.bools["json"] {
		encoded, err := json.MarshalIndent(sanitized, "", "  ")
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw caps: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitError
		}
		encoded = append(encoded, '\n')
		if !writeCheckedOutput(opts.stdout, opts.stderr, "gw caps", encoded, "") {
			return exitError
		}
		return exitOK
	}
	var buf bytes.Buffer
	printCapabilities(&buf, sanitized)
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw caps", buf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func runDocs(ctx context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "gw docs: %s; run \"gw docs --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printDocsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "gw docs: unexpected positional argument; run \"gw docs --help\" for usage")
		return exitUsage
	}

	topic := gwclient.DefaultDocsTopic
	if len(pf.positional) == 1 {
		topic = pf.positional[0]
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "gw docs", err, false)
		return exitError
	}
	defer sess.Close()

	doc, err := sess.GetDocs(ctx, topic)
	if err != nil {
		printControlAPIError(opts.stderr, "gw docs", err, false)
		return exitError
	}

	cleaned := gwclient.SanitizeMultilineDisplayText(doc)
	if !strings.HasSuffix(cleaned, "\n") {
		cleaned += "\n"
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw docs", []byte(cleaned), "") {
		return exitError
	}
	return exitOK
}

func printControlAPIError(stderr io.Writer, prefix string, err error, isRequestSubmission bool) {
	var apiErr *gwclient.RemoteAPIError
	if errors.As(err, &apiErr) && len(apiErr.Pairs) > 0 {
		if isRequestSubmission {
			fmt.Fprintf(stderr, "%s: request rejected; nothing was created\n", prefix)
		} else {
			fmt.Fprintf(stderr, "%s: rejected\n", prefix)
		}
		for _, issue := range apiErr.Pairs {
			msg := gwclient.SanitizeDisplayText(issue.Message)
			if msg == "" {
				msg = "rejected by gateway"
			}
			code := sanitizeIssueCode(issue.Code)
			if code != "" {
				fmt.Fprintf(stderr, "pair[%d] (%s): %s\n", issue.Index, code, msg)
			} else {
				fmt.Fprintf(stderr, "pair[%d]: %s\n", issue.Index, msg)
			}
			if sug := gwclient.SanitizeDisplayText(issue.Suggestion); sug != "" {
				fmt.Fprintf(stderr, "  suggestion: %s\n", sug)
			}
			if usage := gwclient.SanitizeDisplayText(issue.Usage); usage != "" {
				fmt.Fprintf(stderr, "  usage: %s\n", usage)
			}
		}
		return
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "%s: interrupted\n", prefix)
		return
	}
	if apiErr != nil && apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
		fmt.Fprintf(stderr, "%s: %s (retry after %ds)\n", prefix, gwclient.SanitizeDisplayText(apiErr.Error()), apiErr.RetryAfter)
		return
	}
	fmt.Fprintf(stderr, "%s: %s\n", prefix, gwclient.SanitizeDisplayText(err.Error()))
}

func sanitizeIssueCode(code string) string {
	if code == "" || len(code) > 64 {
		return ""
	}
	if gwclient.ScrubSecrets(code) != code {
		return ""
	}
	for _, r := range code {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return ""
		}
	}
	return code
}

func printRequestSubmission(w io.Writer, res gwclient.RequestSubmission) {
	fmt.Fprintf(w, "status: %s\n", gwclient.SanitizeDisplayText(string(res.Status)))
	if res.Status == gwclient.RequestStatePending {
		if res.RequestID != "" {
			fmt.Fprintf(w, "request_id: %s\n", gwclient.SanitizeDisplayText(res.RequestID))
		}
		if res.ApprovalURL != "" {
			fmt.Fprintf(w, "approval_url: %s\n", gwclient.SanitizeDisplayText(res.ApprovalURL))
		}
	}
	for _, p := range res.Pairs {
		fmt.Fprintln(w, formatPairOutcomeLine(p, res.Status))
	}
}

func printRequestView(w io.Writer, view gwclient.RequestView, includeID bool) {
	if includeID {
		fmt.Fprintf(w, "request_id: %s\n", gwclient.SanitizeDisplayText(view.RequestID))
	}
	fmt.Fprintf(w, "status: %s\n", gwclient.SanitizeDisplayText(string(view.Status)))
	if view.Status == gwclient.RequestStatePending && view.ApprovalURL != "" {
		fmt.Fprintf(w, "approval_url: %s\n", gwclient.SanitizeDisplayText(view.ApprovalURL))
	}
	if !view.CreatedAt.IsZero() {
		fmt.Fprintf(w, "created_at: %s\n", view.CreatedAt.UTC().Format(time.RFC3339))
	}
	if !view.ExpiresAt.IsZero() {
		fmt.Fprintf(w, "expires_at: %s\n", view.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if view.TerminalAt != nil && !view.TerminalAt.IsZero() {
		fmt.Fprintf(w, "terminal_at: %s\n", view.TerminalAt.UTC().Format(time.RFC3339))
	}
	if view.TerminalReason != "" {
		fmt.Fprintf(w, "terminal_reason: %s\n", gwclient.SanitizeDisplayText(view.TerminalReason))
	}
	if view.Reason != "" {
		fmt.Fprintf(w, "reason: %s\n", gwclient.SanitizeDisplayText(view.Reason))
	}
	for _, p := range view.Pairs {
		fmt.Fprintln(w, formatPairOutcomeLine(p, view.Status))
	}
}

func formatPairOutcomeLine(p gwclient.RequestPairResult, reqStatus gwclient.RequestState) string {
	outcome := gwclient.SanitizeDisplayText(p.Outcome)
	if outcome == "" {
		outcome = "grant"
	}
	var parts []string
	parts = append(parts, outcome, gwclient.SanitizeDisplayText(p.Permission))
	if p.Target != "" {
		parts = append(parts, gwclient.SanitizeDisplayText(p.Target))
	}
	if p.Scope != nil && len(*p.Scope) > 0 {
		clean := make([]string, len(*p.Scope))
		for i, s := range *p.Scope {
			clean[i] = gwclient.SanitizeDisplayText(s)
		}
		parts = append(parts, "scope="+strings.Join(clean, ","))
	}
	if p.SourceIP != "" {
		parts = append(parts, "source_ip="+gwclient.SanitizeDisplayText(p.SourceIP))
	}
	if p.GrantID != "" {
		parts = append(parts, "grant_id="+gwclient.SanitizeDisplayText(p.GrantID))
	} else if reqStatus == gwclient.RequestStatePending {
		parts = append(parts, "pending")
	}
	if p.Lifetime != "" {
		parts = append(parts, "lifetime="+gwclient.SanitizeDisplayText(p.Lifetime))
	}
	parts = append(parts, fmt.Sprintf("refresh=%t", p.Refresh))
	if p.ExpiresAt != nil && !p.ExpiresAt.IsZero() {
		parts = append(parts, "expires_at="+p.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return strings.Join(appendRedemptionTerms(parts, p), " ")
}

func formatLiveGrantLine(g gwclient.RequestPairResult) string {
	var parts []string
	if g.GrantID != "" {
		parts = append(parts, gwclient.SanitizeDisplayText(g.GrantID))
	}
	parts = append(parts, gwclient.SanitizeDisplayText(g.Permission))
	if g.Target != "" {
		parts = append(parts, gwclient.SanitizeDisplayText(g.Target))
	}
	if g.Scope != nil && len(*g.Scope) > 0 {
		clean := make([]string, len(*g.Scope))
		for i, s := range *g.Scope {
			clean[i] = gwclient.SanitizeDisplayText(s)
		}
		parts = append(parts, "scope="+strings.Join(clean, ","))
	}
	if g.SourceIP != "" {
		parts = append(parts, "source_ip="+gwclient.SanitizeDisplayText(g.SourceIP))
	}
	if g.Lifetime != "" {
		parts = append(parts, "lifetime="+gwclient.SanitizeDisplayText(g.Lifetime))
	}
	parts = append(parts, fmt.Sprintf("refresh=%t", g.Refresh))
	if g.ExpiresAt != nil && !g.ExpiresAt.IsZero() {
		parts = append(parts, "expires_at="+g.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return strings.Join(appendRedemptionTerms(parts, g), " ")
}

func appendRedemptionTerms(parts []string, grant gwclient.RequestPairResult) []string {
	if grant.MaxRedemptions > 0 {
		parts = append(parts, fmt.Sprintf("max_redemptions=%d", grant.MaxRedemptions))
	}
	if grant.RemainingRedemptions != nil {
		parts = append(parts, fmt.Sprintf("remaining_redemptions=%d", *grant.RemainingRedemptions))
	}
	return parts
}

func printOverallStatus(w io.Writer, caps gwclient.CapabilitiesResponse, reqs []gwclient.RequestView) {
	fmt.Fprintf(w, "name: %s\n", gwclient.SanitizeDisplayText(caps.Name))
	fmt.Fprintf(w, "client: %s\n", gwclient.SanitizeDisplayText(caps.Client))
	fmt.Fprintf(w, "principal_id: %s\n", gwclient.SanitizeDisplayText(caps.PrincipalID))
	if !caps.NotAfter.IsZero() {
		fmt.Fprintf(w, "not_after: %s\n", caps.NotAfter.UTC().Format(time.RFC3339))
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
		fmt.Fprintf(w, "enrollment_expires_at: %s\n", caps.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	}

	fmt.Fprintf(w, "live_grants: %d\n", len(caps.LiveGrants))
	for _, g := range caps.LiveGrants {
		fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
	}

	fmt.Fprintf(w, "requests: %d\n", len(reqs))
	for _, r := range reqs {
		var parts []string
		parts = append(parts,
			gwclient.SanitizeDisplayText(r.RequestID),
			gwclient.SanitizeDisplayText(string(r.Status)),
			fmt.Sprintf("pairs=%d", len(r.Pairs)),
		)
		if !r.CreatedAt.IsZero() {
			parts = append(parts, "created_at="+r.CreatedAt.UTC().Format(time.RFC3339))
		}
		if r.Status == gwclient.RequestStatePending && r.ApprovalURL != "" {
			parts = append(parts, "approval_url="+gwclient.SanitizeDisplayText(r.ApprovalURL))
		}
		if r.TerminalReason != "" {
			parts = append(parts, "terminal_reason="+gwclient.SanitizeDisplayText(r.TerminalReason))
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
	}
}

func printReleaseResponse(w io.Writer, res gwclient.ReleaseResponse) {
	fmt.Fprintf(w, "released_grants: %d\n", len(res.ReleasedGrantIDs))
	for _, id := range res.ReleasedGrantIDs {
		fmt.Fprintf(w, "  %s\n", gwclient.SanitizeDisplayText(id))
	}
	fmt.Fprintf(w, "canceled_requests: %d\n", len(res.CanceledRequestIDs))
	for _, id := range res.CanceledRequestIDs {
		fmt.Fprintf(w, "  %s\n", gwclient.SanitizeDisplayText(id))
	}
	fmt.Fprintf(w, "remaining_grants: %d\n", len(res.Remaining))
	for _, g := range res.Remaining {
		fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
	}
}

func printCapabilities(w io.Writer, caps gwclient.CapabilitiesResponse) {
	fmt.Fprintf(w, "name: %s\n", gwclient.SanitizeDisplayText(caps.Name))
	fmt.Fprintf(w, "client: %s\n", gwclient.SanitizeDisplayText(caps.Client))
	fmt.Fprintf(w, "principal_id: %s\n", gwclient.SanitizeDisplayText(caps.PrincipalID))
	if caps.BranchPrefix != "" {
		fmt.Fprintf(w, "branch_prefix: %s\n", gwclient.SanitizeDisplayText(caps.BranchPrefix))
	}
	if !caps.EnrolledAt.IsZero() {
		fmt.Fprintf(w, "enrolled_at: %s\n", caps.EnrolledAt.UTC().Format(time.RFC3339))
	}
	if !caps.NotBefore.IsZero() {
		fmt.Fprintf(w, "not_before: %s\n", caps.NotBefore.UTC().Format(time.RFC3339))
	}
	if !caps.NotAfter.IsZero() {
		fmt.Fprintf(w, "not_after: %s\n", caps.NotAfter.UTC().Format(time.RFC3339))
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
		fmt.Fprintf(w, "enrollment_expires_at: %s\n", caps.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	}

	if caps.Agent != nil {
		if caps.Agent.HTTPSOrigin != "" {
			fmt.Fprintf(w, "https_origin: %s\n", gwclient.SanitizeDisplayText(caps.Agent.HTTPSOrigin))
		}
		if caps.Agent.SSHHost != "" {
			fmt.Fprintf(w, "ssh_host: %s\n", gwclient.SanitizeDisplayText(caps.Agent.SSHHost))
		}
		if caps.Agent.SSHPort > 0 {
			fmt.Fprintf(w, "ssh_port: %d\n", caps.Agent.SSHPort)
		}
		if caps.Agent.KnownHostsPath != "" {
			fmt.Fprintf(w, "known_hosts_path: %s\n", gwclient.SanitizeDisplayText(caps.Agent.KnownHostsPath))
		}
	}
	if caps.SSHCertificateLifetime != "" {
		fmt.Fprintf(w, "ssh_certificate_lifetime: %s\n", gwclient.SanitizeDisplayText(caps.SSHCertificateLifetime))
	}
	if caps.CommitIdentity != nil {
		fmt.Fprintf(w, "commit_identity: %s <%s>\n",
			gwclient.SanitizeDisplayText(caps.CommitIdentity.Name),
			gwclient.SanitizeDisplayText(caps.CommitIdentity.Email),
		)
	}
	if caps.SigningPublicKey != "" {
		fmt.Fprintf(w, "signing_public_key: %s\n", gwclient.SanitizeDisplayText(caps.SigningPublicKey))
	}

	fmt.Fprintf(w, "lifetimes: default=%s maximum=%s options=%s\n",
		gwclient.SanitizeDisplayText(caps.Lifetimes.Default),
		gwclient.SanitizeDisplayText(caps.Lifetimes.Maximum),
		gwclient.SanitizeDisplayText(strings.Join(caps.Lifetimes.Options, ",")),
	)
	if caps.GitHubScope != "" {
		fmt.Fprintf(w, "github_scope: %s\n", gwclient.SanitizeDisplayText(caps.GitHubScope))
	}

	fmt.Fprintf(w, "permissions: %d\n", len(caps.Permissions))
	for _, p := range caps.Permissions {
		line := gwclient.SanitizeDisplayText(p.Permission)
		if p.TargetFormat != "" {
			line += " " + gwclient.SanitizeDisplayText(p.TargetFormat)
		}
		if p.Description != "" {
			line += " - " + gwclient.SanitizeDisplayText(p.Description)
		}
		fmt.Fprintf(w, "  %s\n", line)
	}

	if len(caps.RepoPolicies) > 0 {
		fmt.Fprintf(w, "repo_policies: %d\n", len(caps.RepoPolicies))
		for _, rp := range caps.RepoPolicies {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(rp.Repo))
			if len(rp.AllowedBases) > 0 {
				parts = append(parts, "allowed_bases="+gwclient.SanitizeDisplayText(strings.Join(rp.AllowedBases, ",")))
			}
			if len(rp.ProtectedPaths) > 0 {
				parts = append(parts, "protected_paths="+gwclient.SanitizeDisplayText(strings.Join(rp.ProtectedPaths, ",")))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.AWSTemplates) > 0 {
		fmt.Fprintf(w, "aws_templates: %d\n", len(caps.AWSTemplates))
		for _, t := range caps.AWSTemplates {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(t.Name))
			if t.SourceIPFromAgent {
				parts = append(parts, "source_ip_from_agent=true")
			}
			if len(t.SourceIPs) > 0 {
				parts = append(parts, "source_ips="+gwclient.SanitizeDisplayText(strings.Join(t.SourceIPs, ",")))
			}
			if len(t.AllowedRegions) > 0 {
				parts = append(parts, "allowed_regions="+gwclient.SanitizeDisplayText(strings.Join(t.AllowedRegions, ",")))
			}
			if t.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(t.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.Boxes) > 0 {
		fmt.Fprintf(w, "boxes: %d\n", len(caps.Boxes))
		for _, b := range caps.Boxes {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(b.Name))
			if len(b.Accounts) > 0 {
				parts = append(parts, "accounts="+gwclient.SanitizeDisplayText(strings.Join(b.Accounts, ",")))
			}
			if b.Host != "" {
				parts = append(parts, "host="+gwclient.SanitizeDisplayText(b.Host))
			}
			if b.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(b.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.Secrets) > 0 {
		fmt.Fprintf(w, "secrets: %d\n", len(caps.Secrets))
		for _, sec := range caps.Secrets {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(sec.Name))
			if sec.Raw {
				parts = append(parts, "raw=true")
			}
			if len(sec.Destinations) > 0 {
				parts = append(parts, "destinations="+gwclient.SanitizeDisplayText(strings.Join(sec.Destinations, ",")))
			}
			if sec.Upgrade {
				parts = append(parts, "upgrade=true")
			}
			if sec.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(sec.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.HetznerProjects) > 0 {
		fmt.Fprintf(w, "hetzner_projects: %d\n", len(caps.HetznerProjects))
		for _, hp := range caps.HetznerProjects {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(hp.Name))
			if len(hp.ScopeLabelKeys) > 0 {
				parts = append(parts, "scope_label_keys="+gwclient.SanitizeDisplayText(strings.Join(hp.ScopeLabelKeys, ",")))
			}
			if len(hp.AgentLabelKeys) > 0 {
				parts = append(parts, "agent_label_keys="+gwclient.SanitizeDisplayText(strings.Join(hp.AgentLabelKeys, ",")))
			}
			if hp.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(hp.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if caps.Cloudflare != nil {
		fmt.Fprintf(w, "cloudflare: destination=%s api_base_url=%s\n",
			gwclient.SanitizeDisplayText(caps.Cloudflare.Destination),
			gwclient.SanitizeDisplayText(caps.Cloudflare.APIBaseURL),
		)
		for _, sc := range caps.Cloudflare.Scopes {
			line := gwclient.SanitizeDisplayText(sc.Name)
			if sc.Description != "" {
				line += " - " + gwclient.SanitizeDisplayText(sc.Description)
			}
			fmt.Fprintf(w, "  %s\n", line)
		}
	}

	if len(caps.ApprovalFree) > 0 {
		fmt.Fprintf(w, "approval_free: %d\n", len(caps.ApprovalFree))
		for _, rule := range caps.ApprovalFree {
			fmt.Fprintf(w, "  %s\n", gwclient.SanitizeDisplayText(rule))
		}
	}

	fmt.Fprintf(w, "live_grants: %d\n", len(caps.LiveGrants))
	for _, g := range caps.LiveGrants {
		fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
	}
}
