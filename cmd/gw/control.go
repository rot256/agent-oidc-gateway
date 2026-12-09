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
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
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
	fmt.Fprintln(w, "  --source-ip <ip|auto>     AWS source IP binding (default: auto via checkip.amazonaws.com for bound templates)")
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
	return gwclient.PublicIPv4(ctx, opts.getenv)
}

func hasAWSPair(pairs []gwclient.PairInput) bool {
	return slices.ContainsFunc(pairs, func(p gwclient.PairInput) bool {
		return aws.IsPermission(p.Permission)
	})
}

func awsAutoSourceIPIndices(pairs []gwclient.PairInput, templates []gwclient.AWSTemplateCapability) []int {
	requiresSourceIP := make(map[string]bool, len(templates))
	for _, tmpl := range templates {
		requiresSourceIP[tmpl.Name] = tmpl.SourceIPFromAgent
	}
	var indices []int
	for i, p := range pairs {
		if !aws.IsPermission(p.Permission) {
			continue
		}
		target, err := aws.ParseTarget(p.Target)
		if err != nil {
			continue
		}
		if requiresSourceIP[target.Template] {
			indices = append(indices, i)
		}
	}
	return indices
}

func printAutoSourceIPError(w io.Writer, err error) {
	if errors.Is(err, context.Canceled) {
		printControlAPIError(w, "gw request", err, false)
		return
	}
	fmt.Fprintf(w, "gw request: automatic source IP lookup failed: %s; pass --source-ip <ip>\n",
		gwclient.SanitizeDisplayText(err.Error()))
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
	if !useRawJSON {
		var autoIPIndices []int
		// --source-ip auto and an omitted --source-ip both fill in the looked-up
		// address only for AWS pairs whose template is bound to a source IP.
		if (flagAutoIP || !pf.stringSet["source-ip"]) && hasAWSPair(subInput.Pairs) {
			caps, capErr := sess.GetCapabilities(ctx)
			if capErr != nil {
				printControlAPIError(opts.stderr, "gw request", capErr, false)
				return exitError
			}
			autoIPIndices = awsAutoSourceIPIndices(subInput.Pairs, caps.AWSTemplates)
		}
		if len(autoIPIndices) > 0 {
			ip, ipErr := resolveAutoSourceIP(ctx, opts)
			if ipErr != nil {
				printAutoSourceIPError(opts.stderr, ipErr)
				return exitError
			}
			resolvedIP = ip
			for _, idx := range autoIPIndices {
				subInput.Pairs[idx].SourceIP = ip
			}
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
		if view.Status == gwclient.RequestStateApproved && hasSignCommitPairResult(view.Pairs) {
			sess.RefreshCapabilitiesCacheBestEffort(ctx)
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

	if hasGrantedSignCommitPair(res.Status, res.Pairs) {
		sess.RefreshCapabilitiesCacheBestEffort(ctx)
	}

	return exitCodeForRequestState(res.Status)
}

func hasSignCommitPairResult(pairs []gwclient.RequestPairResult) bool {
	for _, p := range pairs {
		if p.Permission == sshpolicy.PermSignCommit {
			return true
		}
	}
	return false
}

func hasGrantedSignCommitPair(status gwclient.RequestState, pairs []gwclient.RequestPairResult) bool {
	for _, p := range pairs {
		if p.Permission == sshpolicy.PermSignCommit && (status == gwclient.RequestStateApproved || p.GrantID != "") {
			return true
		}
	}
	return false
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
		fmt.Fprintln(opts.stderr, "gw request: source_ip \"auto\" is not supported in --json; pass an explicit IP address or use \"gw request <pair>... --source-ip auto\"")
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
		if view.Status == gwclient.RequestStateApproved && hasSignCommitPairResult(view.Pairs) {
			sess.RefreshCapabilitiesCacheBestEffort(ctx)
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
			if view.Status == gwclient.RequestStateApproved && hasSignCommitPairResult(view.Pairs) {
				sess.RefreshCapabilitiesCacheBestEffort(ctx)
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
