package main

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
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

func flagSpecNames(specs []flagSpec) []string {
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.name
	}
	return names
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
func parsePositionalPairs(pos []string) ([]gwclient.PairInput, error) {
	if len(pos) == 0 {
		return nil, nil
	}
	pairs := make([]gwclient.PairInput, len(pos))
	for i, tok := range pos {
		if !utf8.ValidString(tok) {
			return nil, fmt.Errorf("%w: argument %d", gwclient.ErrInvalidUTF8, i+1)
		}
		perm, target, _ := strings.Cut(tok, "=")
		pairs[i] = gwclient.PairInput{
			Permission: perm,
			Target:     target,
		}
	}
	return pairs, nil
}

func printAddUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx add <permission>[=<target>]... [options]")
	fmt.Fprintln(w, "       bx add <capability>[=<target>]... [options]")
	fmt.Fprintln(w, "       bx add --intent <text> [<permission>[=<target>]...] [options]")
	fmt.Fprintln(w, "       bx add --intent-file <file|-> [<permission>[=<target>]...] [options]")
	fmt.Fprintln(w, "       bx add --json <file|->")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Add permissions and/or an intent: concrete pairs are granted at once when standing,")
	fmt.Fprintln(w, "instant, or approved automatically under an already-approved intent; otherwise they")
	fmt.Fprintln(w, "(and any submitted intent) are added to the single pending access request.")
	fmt.Fprintln(w, "Prints the approval link and expires_at, when the request expires undecided")
	fmt.Fprintln(w, "(the same link and time while that request remains pending).")
	fmt.Fprintln(w, "If an approval link is printed, send it once to the human as shown below.")
	fmt.Fprintln(w, "  Please approve <approval_url>")
	fmt.Fprintln(w, "Use the full URL as printed inside the angle brackets, then run bx wait.")
	fmt.Fprintln(w, "If the request is declined, report it and stop.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Each argument names one pair, split at the first '=', or a capability from")
	fmt.Fprintln(w, "bx caps, which adds every pair it expands to. All pairs and any intent are validated")
	fmt.Fprintln(w, "together on the server; if anything is rejected, nothing is changed.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --intent <text>           Include a task intent in the request (approved together with any pairs)")
	fmt.Fprintln(w, "  --intent-file <file|->    Read intent text from a file or stdin (\"-\")")
	fmt.Fprintln(w, "  --intent-lifetime <value> Rarely needed: lifetime for the intent (e.g. 30m, 2h, 7d)")
	fmt.Fprintln(w, "  --intent-refresh[=<bool>] Rarely needed: restart the intent lifetime on each use")
	fmt.Fprintln(w, "  --lifetime <value>        Rarely needed: lifetime instead of the configured terms:")
	fmt.Fprintln(w, "                            never, or a duration (e.g. 30m, 2h, 7d) within the maximum lifetime")
	fmt.Fprintln(w, "  --refresh[=<bool>]        Rarely needed: restart the lifetime on each admitted use")
	fmt.Fprintln(w, "                            (default: true when the pair has an idle timeout)")
	fmt.Fprintln(w, "  --source-ip <ip|auto>     AWS source IP binding (default: auto via checkip.amazonaws.com for bound templates)")
	fmt.Fprintln(w, "  --max-redemptions <n>     Requested raw grant redemption budget")
	fmt.Fprintln(w, "  --json <file|->           Read exact JSON request payload from file or stdin")
}

func printWaitUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx wait")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Wait for the most recent access request if it is pending, or report its")
	fmt.Fprintln(w, "outcome immediately if it was already decided.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exits 0 when approved, 11 when declined, 12 when expired, 13 when the")
	fmt.Fprintln(w, "selected request is gone, and 1 when canceled, missing, or on error.")
}

func printClearUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx clear")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Cancel the pending access request without touching active grants.")
}

func printStatusUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx status [--full]")
	fmt.Fprintln(w, "       bx status <request_id>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show live grants and pending or recent requests for this workspace identity,")
	fmt.Fprintln(w, "or inspect one request by ID. Grants requested through a capability show as")
	fmt.Fprintln(w, "one line per capability and target; --full lists each of their pairs.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "With <request_id>, exits 0 when approved, 10 when pending, 11 when declined,")
	fmt.Fprintln(w, "12 when expired, and 1 when canceled or on operational error. Use \"bx wait\" to")
	fmt.Fprintln(w, "wait for the pending request.")
}

func printRmUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx rm <permission>[=<target>]... [--source-ip <ip>]")
	fmt.Fprintln(w, "       bx rm <capability>[=<target>]...")
	fmt.Fprintln(w, "       bx rm --grant <grant_id> [--grant <grant_id> ...]")
	fmt.Fprintln(w, "       bx rm --all")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Release active grants for this identity. A capability releases every pair")
	fmt.Fprintln(w, "it expands to.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --all               Release all active grants")
	fmt.Fprintln(w, "  --grant <grant_id>  Release specific live grant IDs (repeatable)")
	fmt.Fprintln(w, "  --source-ip <ip>    Limit AWS pair release to one source IP binding")
}

func printCapsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx caps [--full] [--json]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show the capabilities this workspace identity can request (named sets of")
	fmt.Fprintln(w, "permissions Bxtion owner defined, requested with bx add <name>[=OWNER/REPO]),")
	fmt.Fprintln(w, "its live grants and its standing access.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --full   Also show every permission you can request, the configured")
	fmt.Fprintln(w, "           resources, and each pair of every capability and grant")
	fmt.Fprintln(w, "  --json   Print JSON (with --full, the whole capabilities response)")
}

func printDocsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx docs [<topic>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show Bxtion documentation for a topic (default: overview).")
}

func resolveAutoSourceIP(ctx context.Context, opts cliOptions) (string, error) {
	if opts.resolveAutoIP != nil {
		return opts.resolveAutoIP(ctx, opts.getenv)
	}
	return gwclient.PublicIPv4(ctx, opts.getenv)
}

func mayNeedAWSAutoIP(pairs []gwclient.PairInput) bool {
	return slices.ContainsFunc(pairs, func(p gwclient.PairInput) bool {
		return aws.IsPermission(p.Permission) || !strings.Contains(p.Permission, ":")
	})
}

func awsAutoSourceIPIndices(pairs []gwclient.PairInput, templates []gwclient.AWSTemplateCapability, capabilities []gwclient.CapabilityDescription) []int {
	return awsAutoSourceIPIndicesForAgent(pairs, templates, capabilities, "")
}

func awsAutoSourceIPIndicesForAgent(pairs []gwclient.PairInput, templates []gwclient.AWSTemplateCapability, capabilities []gwclient.CapabilityDescription, agentName string) []int {
	requiresSourceIP := make(map[string]bool, len(templates))
	for _, tmpl := range templates {
		requiresSourceIP[tmpl.Name] = tmpl.SourceIPFromAgent
	}
	capByName := make(map[string]gwclient.CapabilityDescription, len(capabilities))
	for _, c := range capabilities {
		capByName[c.Name] = c
	}
	needsIPForPair := func(perm, targetStr string) bool {
		if !aws.IsPermission(perm) {
			return false
		}
		target, err := aws.ParseTarget(targetStr)
		if err != nil {
			return false
		}
		return requiresSourceIP[target.Template]
	}
	var indices []int
	for i, p := range pairs {
		if needsIPForPair(p.Permission, p.Target) {
			indices = append(indices, i)
			continue
		}
		if capDesc, ok := capByName[p.Permission]; ok {
			for _, raw := range capDesc.Pairs {
				perm, targetStr, _ := strings.Cut(raw, "=")
				if agentName != "" {
					targetStr = strings.ReplaceAll(targetStr, "{agent}", agentName)
				}
				if needsIPForPair(perm, targetStr) {
					indices = append(indices, i)
					break
				}
			}
		}
	}
	return indices
}

func printAutoSourceIPError(w io.Writer, err error) {
	if errors.Is(err, context.Canceled) {
		printControlAPIError(w, "bx add", err, false)
		return
	}
	fmt.Fprintf(w, "bx add: %s; pass --source-ip <ip>\n", gwclient.FormatClientError(err))
}

func openControlSession(ctx context.Context, opts cliOptions) (*gwclient.GatewaySession, error) {
	return gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:          opts.cwd,
		Mode:         gwclient.CallModeControl,
		Getenv:       opts.getenv,
		Now:          opts.nowFn,
		Warnings:     opts.stderr,
		Notices:      opts.stderr,
		LegacyWarner: opts.legacyWarner,
	})
}

func exitCodeForRequestState(st gwclient.RequestState) exitCode {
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

var addFlagSpecs = []flagSpec{
	{name: "intent", kind: flagString},
	{name: "intent-file", kind: flagString},
	{name: "intent-lifetime", kind: flagString},
	{name: "intent-refresh", kind: flagBool},
	{name: "lifetime", kind: flagString},
	{name: "refresh", kind: flagBool},
	{name: "source-ip", kind: flagString},
	{name: "max-redemptions", kind: flagString},
	{name: "json", kind: flagString},
}

// addCommand is a parsed bx add command line.
type addCommand struct {
	help bool
	// jsonSource is the --json argument; the request is then read from it.
	jsonSource string
	// intentFile is the --intent-file argument; intent text is read from it.
	intentFile string
	input      gwclient.RequestSubmissionInput
	// lookupSourceIP is set when AWS pairs bound to a source IP get the
	// looked-up public address (--source-ip auto, or no --source-ip).
	lookupSourceIP bool
}

// parseAddArgs parses the arguments of bx add. On a usage error it returns
// the message bx add prints after "bx add: ".
func parseAddArgs(args []string) (addCommand, string, bool) {
	pf, errMsg, ok := parseInterspersedFlags(args, addFlagSpecs)
	if !ok {
		return addCommand{}, errMsg + "; run \"bx add --help\" for usage", false
	}
	if pf.help {
		return addCommand{help: true}, "", true
	}
	hasIntentText := pf.stringSet["intent"]
	hasIntentFile := pf.stringSet["intent-file"]
	hasIntent := hasIntentText || hasIntentFile
	if pf.stringSet["json"] {
		jsonSource := pf.strings["json"]
		if jsonSource == "" {
			return addCommand{}, "--json requires a file path or \"-\"; run \"bx add --help\" for usage", false
		}
		if len(pf.positional) > 0 || pf.stringSet["lifetime"] || pf.boolSet["refresh"] ||
			pf.stringSet["source-ip"] || pf.stringSet["max-redemptions"] ||
			hasIntent || pf.stringSet["intent-lifetime"] || pf.boolSet["intent-refresh"] {
			return addCommand{}, "--json cannot be combined with positional pairs, intent flags, or term flags", false
		}
		return addCommand{jsonSource: jsonSource}, "", true
	}
	if hasIntentText && hasIntentFile {
		return addCommand{}, "--intent and --intent-file cannot be used together", false
	}
	if !hasIntent && (pf.stringSet["intent-lifetime"] || pf.boolSet["intent-refresh"]) {
		return addCommand{}, "--intent-lifetime and --intent-refresh require --intent or --intent-file", false
	}
	if hasIntentFile && pf.strings["intent-file"] == "" {
		return addCommand{}, "--intent-file requires a file path or \"-\"; run \"bx add --help\" for usage", false
	}
	if len(pf.positional) == 0 && !hasIntent {
		return addCommand{}, "specify at least one permission[=target] or --intent; run \"bx add --help\" for usage", false
	}
	if pf.stringSet["lifetime"] && pf.strings["lifetime"] == "" {
		return addCommand{}, "--lifetime requires a non-empty value; run \"bx add --help\" for usage", false
	}
	if pf.stringSet["intent-lifetime"] && pf.strings["intent-lifetime"] == "" {
		return addCommand{}, "--intent-lifetime requires a non-empty value; run \"bx add --help\" for usage", false
	}
	if pf.stringSet["source-ip"] && pf.strings["source-ip"] == "" {
		return addCommand{}, "--source-ip requires a non-empty value; run \"bx add --help\" for usage", false
	}

	var maxRedemptions *int
	if pf.stringSet["max-redemptions"] {
		n, err := strconv.ParseInt(pf.strings["max-redemptions"], 10, 32)
		if err != nil || n <= 0 {
			return addCommand{}, "--max-redemptions must be an integer from 1 to 2147483647", false
		}
		maxRedemptions = new(int(n))
	}

	var refreshPtr *bool
	if pf.boolSet["refresh"] {
		v := pf.bools["refresh"]
		refreshPtr = &v
	}

	sourceIP := pf.strings["source-ip"]
	flagAutoIP := false
	if sourceIP == "auto" {
		flagAutoIP = true
		sourceIP = ""
	}

	pairs, err := parsePositionalPairs(pf.positional)
	if err != nil {
		return addCommand{}, gwclient.FormatClientError(err), false
	}
	if errMsg := validatePairsNoCatalogPlaceholders(pairs); errMsg != "" {
		return addCommand{}, errMsg, false
	}
	lifetime := pf.strings["lifetime"]
	intentLifetime := pf.strings["intent-lifetime"]
	if !utf8.ValidString(lifetime) || !utf8.ValidString(intentLifetime) || !utf8.ValidString(sourceIP) {
		return addCommand{}, gwclient.ErrInvalidUTF8.Error(), false
	}
	for i := range pairs {
		pairs[i].Lifetime = lifetime
		pairs[i].Refresh = refreshPtr
		pairs[i].SourceIP = sourceIP
		pairs[i].MaxRedemptions = maxRedemptions
	}

	var intentIn *gwclient.CreateIntentInput
	intentFile := ""
	if hasIntent {
		effLifetime := intentLifetime
		if effLifetime == "" && len(pairs) == 0 {
			effLifetime = lifetime
		}
		var effRefresh *bool
		if pf.boolSet["intent-refresh"] {
			v := pf.bools["intent-refresh"]
			effRefresh = &v
		} else if len(pairs) == 0 {
			effRefresh = refreshPtr
		}
		intentIn = &gwclient.CreateIntentInput{
			Lifetime: effLifetime,
			Refresh:  effRefresh,
		}
		if hasIntentText {
			text := pf.strings["intent"]
			if len(text) > gwclient.MaxIntentBytes {
				return addCommand{}, fmt.Sprintf("intent text exceeds %d-byte (16 KiB) limit", gwclient.MaxIntentBytes), false
			}
			if !utf8.ValidString(text) {
				return addCommand{}, gwclient.ErrInvalidUTF8.Error(), false
			}
			normalized, normErr := termtext.NormalizeIntentText(text)
			if normErr != nil {
				return addCommand{}, normErr.Error(), false
			}
			intentIn.Text = normalized
		} else {
			intentFile = pf.strings["intent-file"]
		}
	}

	return addCommand{
		intentFile:     intentFile,
		input:          gwclient.RequestSubmissionInput{Pairs: pairs, Intent: intentIn},
		lookupSourceIP: len(pairs) > 0 && (flagAutoIP || !pf.stringSet["source-ip"]) && mayNeedAWSAutoIP(pairs),
	}, "", true
}

func runAdd(ctx context.Context, args []string, opts cliOptions) exitCode {
	cmd, errMsg, ok := parseAddArgs(args)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx add: %s\n", errMsg)
		return exitUsage
	}
	if cmd.help {
		printAddUsage(opts.stdout)
		return exitOK
	}

	var (
		useRawJSON bool
		rawJSON    []byte
		subInput   = cmd.input
	)
	if cmd.jsonSource != "" {
		loadedRaw, loadedIn, code := readAndValidateRequestJSON(ctx, cmd.jsonSource, opts)
		if code != exitOK {
			return code
		}
		useRawJSON = true
		rawJSON = loadedRaw
		subInput = loadedIn
	} else if cmd.intentFile != "" {
		text, code := readAndValidateIntentFile(ctx, cmd.intentFile, opts)
		if code != exitOK {
			return code
		}
		subInput.Intent.Text = text
	}
	if errMsg := validatePairsNoCatalogPlaceholders(subInput.Pairs); errMsg != "" {
		fmt.Fprintf(opts.stderr, "bx add: %s\n", errMsg)
		return exitUsage
	}
	for _, p := range subInput.Pairs {
		if strings.HasPrefix(p.Target, gwclient.LegacySecretRefPrefix) {
			if opts.legacyWarner != nil {
				opts.legacyWarner.WarnOnce("secretref", fmt.Sprintf(
					"bx: warning: %q is deprecated and will be removed in a later release; use %q instead",
					gwclient.LegacySecretRefPrefix, gwclient.SecretRefPrefix,
				))
			} else {
				gwclient.WarnLegacySecretRef(opts.stderr)
			}
			break
		}
	}

	// Open and validate the workspace session before any external source-IP
	// lookup so uninitialized workspaces or missing BX_ORIGIN fail locally.
	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx add", err, false)
		return exitError
	}
	defer sess.Close()

	resolvedIP := ""
	if !useRawJSON {
		var autoIPIndices []int
		var caps gwclient.CapabilitiesResponse
		var capsFetched bool
		needCaps := cmd.lookupSourceIP || subInput.Intent != nil
		if needCaps {
			var capErr error
			caps, capErr = sess.GetCapabilities(ctx)
			if capErr != nil {
				if cmd.lookupSourceIP {
					printControlAPIError(opts.stderr, "bx add", capErr, false)
					return exitError
				}
			} else {
				capsFetched = true
			}
		}
		if capsFetched && subInput.Intent != nil && !caps.HasAutoRules {
			fmt.Fprintln(opts.stderr, `bx add: notice: no automatic access rules apply to this client; this intent will not grant anything automatically — use "bx add" to request each permission`)
		}
		// --source-ip auto and an omitted --source-ip both fill in the looked-up
		// address only for AWS pairs whose template is bound to a source IP.
		if cmd.lookupSourceIP {
			autoIPIndices = awsAutoSourceIPIndicesForAgent(subInput.Pairs, caps.AWSTemplates, caps.Capabilities, caps.Name)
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
			fmt.Fprintf(opts.stderr, "bx add: resolved source_ip: %s\n", gwclient.SanitizeDisplayText(resolvedIP))
		}
		printControlAPIError(opts.stderr, "bx add", err, true)
		return exitError
	}

	var subBuf bytes.Buffer
	if resolvedIP != "" {
		fmt.Fprintf(&subBuf, "source_ip: %s\n", gwclient.SanitizeDisplayText(resolvedIP))
	}
	printRequestSubmission(&subBuf, res)
	committedNote := "request was committed on Bxtion"
	if res.RequestID != "" {
		committedNote = fmt.Sprintf("request %s was committed on Bxtion", gwclient.SanitizeDisplayText(res.RequestID))
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx add", subBuf.Bytes(), committedNote) {
		return exitError
	}

	return exitCodeForRequestState(res.Status)
}

func runWait(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx wait: %s; run \"bx wait --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printWaitUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx wait: unexpected positional argument; run \"bx wait --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx wait", err, false)
		return exitError
	}
	defer sess.Close()

	page, err := sess.ListRequests(ctx, 1, "")
	if err != nil {
		printControlAPIError(opts.stderr, "bx wait", err, false)
		return exitError
	}
	if len(page.Requests) == 0 {
		fmt.Fprintln(opts.stderr, "bx wait: no pending request (pending requests do not survive a Bxtion restart); run \"bx add\" to request access")
		return exitError
	}
	view := page.Requests[0]
	if view.Status == gwclient.RequestStatePending {
		view, err = sess.WaitPendingStatus(ctx, view.PendingID, view.PendingGeneration, gwclient.MaxWaitPollSeconds)
		if err != nil {
			printControlAPIError(opts.stderr, "bx wait", err, false)
			if errors.Is(err, gwclient.ErrPendingRequestGone) {
				return exitPendingGone
			}
			return exitError
		}
	}
	var outBuf bytes.Buffer
	printRequestView(&outBuf, view, true)
	waitNote := fmt.Sprintf("request %s reached status %s on Bxtion",
		gwclient.SanitizeDisplayText(view.RequestID),
		gwclient.SanitizeDisplayText(string(view.Status)),
	)
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx wait", outBuf.Bytes(), waitNote) {
		return exitError
	}
	return exitCodeForRequestState(view.Status)
}

func runClear(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx clear: %s; run \"bx clear --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printClearUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx clear: unexpected positional argument; run \"bx clear --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx clear", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.ClearPending(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx clear", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	committedNote := ""
	if len(res.CanceledRequestIDs) == 0 {
		fmt.Fprintln(&outBuf, "no pending request")
	} else {
		committedNote = "pending request was canceled on Bxtion"
		for _, id := range res.CanceledRequestIDs {
			fmt.Fprintf(&outBuf, "canceled: %s\n", gwclient.SanitizeDisplayText(id))
		}
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx clear", outBuf.Bytes(), committedNote) {
		return exitError
	}
	return exitOK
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

func readAndValidateRequestJSON(ctx context.Context, src string, opts cliOptions) ([]byte, gwclient.RequestSubmissionInput, exitCode) {
	var raw []byte
	if src == "-" {
		in := opts.stdin
		if in == nil {
			in = os.Stdin
		}
		data, err := readWithContext(ctx, in, maxRequestJSONFileBytes+1)
		if err != nil {
			printControlAPIError(opts.stderr, "bx add", fmt.Errorf("read stdin: %w", err), false)
			return nil, gwclient.RequestSubmissionInput{}, exitError
		}
		raw = data
	} else {
		if err := ctx.Err(); err != nil {
			printControlAPIError(opts.stderr, "bx add", err, false)
			return nil, gwclient.RequestSubmissionInput{}, exitError
		}
		fd, err := syscall.Open(src, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			fmt.Fprintln(opts.stderr, "bx add: cannot open --json file")
			return nil, gwclient.RequestSubmissionInput{}, exitError
		}
		f := os.NewFile(uintptr(fd), src)
		defer f.Close()
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			fmt.Fprintln(opts.stderr, "bx add: --json path must be a regular file")
			return nil, gwclient.RequestSubmissionInput{}, exitError
		}
		data, err := io.ReadAll(io.LimitReader(f, maxRequestJSONFileBytes+1))
		if err != nil {
			fmt.Fprintln(opts.stderr, "bx add: failed to read --json file")
			return nil, gwclient.RequestSubmissionInput{}, exitError
		}
		raw = data
	}
	if len(raw) > maxRequestJSONFileBytes {
		fmt.Fprintln(opts.stderr, "bx add: --json input exceeds 256 KiB limit")
		return nil, gwclient.RequestSubmissionInput{}, exitError
	}

	trimmed := strictjson.TrimWhitespace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		fmt.Fprintln(opts.stderr, "bx add: --json input must be a JSON object")
		return nil, gwclient.RequestSubmissionInput{}, exitUsage
	}
	// Use JSON v2 strict unmarshaling (matching the server's readControlJSON)
	// so unknown fields, case-mismatched fields, duplicate object keys, and
	// trailing tokens are rejected rather than collapsed.
	var in gwclient.RequestSubmissionInput
	if err := strictjson.Unmarshal(trimmed, &in, jsonv2.RejectUnknownMembers(true)); err != nil {
		fmt.Fprintln(opts.stderr, "bx add: invalid --json request object")
		return nil, gwclient.RequestSubmissionInput{}, exitUsage
	}
	if invalidRedemptionLimit(in.Defaults.MaxRedemptions) || slices.ContainsFunc(in.Pairs, func(p gwclient.PairInput) bool {
		return invalidRedemptionLimit(p.MaxRedemptions)
	}) {
		fmt.Fprintln(opts.stderr, "bx add: max_redemptions must be an integer from 1 to 2147483647")
		return nil, gwclient.RequestSubmissionInput{}, exitUsage
	}
	if in.Defaults.SourceIP == "auto" || slices.ContainsFunc(in.Pairs, func(p gwclient.PairInput) bool { return p.SourceIP == "auto" }) {
		fmt.Fprintln(opts.stderr, "bx add: source_ip \"auto\" is not supported in --json; pass an explicit IP address or use \"bx add <pair>... --source-ip auto\"")
		return nil, gwclient.RequestSubmissionInput{}, exitUsage
	}
	// Forward the exact original bytes unmodified.
	return raw, in, exitOK
}

func readAndValidateIntentFile(ctx context.Context, src string, opts cliOptions) (string, exitCode) {
	var raw []byte
	if src == "-" {
		in := opts.stdin
		if in == nil {
			in = os.Stdin
		}
		if isInteractiveTerminal(in) {
			fmt.Fprintln(opts.stderr, "bx add: pipe intent text on stdin for --intent-file -")
			return "", exitUsage
		}
		data, err := readWithContext(ctx, in, gwclient.MaxIntentBytes+1)
		if err != nil {
			printControlAPIError(opts.stderr, "bx add", fmt.Errorf("read stdin: %w", err), false)
			return "", exitError
		}
		raw = data
	} else {
		if err := ctx.Err(); err != nil {
			printControlAPIError(opts.stderr, "bx add", err, false)
			return "", exitError
		}
		fd, err := syscall.Open(src, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			fmt.Fprintln(opts.stderr, "bx add: cannot open --intent-file")
			return "", exitError
		}
		f := os.NewFile(uintptr(fd), src)
		defer f.Close()
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			fmt.Fprintln(opts.stderr, "bx add: --intent-file path must be a regular file")
			return "", exitError
		}
		data, err := io.ReadAll(io.LimitReader(f, gwclient.MaxIntentBytes+1))
		if err != nil {
			fmt.Fprintln(opts.stderr, "bx add: failed to read --intent-file")
			return "", exitError
		}
		raw = data
	}
	if len(raw) > gwclient.MaxIntentBytes {
		fmt.Fprintf(opts.stderr, "bx add: intent text exceeds %d-byte (16 KiB) limit\n", gwclient.MaxIntentBytes)
		return "", exitUsage
	}
	text := string(raw)
	if !utf8.ValidString(text) {
		fmt.Fprintf(opts.stderr, "bx add: %s\n", gwclient.ErrInvalidUTF8.Error())
		return "", exitUsage
	}
	normalized, err := termtext.NormalizeIntentText(text)
	if err != nil {
		fmt.Fprintf(opts.stderr, "bx add: %s\n", err.Error())
		return "", exitUsage
	}
	return normalized, exitOK
}

func invalidRedemptionLimit(limit *int) bool {
	return limit != nil && (*limit <= 0 || *limit > math.MaxInt32)
}

var statusFlagSpecs = []flagSpec{
	{name: "full", kind: flagBool},
}

func runStatus(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, statusFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx status: %s; run \"bx status --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printStatusUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "bx status: unexpected positional argument; run \"bx status --help\" for usage")
		return exitUsage
	}
	if len(pf.positional) == 1 && pf.bools["full"] {
		fmt.Fprintln(opts.stderr, "bx status: --full lists all live grants and takes no request ID; run \"bx status --help\" for usage")
		return exitUsage
	}

	var leftoverReported atomic.Bool
	sess, err := gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:              opts.cwd,
		Mode:             gwclient.CallModeControl,
		Getenv:           opts.getenv,
		Now:              opts.nowFn,
		Warnings:         opts.stderr,
		Notices:          opts.stderr,
		LeftoverReported: &leftoverReported,
		LegacyWarner:     opts.legacyWarner,
	})
	if err != nil {
		printControlAPIError(opts.stderr, "bx status", err, false)
		if (errors.Is(err, gwclient.ErrWorkspaceNotFound) || errors.Is(err, gwclient.ErrNotEnrolled)) &&
			!errors.Is(err, gwclient.ErrWorkspaceRelocated) &&
			leftoverReported.CompareAndSwap(false, true) {
			gwclient.WarnLeftoverStageDirsForCwd(opts.stderr, opts.cwd, opts.getenv)
		}
		return exitError
	}
	defer sess.Close()
	sess.WarnLeftoverStageDirs(opts.stderr)

	if len(pf.positional) == 1 {
		view, err := sess.GetRequestStatus(ctx, pf.positional[0], 0)
		if err != nil {
			printControlAPIError(opts.stderr, "bx status", err, false)
			return exitError
		}
		var outBuf bytes.Buffer
		printRequestView(&outBuf, view, true)
		if !writeCheckedOutput(opts.stdout, opts.stderr, "bx status", outBuf.Bytes(), "") {
			return exitError
		}
		return exitCodeForRequestState(view.Status)
	}

	// No request_id supplied.
	reqs, err := sess.ListAllRequests(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx status", err, false)
		return exitError
	}

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx status", err, false)
		return exitError
	}
	var outBuf bytes.Buffer
	printOverallStatus(&outBuf, caps, reqs, pf.bools["full"])
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx status", outBuf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

var rmFlagSpecs = []flagSpec{
	{name: "all", kind: flagBool},
	{name: "grant", kind: flagStringSlice},
	{name: "source-ip", kind: flagString},
}

func runRm(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, rmFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx rm: %s; run \"bx rm --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printRmUsage(opts.stdout)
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
		fmt.Fprintln(opts.stderr, "bx rm: specify exactly one of <permission>[=<target>]..., --grant <id>..., or --all; run \"bx rm --help\" for usage")
		return exitUsage
	}
	for _, gid := range grantIDs {
		if gid == "" {
			fmt.Fprintln(opts.stderr, "bx rm: --grant requires a non-empty grant ID; run \"bx rm --help\" for usage")
			return exitUsage
		}
		if !utf8.ValidString(gid) {
			fmt.Fprintf(opts.stderr, "bx rm: %s\n", gwclient.ErrInvalidUTF8.Error())
			return exitUsage
		}
	}
	if pf.stringSet["source-ip"] {
		if !hasPos {
			fmt.Fprintln(opts.stderr, "bx rm: --source-ip can only be used with pair selectors; run \"bx rm --help\" for usage")
			return exitUsage
		}
		if pf.strings["source-ip"] == "" {
			fmt.Fprintln(opts.stderr, "bx rm: --source-ip requires a non-empty value; run \"bx rm --help\" for usage")
			return exitUsage
		}
		if !utf8.ValidString(pf.strings["source-ip"]) {
			fmt.Fprintf(opts.stderr, "bx rm: %s\n", gwclient.ErrInvalidUTF8.Error())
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
		parsed, err := parsePositionalPairs(pf.positional)
		if err != nil {
			fmt.Fprintf(opts.stderr, "bx rm: %s\n", gwclient.FormatClientError(err))
			return exitUsage
		}
		sourceIP := pf.strings["source-ip"]
		relPairs := make([]gwclient.ReleasePair, len(parsed))
		for i, p := range parsed {
			if strings.HasPrefix(p.Target, gwclient.LegacySecretRefPrefix) {
				if opts.legacyWarner != nil {
					opts.legacyWarner.WarnOnce("secretref", fmt.Sprintf(
						"bx: warning: %q is deprecated and will be removed in a later release; use %q instead",
						gwclient.LegacySecretRefPrefix, gwclient.SecretRefPrefix,
					))
				} else {
					gwclient.WarnLegacySecretRef(opts.stderr)
				}
			}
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
		printControlAPIError(opts.stderr, "bx rm", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.Release(ctx, relIn)
	if err != nil {
		printControlAPIError(opts.stderr, "bx rm", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	printReleaseResponse(&outBuf, res)
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx rm", outBuf.Bytes(), "release was committed on Bxtion") {
		return exitError
	}
	return exitOK
}

var capsFlagSpecs = []flagSpec{
	{name: "json", kind: flagBool},
	{name: "full", kind: flagBool},
}

func runCaps(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, capsFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx caps: %s; run \"bx caps --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printCapsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx caps: unexpected positional argument; run \"bx caps --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx caps", err, false)
		return exitError
	}
	defer sess.Close()

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx caps", err, false)
		return exitError
	}
	full := pf.bools["full"]
	if pf.bools["json"] {
		var value any = caps
		if !full {
			value = summarizeCapabilities(caps)
		}
		encoded, err := strictjson.Marshal(value, jsontext.WithIndent("  "))
		if err != nil {
			fmt.Fprintf(opts.stderr, "bx caps: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitError
		}
		encoded = escapeJSONTerminalRunes(encoded, true)
		encoded = append(encoded, '\n')
		if !writeCheckedOutput(opts.stdout, opts.stderr, "bx caps", encoded, "") {
			return exitError
		}
		return exitOK
	}
	var buf bytes.Buffer
	if full {
		printCapabilities(&buf, caps)
	} else {
		printCapabilitySummary(&buf, caps)
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx caps", buf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func runDocs(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx docs: %s; run \"bx docs --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printDocsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "bx docs: unexpected positional argument; run \"bx docs --help\" for usage")
		return exitUsage
	}

	topic := gwclient.DefaultDocsTopic
	if len(pf.positional) == 1 {
		topic = pf.positional[0]
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx docs", err, false)
		return exitError
	}
	defer sess.Close()

	doc, err := sess.GetDocs(ctx, topic)
	if err != nil {
		printControlAPIError(opts.stderr, "bx docs", err, false)
		return exitError
	}

	cleaned := gwclient.SanitizeMultilineDisplayText(doc)
	if !strings.HasSuffix(cleaned, "\n") {
		cleaned += "\n"
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx docs", []byte(cleaned), "") {
		return exitError
	}
	return exitOK
}
