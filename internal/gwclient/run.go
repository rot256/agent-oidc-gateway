package gwclient

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

var ErrRunUsage = errors.New("invalid launch environment")

// afterPrepareRunWireAWSHook is a package-internal test hook invoked right
// after PrepareRun's initial AWS wiring and before opening Baxter
// session, allowing deterministic tests of generation-change interleavings.
var afterPrepareRunWireAWSHook func()

type runReference struct {
	name     string
	original string
	envIndex int
}

type forwardReference struct {
	runReference
	selector forwardSelector
}

// parseRunReferences validates references before any Baxter use.
func parseRunReferences(env []string) ([]forwardReference, []rawReference, error) {
	names := make(map[string]int, len(env))
	var refs []forwardReference
	var rawRefs []rawReference
	for _, pair := range env {
		name, value, _ := strings.Cut(pair, "=")
		names[name]++
		raw, ok := strings.CutPrefix(value, SecretRefPrefix)
		if !ok {
			continue
		}
		if name == "" {
			return nil, nil, safeSentinel(ErrRunUsage, ": reference has an empty variable name")
		}
		kind, target, _ := strings.Cut(raw, "/")
		ref := runReference{name: name, original: pair}
		if kind == "raw" {
			item, err := parseRawSelector(target)
			if err != nil {
				return nil, nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": malformed reference in %q", name))
			}
			rawRefs = append(rawRefs, rawReference{runReference: ref, item: item})
			continue
		}
		if kind == "stored" {
			item, err := parseStoredSelector(target)
			if err != nil {
				return nil, nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": malformed reference in %q", name))
			}
			rawRefs = append(rawRefs, rawReference{runReference: ref, item: item})
			continue
		}
		f, err := parseForwardSelector(kind, target)
		if err != nil {
			return nil, nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": malformed reference in %q", name))
		}
		refs = append(refs, forwardReference{runReference: ref, selector: f})
	}
	for _, ref := range refs {
		if names[ref.name] != 1 {
			return nil, nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": duplicate environment variable %q", ref.name))
		}
		if names[ref.name+ForwardURLSuffix] > 0 || names[ref.name+ForwardCAFileSuffix] > 0 {
			return nil, nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": companion variable already set for %q", ref.name))
		}
	}
	for _, ref := range rawRefs {
		if names[ref.name] != 1 {
			return nil, nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": duplicate environment variable %q", ref.name))
		}
	}
	if len(rawRefs) > maxRawItems {
		return nil, nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": at most %d raw references are allowed", maxRawItems))
	}
	return refs, rawRefs, nil
}

// PrepareRun applies requested provider wiring and whole-value references to a
// child environment. The caller keeps relay open until the child exits.
func (relay *ToolRelay) PrepareRun(ctx context.Context, opts SessionOptions, path string, argv, parent []string) ([]string, error) {
	env := StripBootstrapEnv(parent)
	if err := checkExecSize(path, argv, env); err != nil {
		return nil, err
	}
	refs, rawRefs, err := parseRunReferences(env)
	if err != nil {
		return nil, err
	}
	noRefs := len(refs) == 0 && len(rawRefs) == 0

	getenv := defaultGetenv(opts.Getenv)
	rawBatch, err := preflightRawRequest(rawRefs, getenv)
	if err != nil {
		return nil, err
	}
	program := filepath.Base(argv[0])
	awsSelection, err := awsEnvSelection(getenv)
	if err != nil {
		return nil, err
	}
	explicitAWS := awsSelection.Target != ""
	isolateAWSHome := program == "aws"
	project := getenv(EnvHCloudProject)
	explicitHCloud := project != ""
	if explicitHCloud {
		if err := validateHCloudProject(project); err != nil {
			return nil, err
		}
	}
	var hcloud HCloudWiring
	if explicitHCloud || program == "hcloud" {
		env = hcloud.environ(env, false)
	}
	wantHCloudBearer := explicitHCloud || program == "hcloud" && !HCloudLocalCommand(argv[1:])

	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	attemptedBeforeExec := false
	enrollFailed := false
	missingOrUnenrolled := errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled)
	if missingOrUnenrolled && noRefs && !explicitAWS && !explicitHCloud {
		if program == "aws" || (errors.Is(err, ErrNotEnrolled) && program != "hcloud") {
			attempted, failed, enrollErr := enrollBeforeExecOrWarn(ctx, opts, program == "aws")
			if enrollErr != nil {
				return nil, enrollErr
			}
			attemptedBeforeExec = attempted
			enrollFailed = failed
			ws, err = DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
		}
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
			ws = nil
			err = nil
			wantHCloudBearer = false
		}
	} else if missingOrUnenrolled {
		// The command needs Baxter: enroll first when a token is set.
		if ws, err = discoverOrEnroll(ctx, opts); err != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if ws != nil {
			_ = ws.Close()
		}
	}()

	// Always isolate ambient AWS credentials and wire the lazy credential_process
	// without consulting Baxter capabilities; only direct AWS CLI invocations
	// replace HOME or fail on unsupported workspace/binary path characters.
	wireAWS := func(w *Workspace) error {
		wiring, err := w.prepareAWSExec(ctx, isolateAWSHome)
		if err != nil {
			var pathErr awsConfigPathError
			if isolateAWSHome || !errors.As(err, &pathErr) {
				return err
			}
			wiring = offlineAWSWiring(false)
		}
		env = wiring.Environ(env)
		return nil
	}
	var notEnrolled bool
	if ws != nil {
		_, genErr := ws.CurrentGenerationID()
		if errors.Is(genErr, ErrNotEnrolled) {
			notEnrolled = true
			if !explicitHCloud {
				wantHCloudBearer = false
			}
		} else if genErr != nil {
			return nil, genErr
		}
	}
	if !explicitAWS && !wantHCloudBearer && noRefs {
		// No Baxter session will be opened, so the AWS credential_process
		// wired below runs without the bootstrap token. Replace an expired
		// identity (or enroll an empty workspace, unless hcloud is staying
		// native) before writing aws-config; on failure warn and fall back to
		// offline wiring without mutating an expired generation.
		if ws != nil && !attemptedBeforeExec && !(program == "hcloud" && notEnrolled) {
			attempted, failed, err := enrollBeforeExecOrWarn(ctx, opts, program == "aws")
			if err != nil {
				return nil, err
			}
			enrollFailed = failed
			if attempted {
				_ = ws.Close()
				ws = nil
				if !enrollFailed {
					ws, err = DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
					if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
						ws = nil
					} else if err != nil {
						return nil, err
					}
				}
			}
		}
		wireTarget := ws
		if enrollFailed {
			wireTarget = nil
		}
		if err := wireAWS(wireTarget); err != nil {
			return nil, err
		}
		if err = checkExecSize(path, argv, env); err != nil {
			return nil, err
		}
		return env, nil
	}
	if afterPrepareRunWireAWSHook != nil {
		afterPrepareRunWireAWSHook()
	}

	opts.Mode = CallModeWrapper
	s, err := openGatewaySession(ctx, opts, ws)
	ws = nil // The session owns the workspace, including on failure.
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	// Defer on-disk AWS wiring until openGatewaySession has selected a usable
	// generation so an expired generation is never modified before replacement
	// acceptance or after rejection.
	if err := wireAWS(s.Workspace); err != nil {
		return nil, err
	}

	var caps CapabilitiesResponse
	if explicitAWS || wantHCloudBearer || hasCloudflareReference(refs) {
		caps, err = s.GetCapabilities(ctx)
		if err != nil {
			return nil, err
		}
	}
	checkAWSGrant := func() error {
		if !explicitAWS {
			return nil
		}
		_, err := matchAWSSelection(awsSelection, caps.LiveGrants, caps.AWSTemplates, caps.Standing, s.now())
		if errors.Is(err, ErrAWSGrant) && standingAWSTarget(caps.Standing, awsSelection.Target) {
			// Standing access covers the target; Baxter binds the
			// source IP when the helper fetches credentials.
			return nil
		}
		return err
	}
	if err := checkAWSGrant(); err != nil {
		return nil, err
	}
	if wantHCloudBearer {
		project, err = matchHCloudProject(project, caps.LiveGrants, caps.HetznerProjects, s.now())
		if !explicitHCloud && errors.Is(err, ErrHCloudGrant) {
			wantHCloudBearer = false
			err = nil
		} else if err != nil {
			return nil, err
		}
	}
	var caFile, localOrigin string
	useBearers := wantHCloudBearer || len(refs) != 0
	if !useBearers && len(rawRefs) == 0 {
		if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err != nil {
			return nil, err
		}
		if err = checkExecSize(path, argv, env); err != nil {
			return nil, err
		}
		return env, nil
	}
	if err := DisableCoreDumps(); err != nil {
		return nil, err
	}

	if useBearers {
		caBundle, err := serviceCABundle(getenv)
		if err != nil {
			return nil, err
		}
		localOrigin, err = relay.start(ctx, s, caBundle)
		caFile = localproxy.ChildCAPath
		if err != nil {
			return nil, err
		}
	}
	if wantHCloudBearer {
		hcloud = newHCloudWiring(localOrigin, project, caFile)
		hcloud.token = secret.New(strings.Repeat("x", bearer.HetznerLength))
		env = hcloud.environ(env, false)
	}

	env, err = planForwardEnvironment(localOrigin, caps.Cloudflare, caFile, refs, env)
	if err != nil {
		return nil, err
	}
	if err := planRawEnvironment(path, argv, env, rawRefs, &rawBatch); err != nil {
		return nil, err
	}

	issued := make(map[string]fixedBearer)
	for _, ref := range refs {
		b, ok := issued[ref.selector.audience]
		if !ok {
			b, err = s.acquireFixedBearer(ctx, ref.selector.bearerRequest())
			if err != nil {
				return nil, err
			}
			issued[ref.selector.audience] = b
		}
		path, err := ref.selector.baseURL("", caps.Cloudflare)
		if err != nil {
			return nil, err
		}
		env[ref.envIndex] = ref.name + "=" + relay.bind(b.Token, path).Reveal()
	}
	if wantHCloudBearer {
		if err := hcloud.prepareBearer(ctx, s, relay, project, caps.HetznerProjects); err != nil {
			return nil, err
		}
		for i, entry := range env {
			if strings.HasPrefix(entry, "HCLOUD_TOKEN=") {
				env[i] = "HCLOUD_TOKEN=" + hcloud.token.Reveal()
				break
			}
		}
	}
	deadline, expiring := hcloud.expiresAt, "Hetzner bearer"
	for _, b := range issued {
		if deadline.IsZero() || b.ExpiresAt.Before(deadline) {
			deadline, expiring = b.ExpiresAt, "forwarding bearer"
		}
	}
	if !deadline.IsZero() && !s.now().Before(deadline) {
		return nil, fmt.Errorf("%s expired before launch", expiring)
	}
	if err := checkAWSGrant(); err != nil {
		return nil, err
	}
	// Raw redemption spends quota. Finish every other preparation before
	// sending the batch, then hand the values directly to exec.
	if len(rawRefs) != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rawCtx, cancel := ctx, func() {}
		if !deadline.IsZero() {
			rawCtx, cancel = context.WithTimeout(ctx, deadline.Sub(s.now()))
		}
		values, err := s.redeemRawForRun(rawCtx, rawBatch, rawRefs)
		cancel()
		if err != nil {
			return nil, err
		}
		env = applyRawValues(env, rawRefs, values)
		if !deadline.IsZero() && !s.now().Before(deadline) {
			if hasRawGrantRef(rawRefs) {
				return nil, fmt.Errorf("%s expired before launch. Check remaining redemptions with \"bx status\"", expiring)
			}
			return nil, fmt.Errorf("%s expired before launch", expiring)
		}
		if err := checkAWSGrant(); err != nil {
			if hasRawGrantRef(rawRefs) {
				return nil, withNote(err, "; check remaining redemptions with \"bx status\"")
			}
			return nil, err
		}
	}
	if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err != nil {
		return nil, err
	}
	return env, nil
}

func hasCloudflareReference(refs []forwardReference) bool {
	for _, ref := range refs {
		if ref.selector.pair.Target.Kind == grants.TargetCloudflare {
			return true
		}
	}
	return false
}

// Size the final environment with placeholders before issuing any bearers.
func planForwardEnvironment(origin string, capabilities *CloudflareCapability, caFile string, refs []forwardReference, env []string) ([]string, error) {
	if len(refs) == 0 {
		return env, nil
	}
	positions := environmentPositions(env)
	for i := range refs {
		ref := &refs[i]
		if err := ref.bind(env, positions); err != nil {
			return nil, err
		}
		_, hasURL := positions[ref.name+ForwardURLSuffix]
		_, hasCA := positions[ref.name+ForwardCAFileSuffix]
		if hasURL || hasCA {
			return nil, safeSentinel(ErrRunUsage, fmt.Sprintf(": companion variable already set for %q", ref.name))
		}
		baseURL, err := ref.selector.baseURL(origin, capabilities)
		if err != nil {
			return nil, err
		}
		env[ref.envIndex] = ref.name + "=" + strings.Repeat("x", bearer.ForwardLength)
		env = append(env, ref.name+ForwardURLSuffix+"="+baseURL)
		if caFile != "" {
			env = append(env, ref.name+ForwardCAFileSuffix+"="+caFile)
		}

	}
	return env, nil
}

func environmentPositions(env []string) map[string]int {
	positions := make(map[string]int, len(env))
	for i, pair := range env {
		name, _, _ := strings.Cut(pair, "=")
		positions[name] = i
	}
	return positions
}

func (ref *runReference) bind(env []string, positions map[string]int) error {
	pos, ok := positions[ref.name]
	if !ok || env[pos] != ref.original {
		return safeSentinel(ErrRunUsage, fmt.Sprintf(": service wiring also sets or clears %q", ref.name))
	}
	ref.envIndex = pos
	return nil
}

// linuxExecLimits computes Linux's execve(2) aggregate and per-string limits:
// individual strings are bounded at 32 pages (MAX_ARG_STRLEN) and the
// aggregate at one quarter of the soft stack limit, clamped to [128 KiB, 6 MiB].
func linuxExecLimits(stackCur uint64, pageSize int) (total uint64, maxStr int) {
	const minTotal = 128 << 10
	const maxTotal = 6 << 20
	total = minTotal
	if stackCur > 0 {
		total = max(minTotal, min(maxTotal, stackCur/4))
	}
	if pageSize <= 0 {
		pageSize = 4096
	}
	return total, 32 * pageSize
}

// darwinExecLimits computes macOS's execve(2) aggregate and per-string limits
// from sysctl kern.argmax (sysconf(_SC_ARG_MAX)). XNU imposes no separate
// 32-page per-string limit beyond the aggregate budget; we subtract a
// conservative 4 KiB policy margin below kern.argmax (and fall back to
// 256 KiB before the margin when argMax is unavailable).
func darwinExecLimits(argMax uint32) (total uint64, maxStr int) {
	const (
		defaultArgMax      = 256 << 10
		conservativeMargin = 4 << 10
	)
	raw := uint64(argMax)
	if raw == 0 {
		raw = defaultArgMax
	}
	if raw > conservativeMargin {
		total = raw - conservativeMargin
	} else {
		total = raw
	}
	return total, int(total)
}

func remainingExecBytes(path string, argv, env []string) (int, error) {
	limit, maxString := platformExecLimits()
	const pointerBytes = strconv.IntSize / 8
	total := uint64(len(path) + 1 + pointerBytes*(len(argv)+len(env)))
	for _, list := range [][]string{argv, env} {
		for _, item := range list {
			if len(item) >= maxString || strings.ContainsRune(item, 0) {
				return 0, safeSentinel(ErrRunUsage, ": argument or environment entry exceeds exec limits")
			}
			total += uint64(len(item) + 1)
		}
	}
	if total > limit {
		return 0, safeSentinel(ErrRunUsage, ": arguments and environment exceed exec limits")
	}
	return int(limit - total), nil
}

func checkExecSize(path string, argv, env []string) error {
	_, err := remainingExecBytes(path, argv, env)
	return err
}

// standingAWSTarget reports whether a standing AWS rule covers target.
func standingAWSTarget(standing []RuleSummary, target string) bool {
	parsed, err := aws.ParseTarget(target)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(standing, func(rule RuleSummary) bool {
		return rule.Permission == aws.Permission && aws.MatchesTarget(rule.Target, parsed)
	})
}
