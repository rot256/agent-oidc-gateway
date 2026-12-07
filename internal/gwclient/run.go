package gwclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"golang.org/x/sys/unix"
)

var ErrRunUsage = errors.New("invalid launch environment")

type runReference struct {
	name     string
	original string
	envIndex int
}

type forwardReference struct {
	runReference
	selector forwardSelector
}

// parseRunReferences validates references before any gateway use.
func parseRunReferences(env []string) ([]forwardReference, []rawReference, error) {
	names := make(map[string]int, len(env))
	var refs []forwardReference
	var rawRefs []rawReference
	for _, pair := range env {
		name, value, _ := strings.Cut(pair, "=")
		names[name]++
		raw, ok := strings.CutPrefix(value, "gwref:")
		if !ok {
			continue
		}
		kind, target, _ := strings.Cut(raw, "/")
		ref := runReference{name: name, original: pair}
		if kind == "raw" {
			item, err := parseRawSelector(target)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: malformed reference in %q", ErrRunUsage, name)
			}
			rawRefs = append(rawRefs, rawReference{runReference: ref, item: item})
			continue
		}
		f, err := parseForwardSelector(kind, target)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: malformed reference in %q", ErrRunUsage, name)
		}
		refs = append(refs, forwardReference{runReference: ref, selector: f})
	}
	for _, ref := range refs {
		if names[ref.name] != 1 {
			return nil, nil, fmt.Errorf("%w: duplicate environment variable %q", ErrRunUsage, ref.name)
		}
		if names[ref.name+"_GW_URL"] > 0 || names[ref.name+"_GW_CA_FILE"] > 0 {
			return nil, nil, fmt.Errorf("%w: companion variable already set for %q", ErrRunUsage, ref.name)
		}
	}
	for _, ref := range rawRefs {
		if names[ref.name] != 1 {
			return nil, nil, fmt.Errorf("%w: duplicate environment variable %q", ErrRunUsage, ref.name)
		}
	}
	if len(rawRefs) > maxRawItems {
		return nil, nil, fmt.Errorf("%w: at most %d raw references are allowed", ErrRunUsage, maxRawItems)
	}
	return refs, rawRefs, nil
}

// PrepareRun applies requested provider wiring and whole-value references to a
// new child environment. The caller must invoke cleanup if exec returns.
func PrepareRun(ctx context.Context, opts SessionOptions, path string, argv, parent []string) (_ []string, cleanup func(), err error) {
	env := StripBootstrapEnv(parent)
	if err := checkExecSize(path, argv, env); err != nil {
		return nil, nil, err
	}
	refs, rawRefs, err := parseRunReferences(env)
	if err != nil {
		return nil, nil, err
	}
	noRefs := len(refs) == 0 && len(rawRefs) == 0

	getenv := defaultGetenv(opts.Getenv)
	program := filepath.Base(argv[0])
	useAWS := program == "aws" || getenv(EnvAWSTarget) != "" || getenv(EnvAWSTemplate) != "" || getenv(EnvAWSSourceIP) != ""
	project := getenv(EnvHCloudProject)
	useHCloud := project != "" || program == "hcloud"
	var hcloud HCloudWiring
	if useHCloud {
		env = hcloud.environ(env, false)
	}
	wantHCloudBearer := useHCloud && (program != "hcloud" || !HCloudLocalCommand(argv[1:]))
	if !useAWS && !wantHCloudBearer && noRefs {
		return env, nil, checkExecSize(path, argv, env)
	}

	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if errors.Is(err, ErrWorkspaceNotFound) && noRefs {
		ws = nil
		wantHCloudBearer = false
	} else if err != nil {
		return nil, nil, err
	}
	defer func() {
		if ws != nil {
			_ = ws.Close()
		}
	}()
	if useAWS {
		wiring, err := ws.prepareAWSExec(ctx)
		if err != nil {
			return nil, nil, err
		}
		env = wiring.Environ(preserveTerraformConfig(env, getenv))
	}
	if wantHCloudBearer {
		if project != "" {
			if err := validateHCloudProject(project); err != nil {
				return nil, nil, err
			}
		}
		_, err := ws.CurrentGenerationID()
		if errors.Is(err, ErrNotEnrolled) || (err == nil && project == "" && getenv(EnvServiceCAFile) == "") {
			wantHCloudBearer = false
		} else if err != nil {
			return nil, nil, err
		}
	}
	if !wantHCloudBearer && noRefs {
		return env, nil, checkExecSize(path, argv, env)
	}

	opts.Mode = CallModeWrapper
	s, err := openGatewaySession(ctx, opts, ws)
	ws = nil // The session owns the workspace, including on failure.
	if err != nil {
		return nil, nil, err
	}
	var batch *fixedBearerBatch
	abort := func() {
		batch.finish(ctx, false)
		_ = s.Close()
	}
	defer func() {
		if err != nil {
			abort()
		}
	}()

	var caps CapabilitiesResponse
	if wantHCloudBearer || hasCloudflareReference(refs) {
		caps, err = s.GetCapabilities(ctx)
		if err != nil {
			return nil, nil, err
		}
	}
	var projectGrants [32]byte
	if wantHCloudBearer {
		project, projectGrants, err = matchHCloudProject(project, caps.LiveGrants, s.now())
		if errors.Is(err, ErrHCloudGrant) {
			wantHCloudBearer = false
		} else if err != nil {
			return nil, nil, err
		}
	}
	useBearers := wantHCloudBearer || len(refs) != 0
	if !useBearers && len(rawRefs) == 0 {
		_ = s.Close()
		return env, nil, checkExecSize(path, argv, env)
	}

	var caFile string
	if useBearers {
		caBundle, err := serviceCABundle(getenv)
		if err != nil {
			return nil, nil, err
		}
		caFile, err = s.publishServiceCA(ctx, caBundle)
		if err != nil {
			return nil, nil, err
		}
	}
	if wantHCloudBearer {
		hcloud = newHCloudWiring(s.Endpoint.Origin.Canonical, project, caFile)
		hcloud.token = strings.Repeat("x", bearer.HetznerLength)
		env = hcloud.environ(env, false)
	}

	env, err = planForwardEnvironment(s.Endpoint.Origin.Canonical, caps.Cloudflare, caFile, refs, env)
	if err != nil {
		return nil, nil, err
	}
	rawBatch, err := planRawEnvironment(path, argv, env, rawRefs, slices.Contains(env, "GW_ALLOW_MISSING=1"))
	if err != nil {
		return nil, nil, err
	}

	if useBearers {
		batch, err = s.openFixedBearerBatch(ctx)
		if err != nil {
			return nil, nil, err
		}
	}
	issued := make(map[string]fixedBearer)
	for _, ref := range refs {
		b, ok := issued[ref.selector.audience]
		if !ok {
			b, err = batch.get(ctx, ref.selector.bearerRequest())
			if err != nil {
				return nil, nil, err
			}
			issued[ref.selector.audience] = b
		}
		env[ref.envIndex] = ref.name + "=" + b.Token
	}
	if wantHCloudBearer {
		if err := hcloud.prepareBearer(ctx, batch, project, projectGrants); err != nil {
			return nil, nil, err
		}
		for i, entry := range env {
			if strings.HasPrefix(entry, "HCLOUD_TOKEN=") {
				env[i] = "HCLOUD_TOKEN=" + hcloud.token
				break
			}
		}
	}
	if batch != nil {
		if err := batch.stage(); err != nil {
			return nil, nil, err
		}
	}
	now := s.now()
	for _, b := range issued {
		if !now.Before(b.ExpiresAt) {
			return nil, nil, errors.New("forwarding bearer expired before launch")
		}
	}
	if wantHCloudBearer && !now.Before(hcloud.expiresAt) {
		return nil, nil, errors.New("the Hetzner bearer expired before launch")
	}
	// Raw redemption spends quota. Finish every other preparation before
	// sending the batch, then hand the values directly to exec.
	if len(rawRefs) != 0 {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		values, err := s.redeemRawForRun(ctx, rawBatch, rawRefs)
		if err != nil {
			return nil, nil, err
		}
		env = applyRawValues(env, rawRefs, values)
	}
	return env, abort, nil
}

// AWS needs an isolated home. Keep Terraform's default caller configuration
// reachable through Terraform's own configuration override.
func preserveTerraformConfig(env []string, getenv GetenvFunc) []string {
	if getenv("TF_CLI_CONFIG_FILE") != "" || getenv("HOME") == "" {
		return env
	}
	config, err := filepath.Abs(filepath.Join(getenv("HOME"), ".terraformrc"))
	if err != nil {
		return env
	}
	if _, err := os.Stat(config); errors.Is(err, os.ErrNotExist) {
		return env
	}
	for i, item := range env {
		if item == "TF_CLI_CONFIG_FILE=" {
			env[i] = "TF_CLI_CONFIG_FILE=" + config
			return env
		}
	}
	return append(env, "TF_CLI_CONFIG_FILE="+config)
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
		_, hasURL := positions[ref.name+"_GW_URL"]
		_, hasCA := positions[ref.name+"_GW_CA_FILE"]
		if hasURL || hasCA {
			return nil, fmt.Errorf("%w: companion variable already set for %q", ErrRunUsage, ref.name)
		}
		baseURL, err := ref.selector.baseURL(origin, capabilities)
		if err != nil {
			return nil, err
		}
		env[ref.envIndex] = ref.name + "=" + strings.Repeat("x", bearer.ForwardLength)
		env = append(env, ref.name+"_GW_URL="+baseURL)
		if caFile != "" {
			env = append(env, ref.name+"_GW_CA_FILE="+caFile)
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
		return fmt.Errorf("%w: service wiring also sets or clears %q", ErrRunUsage, ref.name)
	}
	ref.envIndex = pos
	return nil
}

// Linux bounds individual strings at 32 pages and the aggregate at one
// quarter of the soft stack limit, with a 128 KiB floor and a 6 MiB ceiling.
func remainingExecBytes(path string, argv, env []string) (int, error) {
	const minTotal = 128 << 10
	var stack unix.Rlimit
	limit := uint64(minTotal)
	if unix.Getrlimit(unix.RLIMIT_STACK, &stack) == nil {
		limit = max(minTotal, min(6<<20, stack.Cur/4))
	}
	const pointerBytes = strconv.IntSize / 8
	total := uint64(len(path) + 1 + pointerBytes*(len(argv)+len(env)))
	maxString := 32 * os.Getpagesize()
	for _, list := range [][]string{argv, env} {
		for _, item := range list {
			if len(item) >= maxString || strings.ContainsRune(item, 0) {
				return 0, fmt.Errorf("%w: argument or environment entry exceeds exec limits", ErrRunUsage)
			}
			total += uint64(len(item) + 1)
		}
	}
	if total > limit {
		return 0, fmt.Errorf("%w: arguments and environment exceed exec limits", ErrRunUsage)
	}
	return int(limit - total), nil
}

func checkExecSize(path string, argv, env []string) error {
	_, err := remainingExecBytes(path, argv, env)
	return err
}
