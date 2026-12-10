package gwclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// EnvCloudflareGrant selects the Cloudflare grant `gw cf` uses, written like
// the selector of a gwref: <scope>@<zone> or <scope>@account.
const EnvCloudflareGrant = "GW_CLOUDFLARE_GRANT"

// Environment variables the cf CLI reads for its API token and API base URL.
const (
	envCFAPIToken   = "CLOUDFLARE_API_TOKEN"
	envCFAPIBaseURL = "CLOUDFLARE_API_BASE_URL"
	envNodeExtraCAs = "NODE_EXTRA_CA_CERTS"
)

// envCFTelemetry turns cf's usage telemetry (sent to sparrow.cloudflare.com,
// not through the gateway) on or off. gw cf turns it off unless the agent
// chose a setting.
const envCFTelemetry = "CF_SEND_TELEMETRY"

// envCFAPIHeaders holds extra headers cf adds to every API request; an
// authorization key in it would replace the bearer, so gw cf drops it.
const envCFAPIHeaders = "CLOUDFLARE_API_HEADERS"

var (
	ErrCloudflareUsage   = errors.New("invalid Cloudflare selection")
	ErrCloudflareGrant   = errors.New("no matching Cloudflare grant")
	ErrCloudflareOffline = errors.New("gateway settings for Cloudflare are unavailable; enroll with \"gw init\" and set GW_CA_FILE")
)

type cloudflareGrant struct {
	scope  string
	target string
}

func (g cloudflareGrant) String() string { return g.scope + "@" + g.target }

func cloudflareGrantMissing(g cloudflareGrant) error {
	return safeSentinel(ErrCloudflareGrant, fmt.Sprintf("; use \"gw add cloudflare:%s=%s\"", g.scope, g.target))
}

func cloudflareNoGrant(capabilities *CloudflareCapability) error {
	hint := "; use \"gw add cloudflare:<scope>=<zone>\" or \"gw add cloudflare:<scope>=account\""
	if capabilities == nil || len(capabilities.Scopes) == 0 {
		return safeSentinel(ErrCloudflareGrant, "; this gateway offers no Cloudflare scopes, ask the human to configure one")
	}
	names := make([]string, len(capabilities.Scopes))
	for i, scope := range capabilities.Scopes {
		names[i] = scope.Name
	}
	slices.Sort(names)
	return safeSentinel(ErrCloudflareGrant, hint+" (scopes: "+strings.Join(names, ", ")+")")
}

// parseCloudflareGrant validates an explicit GW_CLOUDFLARE_GRANT value.
func parseCloudflareGrant(raw string) (cloudflareGrant, error) {
	f, err := parseForwardSelector("cloudflare", raw)
	if err != nil {
		return cloudflareGrant{}, safeSentinel(ErrCloudflareUsage, fmt.Sprintf(": set %s to <scope>@<zone> or <scope>@account", EnvCloudflareGrant))
	}
	return cloudflareGrant{
		scope:  strings.TrimPrefix(f.pair.Permission, cloudflare.PermissionPrefix),
		target: f.pair.Target.String(),
	}, nil
}

// matchCloudflareGrant picks the grant to use: the explicit selection, or the
// only live Cloudflare grant.
func matchCloudflareGrant(selected string, live []RequestPairResult, capabilities *CloudflareCapability, now time.Time) (cloudflareGrant, error) {
	matches := make(map[cloudflareGrant]struct{})
	for _, grant := range live {
		scope, ok := strings.CutPrefix(grant.Permission, cloudflare.PermissionPrefix)
		if !ok || (grant.ExpiresAt != nil && !now.Before(*grant.ExpiresAt)) {
			continue
		}
		pair, err := grants.ParsePair(grant.Permission, grant.Target, nil)
		if err != nil || pair.Target.Kind != grants.TargetCloudflare {
			return cloudflareGrant{}, errors.New("invalid Cloudflare grant in gateway response")
		}
		matches[cloudflareGrant{scope: scope, target: pair.Target.String()}] = struct{}{}
	}
	if selected != "" {
		g, err := parseCloudflareGrant(selected)
		if err != nil {
			return cloudflareGrant{}, err
		}
		if _, ok := matches[g]; !ok {
			return cloudflareGrant{}, cloudflareGrantMissing(g)
		}
		return g, nil
	}
	switch len(matches) {
	case 0:
		return cloudflareGrant{}, cloudflareNoGrant(capabilities)
	case 1:
		for g := range matches {
			return g, nil
		}
	}
	names := make([]string, 0, len(matches))
	for g := range matches {
		names = append(names, g.String())
	}
	slices.Sort(names)
	return cloudflareGrant{}, safeSentinel(ErrCloudflareUsage, fmt.Sprintf(": set %s (%s)", EnvCloudflareGrant, strings.Join(names, ", ")))
}

// CloudflareWiring is the environment of a cf CLI that reaches the Cloudflare
// API only through the gateway: the API base URL is the gateway's forwarding
// URL and the API token is a gateway bearer, which the gateway replaces with
// the minted Cloudflare token. The minted token never reaches the child.
type CloudflareWiring struct {
	baseURL string
	token   secret.String
	caFile  string
}

// PrepareCloudflare picks the Cloudflare grant, acquires its forwarding bearer
// and returns the matching cf environment.
func PrepareCloudflare(ctx context.Context, opts SessionOptions) (CloudflareWiring, error) {
	getenv := defaultGetenv(opts.Getenv)
	selected := getenv(EnvCloudflareGrant)
	if selected != "" {
		if _, err := parseCloudflareGrant(selected); err != nil {
			return CloudflareWiring{}, err
		}
	}
	opts.Mode = CallModeWrapper
	opts.checkWorkspace = func(w *Workspace) error {
		if _, err := w.CurrentGenerationID(); err != nil {
			return err
		}
		if getenv(EnvServiceCAFile) == "" {
			return ErrCloudflareOffline
		}
		return nil
	}
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
			return CloudflareWiring{}, ErrCloudflareOffline
		}
		return CloudflareWiring{}, err
	}
	defer func() { _ = s.Close() }()
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return CloudflareWiring{}, err
	}
	grant, err := matchCloudflareGrant(selected, caps.LiveGrants, caps.Cloudflare, s.now())
	if err != nil {
		return CloudflareWiring{}, err
	}
	sel, err := parseForwardSelector("cloudflare", grant.String())
	if err != nil {
		return CloudflareWiring{}, errors.New("invalid Cloudflare grant in gateway response")
	}
	baseURL, err := sel.baseURL(s.Endpoint.Origin.Canonical, caps.Cloudflare)
	if err != nil {
		if errors.Is(err, ErrForwardGrant) {
			return CloudflareWiring{}, cloudflareGrantMissing(grant)
		}
		return CloudflareWiring{}, err
	}
	caBundle, err := nodeExtraCABundle(getenv)
	if err != nil {
		return CloudflareWiring{}, err
	}
	caFile, err := s.publishServiceCA(ctx, caBundle)
	if err != nil {
		return CloudflareWiring{}, err
	}
	req := sel.bearerRequest()
	req.missingGrant = func([]GrantNeed) error { return cloudflareGrantMissing(grant) }
	b, err := s.acquireFixedBearer(ctx, req)
	if err != nil {
		return CloudflareWiring{}, err
	}
	return CloudflareWiring{baseURL: baseURL, token: b.Token, caFile: caFile}, nil
}

// Environ replaces cf's API token and base URL (and, with a gateway CA file,
// Node's extra CA file), drops cf's extra API headers, turns cf's telemetry
// off unless the parent sets it, and keeps every other setting of the parent.
func (w CloudflareWiring) Environ(parent []string) []string {
	child := make([]string, 0, len(parent)+4)
	telemetry := false
	for _, pair := range StripBootstrapEnv(parent) {
		name, _, _ := strings.Cut(pair, "=")
		telemetry = telemetry || name == envCFTelemetry
		if name == envCFAPIToken || name == envCFAPIBaseURL || name == envCFAPIHeaders || (name == envNodeExtraCAs && w.caFile != "") {
			continue
		}
		child = append(child, pair)
	}
	child = append(child, envCFAPIToken+"="+w.token.Reveal(), envCFAPIBaseURL+"="+w.baseURL)
	if !telemetry {
		child = append(child, envCFTelemetry+"=false")
	}
	if w.caFile != "" {
		child = append(child, envNodeExtraCAs+"="+w.caFile)
	}
	return child
}
