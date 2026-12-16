package gwclient

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// EnvCloudflareGrant selects the Cloudflare grant `bx cf` uses, written like
// the selector of a bxref: <scope>@<zone> or <scope>@account.
const EnvCloudflareGrant = "BX_CLOUDFLARE_GRANT"

// Environment variables the cf CLI reads for its API token and API base URL.
const (
	envCFAPIToken   = "CLOUDFLARE_API_TOKEN"
	envCFAPIBaseURL = "CLOUDFLARE_API_BASE_URL"
	envNodeExtraCAs = "NODE_EXTRA_CA_CERTS"
)

// envCFTelemetry turns cf's usage telemetry (sent to sparrow.cloudflare.com,
// not through Baxter) on or off. bx cf turns it off unless the agent
// chose a setting.
const envCFTelemetry = "CF_SEND_TELEMETRY"

// envCFAPIHeaders holds extra headers cf adds to every API request; an
// authorization key in it would replace the bearer, so bx cf drops it.
const envCFAPIHeaders = "CLOUDFLARE_API_HEADERS"

var (
	ErrCloudflareUsage   = errors.New("invalid Cloudflare selection")
	ErrCloudflareOffline = errors.New("could not load Cloudflare settings from Baxter. Run \"bx init\" to enroll")
)

// CloudflareGatewayError reports an unavailable session or capabilities API.
// Local cf commands can still run with an unreachable API base.
type CloudflareGatewayError struct {
	Err error
}

func (e *CloudflareGatewayError) Error() string { return e.Err.Error() }

func (e *CloudflareGatewayError) Unwrap() error { return e.Err }

// cloudflareGatewayFailure marks err as a CloudflareGatewayError unless the
// caller's context ended, which stops bx cf instead.
func cloudflareGatewayFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return err
	}
	return &CloudflareGatewayError{Err: err}
}

type cloudflareGrant struct {
	scope  string
	target string
}

func (g cloudflareGrant) String() string { return g.scope + "@" + g.target }

// CloudflareNoGrantToken disables native credential discovery when Baxter
// is unavailable and the API base points at the reserved .invalid domain.
const CloudflareNoGrantToken = "bx-no-cloudflare-grant"

// cloudflareNoRouteURL is cf's API base when there is no Baxter route for
// it (ErrCloudflareOffline, ErrCloudflareNotConfigured): a reserved .invalid
// name, so API calls fail without reaching Cloudflare.
const cloudflareNoRouteURL = "https://no-gateway.invalid/client/v4"

// parseCloudflareGrant validates an explicit BX_CLOUDFLARE_GRANT value.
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

// An explicit selector describes the requested access. Baxter checks it on
// the first real request, including when an intent can grant it. Infer a
// selector only from an unambiguous live grant or exact standing rule.
func selectCloudflareGrant(selected string, live []RequestPairResult, standing []RuleSummary, now time.Time) (grant cloudflareGrant, ok bool, err error) {
	if selected != "" {
		g, err := parseCloudflareGrant(selected)
		return g, err == nil, err
	}
	matches := make(map[cloudflareGrant]struct{})
	for _, grant := range live {
		scope, ok := strings.CutPrefix(grant.Permission, cloudflare.PermissionPrefix)
		if !ok || (grant.ExpiresAt != nil && !now.Before(*grant.ExpiresAt)) {
			continue
		}
		pair, err := grants.ParsePair(grant.Permission, grant.Target, nil)
		if err != nil || pair.Target.Kind != grants.TargetCloudflare {
			return cloudflareGrant{}, false, errors.New("invalid Cloudflare grant in Baxter response")
		}
		matches[cloudflareGrant{scope: scope, target: pair.Target.String()}] = struct{}{}
	}
	for _, rule := range standing {
		if !cloudflare.IsPermission(rule.Permission) {
			continue
		}
		r, err := cloudflare.ParseRule(rule.Permission, rule.Target)
		if err != nil {
			return cloudflareGrant{}, false, errors.New("invalid Cloudflare standing rule in Baxter response")
		}
		if r.Scope == "*" || r.Target == "*" {
			// Names no single scope and target: usable only when selected.
			continue
		}
		g, err := parseCloudflareGrant(r.Scope + "@" + r.Target)
		if err != nil {
			return cloudflareGrant{}, false, errors.New("invalid Cloudflare standing rule in Baxter response")
		}
		matches[g] = struct{}{}
	}
	if len(matches) != 1 {
		return cloudflareGrant{}, false, nil
	}
	for g := range matches {
		grant = g
	}
	return grant, true, nil
}

// CloudflareWiring directs cf to the invocation's private HTTPS endpoint.
type CloudflareWiring struct {
	baseURL string
	token   secret.String
	caFile  string
}

// CloudflareNoRoute is the cf environment without a usable Baxter route
// (not enrolled, a Baxter instance without Cloudflare access, or a
// CloudflareGatewayError): cf runs, and its API calls fail without reaching
// Cloudflare.
func CloudflareNoRoute() CloudflareWiring {
	return CloudflareWiring{baseURL: cloudflareNoRouteURL, token: secret.New(CloudflareNoGrantToken)}
}

// PrepareCloudflare sets up the local relay. The CLI's authorization value
// authenticates only to bx. Baxter receives a scope and target over mTLS.
func (relay *ToolRelay) PrepareCloudflare(ctx context.Context, opts SessionOptions) (CloudflareWiring, error) {
	getenv := defaultGetenv(opts.Getenv)
	selected := getenv(EnvCloudflareGrant)
	if selected != "" {
		if _, err := parseCloudflareGrant(selected); err != nil {
			return CloudflareWiring{}, err
		}
	}
	opts.Mode = CallModeWrapper
	opts.nativeWhenNotEnrolled = selected == ""
	opts.checkWorkspace = func(w *Workspace) error {
		if _, err := w.CurrentGenerationID(); err != nil {
			return err
		}
		return nil
	}
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
			return CloudflareWiring{}, ErrCloudflareOffline
		}
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, err)
	}
	defer func() { _ = s.Close() }()
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, err)
	}
	if caps.Cloudflare == nil {
		return CloudflareWiring{}, ErrCloudflareNotConfigured
	}
	path, err := cloudflareBaseURL("", caps.Cloudflare)
	if err != nil {
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, err)
	}
	caBundle, err := nodeExtraCABundle(getenv)
	if err != nil {
		return CloudflareWiring{}, err
	}
	grant, ok, err := selectCloudflareGrant(selected, caps.LiveGrants, caps.Standing, s.now())
	if err != nil {
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, err)
	}
	if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err != nil {
		return CloudflareWiring{}, err
	}
	local := localToolToken(bearer.ForwardPrefix, 32)
	origin, err := relay.startAuthorized(ctx, s, caBundle, func(r *http.Request) bool {
		target := r.URL.EscapedPath()
		auth := r.Header.Values("Authorization")
		if (target != path && !strings.HasPrefix(target, path+"/")) ||
			len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+local.Reveal())) != 1 ||
			len(r.Header.Values(cloudflare.SelectorHeader)) != 0 {
			return false
		}
		r.Header.Del("Authorization")
		if ok {
			r.Header.Set(cloudflare.SelectorHeader, grant.String())
		}
		return true
	})
	if err != nil {
		return CloudflareWiring{}, err
	}
	return CloudflareWiring{baseURL: origin + path, caFile: localproxy.ChildCAPath, token: local}, nil
}

// Environ replaces cf's API token and base URL (and, with a Baxter CA file,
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
