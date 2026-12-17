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
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// EnvCloudflareGrant selects the Cloudflare grant `gw cf` uses, written like
// the selector of a bxref: <scope>@<zone> or <scope>@account.
const EnvCloudflareGrant = "BX_CLOUDFLARE_GRANT"

// Environment variables the cf CLI reads for its API token and API base URL.
const (
	envCFAPIToken   = "CLOUDFLARE_API_TOKEN"
	envCFAPIBaseURL = "CLOUDFLARE_API_BASE_URL"
	envNodeExtraCAs = "NODE_EXTRA_CA_CERTS"
)

// envCFTelemetry turns cf's usage telemetry (sent to sparrow.cloudflare.com,
// not through Baxter) on or off. gw cf turns it off unless the agent
// chose a setting.
const envCFTelemetry = "CF_SEND_TELEMETRY"

// envCFAPIHeaders holds extra headers cf adds to every API request; an
// authorization key in it would replace the bearer, so gw cf drops it.
const envCFAPIHeaders = "CLOUDFLARE_API_HEADERS"

var (
	ErrCloudflareUsage   = errors.New("invalid Cloudflare selection")
	ErrCloudflareOffline = errors.New("could not load Cloudflare settings from Baxter; enroll with \"bx init\" and set BX_CA_FILE")
)

// CloudflareGatewayError reports that gw cf could not reach or use the
// Baxter: the session could not be opened, or the capabilities or bearer
// request failed (Baxter down, locked, bearer limit, network errors). cf
// still runs, like without a Baxter route; only its API calls fail.
type CloudflareGatewayError struct {
	Err error
}

func (e *CloudflareGatewayError) Error() string { return e.Err.Error() }

func (e *CloudflareGatewayError) Unwrap() error { return e.Err }

// cloudflareGatewayFailure marks err as a CloudflareGatewayError unless the
// caller's context ended, which stops gw cf instead.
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

// CloudflareNoGrantToken is cf's API token when no Cloudflare grant is
// selectable: no live grant, several without BX_CLOUDFLARE_GRANT, or a
// selection that names no live grant. It is not a credential. Baxter
// answers it on the Cloudflare forwarding route with a Cloudflare API error
// saying how to get a grant, so cf prints that and commands that do not
// call the API work unchanged.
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

// invalidCloudflareSelection reports a BX_CLOUDFLARE_GRANT selection the
// Baxter refused as a target its scope cannot use, with Baxter's
// reason.
func invalidCloudflareSelection(grant cloudflareGrant, reason string) error {
	msg := fmt.Sprintf(": %s=%s", EnvCloudflareGrant, grant)
	if reason != "" {
		msg += ": " + reason
	}
	return safeSentinel(ErrCloudflareUsage, msg)
}

// selectCloudflareGrant picks the grant to use: the explicit selection if a
// live grant or a standing rule covers it, or else the only candidate among
// the live Cloudflare grants and the standing rules that name one scope and
// one target (standing is the capabilities listing's standing rules). ok is
// false when there is no such grant.
func selectCloudflareGrant(selected string, live []RequestPairResult, standing []RuleSummary, now time.Time) (grant cloudflareGrant, ok bool, err error) {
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
	var rules []cloudflare.Rule
	for _, rule := range standing {
		if !cloudflare.IsPermission(rule.Permission) {
			continue
		}
		r, err := cloudflare.ParseRule(rule.Permission, rule.Target)
		if err != nil {
			return cloudflareGrant{}, false, errors.New("invalid Cloudflare standing rule in Baxter response")
		}
		rules = append(rules, r)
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
	if selected != "" {
		g, err := parseCloudflareGrant(selected)
		if err != nil {
			return cloudflareGrant{}, false, err
		}
		_, ok := matches[g]
		ok = ok || slices.ContainsFunc(rules, func(r cloudflare.Rule) bool {
			return r.Matches(cloudflare.PermissionPrefix+g.scope, g.target)
		})
		return g, ok, nil
	}
	if len(matches) != 1 {
		return cloudflareGrant{}, false, nil
	}
	for g := range matches {
		grant = g
	}
	return grant, true, nil
}

// CloudflareWiring is the environment of a cf CLI that reaches the Cloudflare
// API only through Baxter: the API base URL is Baxter's forwarding
// URL and the API token is a Baxter bearer, which Baxter replaces with
// the minted Cloudflare token, or CloudflareNoGrantToken. The minted token
// never reaches the child.
type CloudflareWiring struct {
	baseURL string
	token   secret.String
	caFile  string
}

// CloudflareNoRoute is the cf environment without a usable Baxter route
// (not enrolled, no BX_CA_FILE, a Baxter instance without Cloudflare access, or a
// CloudflareGatewayError): cf runs, and its API calls fail without reaching
// Cloudflare.
func CloudflareNoRoute() CloudflareWiring {
	return CloudflareWiring{baseURL: cloudflareNoRouteURL, token: secret.New(CloudflareNoGrantToken)}
}

// PrepareCloudflare returns the cf environment for every cf invocation: the
// Baxter's forwarding URL as the API base and, when a Cloudflare grant or
// standing access is selectable, its forwarding bearer as the API token. Without one the token
// is CloudflareNoGrantToken. Without a Baxter route for cf it fails with
// ErrCloudflareOffline or ErrCloudflareNotConfigured, and when Baxter
// cannot be reached or used with a *CloudflareGatewayError. A malformed
// BX_CLOUDFLARE_GRANT, NODE_EXTRA_CA_CERTS or BX_CA_FILE and failures to
// write the CA file are local errors and are returned as they are. A
// BX_CLOUDFLARE_GRANT Baxter refuses as a target for its scope is an
// ErrCloudflareUsage error with Baxter's reason.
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
	origin, err := relay.start(ctx, s, caBundle)
	if err != nil {
		return CloudflareWiring{}, err
	}
	w := CloudflareWiring{baseURL: origin + path, caFile: localproxy.ChildCAPath}
	noGrant := func() (CloudflareWiring, error) {
		w.token = relay.bind(secret.New(CloudflareNoGrantToken), path)
		return w, nil
	}
	grant, ok, err := selectCloudflareGrant(selected, caps.LiveGrants, caps.Standing, s.now())
	if err != nil {
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, err)
	}
	if !ok {
		return noGrant()
	}
	sel, err := parseForwardSelector("cloudflare", grant.String())
	if err != nil {
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, errors.New("invalid Cloudflare grant in Baxter response"))
	}
	b, err := s.acquireFixedBearer(ctx, sel.bearerRequest())
	var remote *RemoteAPIError
	switch {
	case errors.Is(err, ErrForwardGrant):
		// The grant ended after the capabilities were read.
		if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err != nil {
			return CloudflareWiring{}, err
		}
		return noGrant()
	case selected != "" && errors.As(err, &remote):
		if reason, ok := remote.invalidTarget(); ok {
			// A wildcard standing rule covers the selection, but the
			// Baxter cannot use it (no such zone, or the scope does
			// not fit the target): the agent's selection is wrong.
			return CloudflareWiring{}, invalidCloudflareSelection(grant, reason)
		}
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, err)
	case err != nil:
		return CloudflareWiring{}, cloudflareGatewayFailure(ctx, err)
	}
	if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err != nil {
		return CloudflareWiring{}, err
	}
	w.token = relay.bind(b.Token, path)
	return w, nil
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
