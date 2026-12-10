package gwclient

import (
	"errors"
	"net/url"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

var (
	errForwardUsage = errors.New("invalid forwarding selector")
	ErrForwardGrant = errors.New("no matching forwarding grant")
	// ErrCloudflareNotConfigured reports a Cloudflare selector on a gateway
	// without Cloudflare: no grant can serve it.
	ErrCloudflareNotConfigured = errors.New("the gateway has no Cloudflare configured")
)

type forwardSelector struct {
	pair     grants.Pair
	audience string
}

func parseForwardSelector(kind, target string) (forwardSelector, error) {
	switch kind {
	case "token":
		pair, err := grants.ParsePair(secretpolicy.PermTokenUse, target, nil)
		if err == nil && pair.Target.Secret != "" {
			return forwardSelector{pair, "token/" + pair.Target.String()}, nil
		}
	case "cloudflare":
		scope, name, ok := strings.Cut(target, "@")
		if !ok {
			break
		}
		pair, err := grants.ParsePair(cloudflare.PermissionPrefix+scope, name, nil)
		if err == nil {
			return forwardSelector{pair, "cloudflare/" + scope + "@" + pair.Target.String()}, nil
		}
	}
	return forwardSelector{}, errForwardUsage
}

func (f forwardSelector) baseURL(origin string, capabilities *CloudflareCapability) (string, error) {
	if f.pair.Target.Kind != grants.TargetCloudflare {
		return origin + "/fwd/https/" + strings.TrimPrefix(f.pair.Target.Destination, "https://"), nil
	}
	if capabilities == nil {
		return "", ErrCloudflareNotConfigured
	}
	return cloudflareBaseURL(origin, capabilities)
}

// cloudflareBaseURL is the gateway's forwarding URL for the Cloudflare API
// base the gateway advertises.
func cloudflareBaseURL(origin string, capabilities *CloudflareCapability) (string, error) {
	u, err := url.Parse(capabilities.APIBaseURL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("gateway returned an invalid Cloudflare API URL")
	}
	dest, err := secretpolicy.CanonicalHTTPSOrigin(u.Scheme + "://" + u.Host)
	if err != nil || dest != capabilities.Destination {
		return "", errors.New("gateway returned an invalid Cloudflare destination")
	}
	return origin + "/fwd/https/" + strings.TrimPrefix(dest, "https://") + strings.TrimRight(u.EscapedPath(), "/"), nil
}

// missingGrant returns the error for the selector's missing grant. needs
// are the missing pairs the gateway named, with its policy advice; when it
// named none, gw prints no command, since only the gateway knows the pair
// policy would let the agent add.
func (f forwardSelector) missingGrant(needs []GrantNeed) error {
	if len(needs) == 0 {
		return ErrForwardGrant
	}
	return newMissingGrantError(ErrForwardGrant, "", needs)
}

func (f forwardSelector) bearerRequest() fixedBearerRequest {
	return fixedBearerRequest{audience: f.audience, prefix: bearer.ForwardPrefix, missingGrant: f.missingGrant}
}
