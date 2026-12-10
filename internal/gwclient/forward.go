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
	dest := f.pair.Target.Destination
	path := ""
	if f.pair.Target.Kind == grants.TargetCloudflare {
		if capabilities == nil {
			return "", f.missingGrant()
		}
		u, err := url.Parse(capabilities.APIBaseURL)
		if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return "", errors.New("gateway returned an invalid Cloudflare API URL")
		}
		dest, err = secretpolicy.CanonicalHTTPSOrigin(u.Scheme + "://" + u.Host)
		if err != nil || dest != capabilities.Destination {
			return "", errors.New("gateway returned an invalid Cloudflare destination")
		}
		path = strings.TrimRight(u.EscapedPath(), "/")
	}
	return origin + "/fwd/https/" + strings.TrimPrefix(dest, "https://") + path, nil
}

func (f forwardSelector) missingGrant() error {
	return newMissingGrantError(ErrForwardGrant, "", []GrantNeed{{Permission: f.pair.Permission, Target: f.pair.Target.String()}})
}

func (f forwardSelector) bearerRequest() fixedBearerRequest {
	return fixedBearerRequest{audience: f.audience, prefix: bearer.ForwardPrefix, missingGrant: f.missingGrant()}
}
