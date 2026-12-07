package gwclient

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

var (
	ErrForwardUsage = errors.New("invalid forwarding selector")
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
	return forwardSelector{}, ErrForwardUsage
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
	return fmt.Errorf("%w; use %q", ErrForwardGrant, f.pair.RequestHint())
}

func (f forwardSelector) bearerRequest() fixedBearerRequest {
	return fixedBearerRequest{audience: f.audience, prefix: bearer.ForwardPrefix, missingGrant: f.missingGrant()}
}

func validateTokenExport(selector, path string) (forwardSelector, error) {
	f, err := parseForwardSelector("token", selector)
	if err != nil {
		return forwardSelector{}, fmt.Errorf("%w: use SECRET@https://host[:port]", err)
	}
	if path == "/" || validateCleanAbsPath(path) != nil {
		return forwardSelector{}, fmt.Errorf("%w: --out requires a clean absolute file path", ErrForwardUsage)
	}
	return f, nil
}

func ValidateTokenExport(selector, path string) error {
	_, err := validateTokenExport(selector, path)
	return err
}

// ExportToken writes shell settings for one exact token:use grant to a new
// private file. The bearer itself never goes to the command's stdout.
func ExportToken(ctx context.Context, opts SessionOptions, selector, path string) (time.Time, error) {
	f, err := validateTokenExport(selector, path)
	if err != nil {
		return time.Time{}, err
	}
	return exportPrivateShellFile(ctx, path, func() (shellExport, error) {
		return prepareTokenExport(ctx, opts, f)
	})
}

func prepareTokenExport(ctx context.Context, opts SessionOptions, f forwardSelector) (shellExport, error) {
	caBundle, err := serviceCABundle(defaultGetenv(opts.Getenv))
	if err != nil {
		return shellExport{}, err
	}
	opts.Mode = CallModeWrapper
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return shellExport{}, err
	}
	prepared := false
	defer func() {
		if !prepared {
			_ = s.Close()
		}
	}()
	caFile, err := s.publishServiceCA(ctx, caBundle)
	if err != nil {
		return shellExport{}, err
	}
	baseURL, err := f.baseURL(s.Endpoint.Origin.Canonical, nil)
	if err != nil {
		return shellExport{}, err
	}
	batch, err := s.openFixedBearerBatch(ctx)
	if err != nil {
		return shellExport{}, err
	}
	defer func() {
		if !prepared {
			batch.finish(ctx, false)
		}
	}()
	b, err := batch.get(ctx, f.bearerRequest())
	if err != nil {
		return shellExport{}, err
	}
	if err := batch.stage(); err != nil {
		return shellExport{}, err
	}
	var script strings.Builder
	script.WriteString(`case $- in
    *x*|*v*) printf '%s\n' 'Disable shell tracing and verbose mode before sourcing the token export.' >&2; return 1 2>/dev/null || exit 1 ;;
esac
`)
	fmt.Fprintf(&script, "unset GW_TOKEN_GW_CA_FILE %s || return 1\n", strings.Join(scrubbedBootstrapEnv, " "))
	fmt.Fprintf(&script, "export GW_TOKEN=%s || return 1\n", shellQuote(b.Token))
	fmt.Fprintf(&script, "export GW_TOKEN_GW_URL=%s || return 1\n", shellQuote(baseURL))
	if caFile != "" {
		fmt.Fprintf(&script, "export GW_TOKEN_GW_CA_FILE=%s || return 1\n", shellQuote(caFile))
	}
	prepared = true
	return shellExport{[]byte(script.String()), b.ExpiresAt, func(ctx context.Context, delivered bool) {
		batch.finish(ctx, delivered)
		_ = s.Close()
	}}, nil
}
