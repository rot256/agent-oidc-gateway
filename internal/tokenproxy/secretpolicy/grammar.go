package secretpolicy

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// ParseRawTarget accepts an exact secret name, never an origin or wildcard.
func ParseRawTarget(name string, cat *grantval.Catalog) (grantval.Target, error) {
	if !reSecretName.MatchString(name) {
		return grantval.Target{}, fmt.Errorf("token:raw requires an exact secret name")
	}
	if cat != nil {
		if _, ok := cat.RawSecrets[name]; !ok {
			return grantval.Target{}, fmt.Errorf("secret is not available for raw access")
		}
	}
	return grantval.Target{Kind: grantval.TargetRawSecret, Secret: name}, nil
}

// ParseDestinationTarget parses a tokenized-secret destination target: either
// `https://host[:port]` or `<secret>@https://host[:port]` (§6a).
func ParseDestinationTarget(raw string, cat *grantval.Catalog) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, fmt.Errorf("invalid destination target %q", raw)
	}
	var secretName, rawURL string
	if idx := strings.IndexByte(raw, '@'); idx >= 0 && !strings.HasPrefix(raw, "https://") {
		secretName = raw[:idx]
		rawURL = raw[idx+1:]
		if !reSecretName.MatchString(secretName) {
			return grantval.Target{}, fmt.Errorf("invalid secret name %q", secretName)
		}
	} else {
		rawURL = raw
	}

	canonicalOrigin, err := CanonicalHTTPSOrigin(rawURL)
	if err != nil {
		return grantval.Target{}, err
	}

	if cat != nil {
		if secretName != "" {
			dests, ok := cat.Secrets[secretName]
			if !ok {
				return grantval.Target{}, fmt.Errorf("unknown secret %q", secretName)
			}
			if _, ok := dests[canonicalOrigin]; !ok {
				return grantval.Target{}, fmt.Errorf("destination %q is not registered for secret %q", canonicalOrigin, secretName)
			}
		} else {
			// Match against any registered secret allowing this exact origin.
			var matched []string
			for name, dests := range cat.Secrets {
				if _, ok := dests[canonicalOrigin]; ok {
					matched = append(matched, name)
				}
			}
			if len(matched) == 0 {
				return grantval.Target{}, fmt.Errorf("destination %q is not registered for any secret", canonicalOrigin)
			}
			if len(matched) > 1 {
				slices.Sort(matched)
				return grantval.Target{}, fmt.Errorf("destination %q matches multiple secrets (%s); qualify as <secret>@%s", canonicalOrigin, strings.Join(matched, ", "), canonicalOrigin)
			}
			secretName = matched[0]
		}
	}

	return grantval.Target{
		Kind:        grantval.TargetDestination,
		Secret:      secretName,
		Destination: canonicalOrigin,
	}, nil
}

// CanonicalHTTPSOrigin validates and canonicalizes an exact `https://host[:port]`
// origin (lowercase host, default port :443 omitted, no path/query/fragment/userinfo).
func CanonicalHTTPSOrigin(raw string) (string, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return "", fmt.Errorf("invalid destination %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid destination %q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("destination must be exact https://host[:port] (got %q)", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("destination must not contain a path (got %q)", raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("destination missing host (got %q)", raw)
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port in destination %q", raw)
		}
		if port == "443" {
			port = ""
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return "https://" + host + ":" + port, nil
	}
	return "https://" + host, nil
}
