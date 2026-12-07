package tlsutil

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// CanonicalOrigin is a strictly validated and canonicalized https://host[:port]
// gateway origin (lowercase DNS without trailing dot, normalized IP literal,
// default port 443 omitted from Canonical).
type CanonicalOrigin struct {
	Canonical string
	Host      string
	Port      string
	IsIP      bool
}

// DialAddr returns the host:port address suitable for net.Dialer and HTTP
// CONNECT targets.
func (o CanonicalOrigin) DialAddr() string {
	return net.JoinHostPort(o.Host, o.Port)
}

var (
	originDecimalPort = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	originDNSLabel    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// CanonicalizeOrigin validates raw as an exact https://host[:port] origin with
// no path, credentials, query, fragment, or IPv6 zone, and returns its
// canonical form. Raw input is never echoed in errors to avoid leaking rejected
// credentials.
func CanonicalizeOrigin(raw string) (CanonicalOrigin, error) {
	bad := func(reason string) (CanonicalOrigin, error) {
		return CanonicalOrigin{}, fmt.Errorf("tlsutil: invalid origin: %s", reason)
	}
	if raw == "" || strings.TrimSpace(raw) != raw {
		return bad("must not be empty or have surrounding whitespace")
	}
	if !strings.HasPrefix(raw, "https://") {
		return bad("must start with lowercase https://")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("malformed URL")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return bad("must be https://host[:port] with no path, credentials, query, or fragment")
	}
	if raw != "https://"+u.Host {
		return bad("must not contain extra URL delimiters")
	}
	if strings.HasSuffix(u.Host, ":") {
		return bad("empty port")
	}

	rawHost := u.Hostname()
	portStr := u.Port()
	if portStr != "" {
		if !originDecimalPort.MatchString(portStr) {
			return bad("invalid port")
		}
		n, err := strconv.Atoi(portStr)
		if err != nil || n < 1 || n > 65535 {
			return bad("port out of range 1..65535")
		}
	}

	bracketed := strings.HasPrefix(u.Host, "[")
	if strings.Contains(rawHost, "%") {
		return bad("IPv6 zone identifiers are not allowed")
	}

	var (
		canonHost   string
		displayHost string
		isIP        bool
	)

	if addr, err := netip.ParseAddr(rawHost); err == nil {
		if addr.Zone() != "" {
			return bad("IPv6 zone identifiers are not allowed")
		}
		if addr.Is6() && !bracketed {
			return bad("IPv6 literals must be enclosed in brackets")
		}
		if addr.Is4() && bracketed {
			return bad("IPv4 literals must not be enclosed in brackets")
		}
		isIP = true
		canonHost = addr.String()
		if addr.Is6() {
			displayHost = "[" + canonHost + "]"
		} else {
			displayHost = canonHost
		}
	} else {
		if bracketed {
			return bad("bracketed host must be a valid IPv6 literal")
		}
		if strings.Contains(rawHost, ":") {
			return bad("invalid IPv6 literal")
		}
		name := strings.ToLower(rawHost)
		name = strings.TrimSuffix(name, ".")
		if len(name) == 0 || len(name) > 253 {
			return bad("invalid DNS host length")
		}
		for _, label := range strings.Split(name, ".") {
			if !originDNSLabel.MatchString(label) {
				return bad("invalid DNS label")
			}
		}
		canonHost = name
		displayHost = name
	}

	effectivePort := "443"
	canonical := "https://" + displayHost
	if portStr != "" && portStr != "443" {
		effectivePort = portStr
		canonical += ":" + portStr
	}

	return CanonicalOrigin{
		Canonical: canonical,
		Host:      canonHost,
		Port:      effectivePort,
		IsIP:      isIP,
	}, nil
}
