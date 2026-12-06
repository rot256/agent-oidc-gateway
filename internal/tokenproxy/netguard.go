package tokenproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

// IPResolver resolves a hostname to IP addresses. Defaults to net.DefaultResolver.
type IPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// ErrPrivateAddress is returned by SafeDialContext when an upstream destination
// resolves to a non-public IP address without a pinned custom CA.
var ErrPrivateAddress = errors.New("destination resolved to non-public IP address")

var errPrivateAddress = ErrPrivateAddress

// isPublicIP reports whether addr is a globally routable public unicast IP.
// Loopback, RFC 1918, CGNAT/tailnet 100.64/10, link-local, ULA, IPv4-mapped
// IPv6 equivalents, multicast, broadcast, and special-purpose ranges return false.
func isPublicIP(addr netip.Addr) bool {
	return cfgval.IsPublicIP(addr)
}

// safeDialContext resolves host once, enforces isPublicIP on every resolved IP
// unless allowPrivate is true, and dials the verified IP literal directly so
// DNS rebinding cannot bypass the check.
func safeDialContext(dialer *net.Dialer, resolver IPResolver, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("split host/port: %w", err)
		}

		if ip, err := netip.ParseAddr(host); err == nil {
			if !allowPrivate && !isPublicIP(ip) {
				return nil, errPrivateAddress
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		resolved, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(resolved) == 0 {
			return nil, errors.New("destination hostname resolved to no addresses")
		}

		addrs := make([]netip.Addr, 0, len(resolved))
		for _, r := range resolved {
			ip, ok := netip.AddrFromSlice(r.IP)
			if !ok {
				return nil, errPrivateAddress
			}
			if r.Zone != "" {
				ip = ip.WithZone(r.Zone)
			}
			if !allowPrivate && !isPublicIP(ip) {
				return nil, errPrivateAddress
			}
			addrs = append(addrs, ip)
		}

		var lastErr error
		for _, ip := range addrs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}
