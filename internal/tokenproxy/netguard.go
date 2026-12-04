package tokenproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// IPResolver resolves a hostname to IP addresses. Defaults to net.DefaultResolver.
type IPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// ErrPrivateAddress is returned by SafeDialContext when an upstream destination
// resolves to a non-public IP address without a pinned custom CA.
var ErrPrivateAddress = errors.New("destination resolved to non-public IP address")

var errPrivateAddress = ErrPrivateAddress

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network" (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / tailnet (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / broadcast
	netip.MustParsePrefix("100::/64"),        // Discard-Only (RFC 6666)
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("fec0::/10"),       // Deprecated IPv6 site-local
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("2001::/32"),       // Teredo
}

// isPublicIP reports whether addr is a globally routable public unicast IP.
// Loopback, RFC 1918, CGNAT/tailnet 100.64/10, link-local, ULA, IPv4-mapped
// IPv6 equivalents, multicast, broadcast, and special-purpose ranges return false.
func isPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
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
