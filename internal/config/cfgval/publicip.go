package cfgval

import "net/netip"

// nonPublicSpecialPrefixes lists special-purpose ranges not already classified
// by netip.Addr's standard IsLoopback/IsPrivate/IsLinkLocal*/IsMulticast/IsUnspecified
// predicates.
var nonPublicSpecialPrefixes = []netip.Prefix{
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

// nonPublicStandardPrefixes lists standard non-public ranges for prefix-overlap checks.
var nonPublicStandardPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("127.0.0.0/8"),    // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("224.0.0.0/4"),    // IPv4 multicast
	netip.MustParsePrefix("::/128"),         // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("::ffff:0:0/96"),  // IPv4-mapped IPv6
	netip.MustParsePrefix("fc00::/7"),       // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

// IsPublicIP reports whether addr is a globally routable public unicast IP.
// Loopback, RFC 1918, CGNAT/tailnet 100.64/10, link-local, ULA, IPv4-mapped
// equivalents of non-public IPv4 ranges, multicast, broadcast, documentation,
// benchmarking, and other special-purpose ranges return false.
func IsPublicIP(addr netip.Addr) bool {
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
	for _, p := range nonPublicSpecialPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// IsPublicPrefix reports whether every address in p is a globally routable
// public unicast IP (i.e. p is valid, non-/0, not IPv4-mapped IPv6, and does
// not overlap any non-public range).
func IsPublicPrefix(p netip.Prefix) bool {
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" || p.Bits() == 0 {
		return false
	}
	p = p.Masked()
	for _, bad := range nonPublicStandardPrefixes {
		if p.Overlaps(bad) {
			return false
		}
	}
	for _, bad := range nonPublicSpecialPrefixes {
		if p.Overlaps(bad) {
			return false
		}
	}
	return true
}
