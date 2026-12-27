package seatproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// DecisionDeny records a CONNECT passthrough refusal.
const DecisionDeny PolicyDecision = "deny"

// ErrNoResolvedIPs indicates a successful DNS lookup with no addresses.
var ErrNoResolvedIPs = errors.New("seatproxy: no resolved IP addresses")

// DefaultPassthroughPorts returns the default CONNECT passthrough allowlist.
func DefaultPassthroughPorts() []int { return []int{443} }

func parsePassthroughPort(port string) (int, bool) {
	// Explicit base 10 excludes signs, prefixes, separators, and whitespace.
	n, err := strconv.ParseUint(port, 10, 16)
	return int(n), err == nil && n > 0
}

// ParsePassthroughPorts parses a comma-separated allowlist into sorted, distinct ports.
func ParsePassthroughPorts(csv string) ([]int, error) {
	var ports []int
	for token := range strings.SplitSeq(csv, ",") {
		port, ok := parsePassthroughPort(token)
		if !ok {
			return nil, fmt.Errorf("seatproxy: invalid passthrough port %q", token)
		}
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

var deniedPassthroughPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// IsDeniedPassthroughAddr reports whether an address violates the CONNECT policy.
func IsDeniedPassthroughAddr(addr netip.Addr) (bool, string) {
	if !addr.IsValid() {
		return true, "addr_denied:invalid"
	}
	if addr.Zone() != "" {
		return true, "addr_denied:zone"
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return true, "addr_denied:unspecified"
	case addr.IsLoopback():
		return true, "addr_denied:loopback"
	case addr.IsPrivate():
		return true, "addr_denied:private"
	case addr.IsLinkLocalUnicast():
		return true, "addr_denied:link_local"
	case addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast():
		return true, "addr_denied:multicast"
	}
	for _, prefix := range deniedPassthroughPrefixes {
		if prefix.Contains(addr) {
			return true, "addr_denied:" + prefix.String()
		}
	}
	return false, ""
}

func resolveAndValidatePassthrough(ctx context.Context, host, port string, allowedPorts map[int]struct{}, lookupFn func(context.Context, string) ([]net.IPAddr, error)) (addrs []netip.Addr, denyReason string, dialErr error) {
	n, valid := parsePassthroughPort(port)
	if _, allowed := allowedPorts[n]; !valid || !allowed {
		return nil, "port_denied:" + port, nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.Contains(host, "%") || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return nil, "host_denied:localhost", nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if denied, reason := IsDeniedPassthroughAddr(addr); denied {
			return nil, reason, nil
		}
		return []netip.Addr{addr.Unmap()}, "", nil
	}
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupIPAddr
	}
	ips, err := lookupFn(ctx, host)
	if err != nil {
		return nil, "", err
	}
	if len(ips) == 0 {
		return nil, "", ErrNoResolvedIPs
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			return nil, "addr_denied:invalid", nil
		}
		if ip.Zone != "" {
			return nil, "addr_denied:zone", nil
		}
		if denied, reason := IsDeniedPassthroughAddr(addr); denied {
			return nil, reason, nil
		}
		addr = addr.Unmap()
		if _, duplicate := seen[addr]; !duplicate {
			seen[addr] = struct{}{}
			addrs = append(addrs, addr)
		}
	}
	return addrs, "", nil
}
