package limiter

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

var unsafeDestinationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

var safeDestinationExceptions = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.9/32"),
	netip.MustParsePrefix("192.0.0.10/32"),
}

// CheckSafetyDestination rejects targets that a public proxy node should not
// reach: local/special-use addresses, LAN discovery UDP broadcasts, and direct
// SMTP delivery on TCP port 25.
func CheckSafetyDestination(network, destination string) (string, bool) {
	host, port := splitDestination(destination)
	if isUnsafeDestinationHost(host) {
		return "private_or_special_ip", true
	}
	if strings.EqualFold(network, "udp") {
		switch port {
		case "137", "138", "1900", "5351", "5353":
			return "local_discovery_port", true
		}
	}
	if strings.EqualFold(network, "tcp") && port == "25" {
		return "outbound_tcp_port_25", true
	}
	return "", false
}

// IsSilentDropReason reports whether a rejection reason represents benign
// local/private/broadcast/loop noise that must never incur abuse penalties.
func IsSilentDropReason(reason string) bool {
	switch reason {
	case "safety:private_or_special_ip", "safety:local_discovery_port", "safety:proxy_loop":
		return true
	}
	return false
}

func isUnsafeDestinationHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch host {
	case "localhost", "localhost.localdomain", "metadata", "metadata.google.internal", "metadata.goog", "instance-data":
		return true
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".metadata.google.internal") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return IsUnsafeAddr(addr)
}

// IsUnsafeAddr reports whether a resolved IP address falls within local,
// private, link-local, CGNAT/cloud-metadata, or special-use ranges.
func IsUnsafeAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range safeDestinationExceptions {
		if prefix.Contains(addr) {
			return false
		}
	}
	for _, prefix := range unsafeDestinationPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// CheckResolvedIP validates a post-DNS-resolution IP before dialing so domains
// resolving to cloud metadata (169.254.169.254, 100.100.100.200) or private LANs
// cannot bypass hostname-level checks.
func CheckResolvedIP(ip net.IP) (string, bool) {
	if len(ip) == 0 {
		return "", false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return "", false
	}
	if IsUnsafeAddr(addr) {
		return "private_or_special_ip", true
	}
	return "", false
}

type DestinationSafetyError struct {
	Reason string
	Target string
}

func (e *DestinationSafetyError) Error() string {
	return fmt.Sprintf("destination rejected by node safety rule: %s (%s)", e.Reason, e.Target)
}

// SafeDialControl can be attached to outbound net.Dialer.Control callbacks.
// Go invokes Control after DNS resolution with the literal "ip:port" remote
// address and before sending the first SYN or UDP packet.
func SafeDialControl(network, address string, _ syscall.RawConn) error {
	proto := "tcp"
	if strings.HasPrefix(strings.ToLower(network), "udp") {
		proto = "udp"
	}
	if reason, reject := CheckSafetyDestination(proto, address); reject {
		return &DestinationSafetyError{Reason: reason, Target: address}
	}
	return nil
}
