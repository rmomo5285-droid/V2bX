package limiter

import (
	"net"
	"testing"
)

func TestCheckSafetyDestination(t *testing.T) {
	tests := []struct {
		name        string
		network     string
		destination string
		reject      bool
	}{
		{name: "private IPv4", network: "tcp", destination: "10.0.0.1:443", reject: true},
		{name: "shared IPv4", network: "udp", destination: "100.64.0.1:53", reject: true},
		{name: "aliyun metadata IPv4", network: "tcp", destination: "100.100.100.200:80", reject: true},
		{name: "cloud link-local metadata IPv4", network: "tcp", destination: "169.254.169.254:80", reject: true},
		{name: "gcp metadata domain", network: "tcp", destination: "metadata.google.internal:80", reject: true},
		{name: "short metadata domain", network: "tcp", destination: "metadata:80", reject: true},
		{name: "aws instance-data domain", network: "tcp", destination: "instance-data:80", reject: true},
		{name: "documentation IPv4", network: "tcp", destination: "203.0.113.2:80", reject: true},
		{name: "unassigned protocol IPv4", network: "tcp", destination: "192.0.0.11:443", reject: true},
		{name: "IPv4 mapped loopback", network: "tcp", destination: "[::ffff:127.0.0.1]:80", reject: true},
		{name: "unique local IPv6", network: "udp", destination: "[fd00::1]:53", reject: true},
		{name: "documentation IPv6", network: "tcp", destination: "[2001:db8::1]:443", reject: true},
		{name: "local translation IPv6", network: "tcp", destination: "[64:ff9b:1::1]:443", reject: true},
		{name: "localhost name", network: "tcp", destination: "localhost:8080", reject: true},
		{name: "SMTP delivery", network: "tcp", destination: "mail.example.com:25", reject: true},
		{name: "UDP port 25", network: "udp", destination: "1.1.1.1:25", reject: false},
		{name: "LAN SSDP UDP 1900", network: "udp", destination: "239.255.255.250:1900", reject: true},
		{name: "LAN NAT-PMP UDP 5351", network: "udp", destination: "1.1.1.1:5351", reject: true},
		{name: "LAN mDNS UDP 5353", network: "udp", destination: "1.1.1.1:5353", reject: true},
		{name: "LAN NetBIOS UDP 137", network: "udp", destination: "1.1.1.1:137", reject: true},
		{name: "public IPv4", network: "tcp", destination: "1.1.1.1:443", reject: false},
		{name: "public IPv6", network: "tcp", destination: "[2606:4700:4700::1111]:443", reject: false},
		{name: "globally reachable IANA anycast", network: "tcp", destination: "192.0.0.9:443", reject: false},
		{name: "globally reachable traversal anycast", network: "tcp", destination: "192.0.0.10:443", reject: false},
		{name: "domain", network: "tcp", destination: "www.bilibili.com:443", reject: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, rejected := CheckSafetyDestination(test.network, test.destination)
			if rejected != test.reject {
				t.Fatalf("CheckSafetyDestination(%q, %q) rejected=%v, want %v", test.network, test.destination, rejected, test.reject)
			}
		})
	}
	for _, rawIP := range []string{"169.254.169.254", "100.100.100.200", "127.0.0.1", "10.0.0.5", "fd00::1"} {
		if _, reject := CheckResolvedIP(net.ParseIP(rawIP)); !reject {
			t.Fatalf("CheckResolvedIP(%s) did not reject unsafe resolved address", rawIP)
		}
	}
	if _, reject := CheckResolvedIP(net.ParseIP("1.1.1.1")); reject {
		t.Fatal("CheckResolvedIP rejected public IPv4")
	}
	if !IsSilentDropReason("safety:private_or_special_ip") || !IsSilentDropReason("safety:local_discovery_port") || !IsSilentDropReason("safety:proxy_loop") {
		t.Fatal("expected silent drop reasons to be recognized")
	}
	if IsSilentDropReason("safety:outbound_tcp_port_25") {
		t.Fatal("port 25 must not be classified as silent drop")
	}
	l := &Limiter{}
	l.AddProxyLoopTargets([]string{"runfast.vpscope.com"}, []string{"89.185.27.220", "161.248.62.0/24"})
	if !l.CheckProxyLoop("runfast.vpscope.com:10002") || !l.CheckProxyLoop("sub.runfast.vpscope.com:443") {
		t.Fatal("expected relay domain loop to match")
	}
	if !l.CheckProxyLoop("89.185.27.220:10006") || !l.CheckProxyLoop("161.248.62.159:10007") {
		t.Fatal("expected cluster IP/CIDR loop to match")
	}
	if l.CheckProxyLoop("example.com:443") || l.CheckProxyLoop("1.1.1.1:443") {
		t.Fatal("normal destination matched proxy loop")
	}
}
