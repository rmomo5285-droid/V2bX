package limiter

import (
	"net"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
)

func TestUpdateRuleRejectsInvalidPatternWithoutReplacingRules(t *testing.T) {
	l := &Limiter{}
	if err := l.UpdateRule(&panel.Rules{
		Regexp:   []string{`^allowed\.example$`},
		Protocol: []string{"bittorrent"},
	}); err != nil {
		t.Fatalf("initial rule update failed: %v", err)
	}

	if !l.CheckDomainRule("allowed.example") {
		t.Fatal("initial domain rule was not installed")
	}
	if !l.CheckProtocolRule("bittorrent") {
		t.Fatal("initial protocol rule was not installed")
	}

	if err := l.UpdateRule(&panel.Rules{Regexp: []string{"["}}); err == nil {
		t.Fatal("invalid regexp was accepted")
	}
	if !l.CheckDomainRule("allowed.example") {
		t.Fatal("invalid update replaced the last valid domain rules")
	}
	if !l.CheckProtocolRule("bittorrent") {
		t.Fatal("invalid update replaced the last valid protocol rules")
	}
}

func TestUpdateRuleNil(t *testing.T) {
	if err := (&Limiter{}).UpdateRule(nil); err == nil {
		t.Fatal("nil rules were accepted")
	}
}

func TestPortAndIPCIDRRulesAndSnapshot(t *testing.T) {
	l := &Limiter{}
	err := l.UpdateRule(&panel.Rules{
		Ports: []panel.PortRule{
			{Network: "", Start: 25, End: 25},
			{Network: "tcp", Start: 465, End: 587},
			{Network: "udp", Start: 6881, End: 6889},
		},
		IPCIDRs: []string{"203.0.113.0/24", "2001:db8::/32"},
	})
	if err != nil {
		t.Fatalf("UpdateRule failed: %v", err)
	}
	if !l.HasPortRules() || !l.HasIPRules() {
		t.Fatal("expected port and ip rules to be active")
	}
	if !l.CheckPortRule("tcp", 25) || !l.CheckPortRule("udp", 25) {
		t.Fatal("wildcard network port rule did not match both tcp and udp")
	}
	if !l.CheckPortRule("tcp", 500) || l.CheckPortRule("udp", 500) {
		t.Fatal("tcp-only port range did not enforce network scoping")
	}
	if !l.CheckPortRule("udp", 6885) || l.CheckPortRule("tcp", 6885) {
		t.Fatal("udp-only port range did not enforce network scoping")
	}
	if port, reject := l.CheckPortTarget("tcp", "example.com:465"); !reject || port != 465 {
		t.Fatalf("CheckPortTarget got (%d, %v), want (465, true)", port, reject)
	}
	if !l.CheckIPRule("203.0.113.42") || !l.CheckIPRule("::ffff:203.0.113.42") || l.CheckIPRule("198.51.100.1") {
		t.Fatal("IPv4 CIDR check failed")
	}
	if !l.CheckResolvedIPRule(net.ParseIP("2001:db8::1")) || l.CheckResolvedIPRule(net.ParseIP("198.51.100.1")) {
		t.Fatal("IPv6 resolved IP CIDR check failed")
	}
	snap := l.SnapshotRules()
	if err := l.UpdateRule(&panel.Rules{}); err != nil {
		t.Fatalf("clear rules failed: %v", err)
	}
	if l.HasPortRules() || l.HasIPRules() {
		t.Fatal("rules were not cleared")
	}
	l.RestoreRules(snap)
	if !l.CheckPortRule("tcp", 25) || !l.CheckIPRule("203.0.113.42") {
		t.Fatal("snapshot restore lost port or ip rules")
	}
}
