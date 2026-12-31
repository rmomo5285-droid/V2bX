package limiter

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/InazumaV/V2bX/api/panel"
)

func (l *Limiter) CheckDomainRule(destination string) (reject bool) {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	// have rule
	for i := range l.DomainRules {
		if l.DomainRules[i].MatchString(destination) {
			reject = true
			break
		}
	}
	return
}

func (l *Limiter) CheckProtocolRule(protocol string) (reject bool) {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	for i := range l.ProtocolRules {
		if l.ProtocolRules[i] == protocol {
			reject = true
			break
		}
	}
	return
}

func (l *Limiter) HasDomainRules() bool {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	return len(l.DomainRules) > 0
}

func (l *Limiter) HasProtocolRules() bool {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	return len(l.ProtocolRules) > 0
}

func (l *Limiter) HasProtocolRule(protocol string) bool {
	return l.CheckProtocolRule(protocol)
}

func (l *Limiter) HasPortRules() bool {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	return len(l.PortRules) > 0
}

func (l *Limiter) HasIPRules() bool {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	return len(l.IPRules) > 0
}

func (l *Limiter) CheckPortRule(network string, port uint16) bool {
	if port == 0 {
		return false
	}
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	for i := range l.PortRules {
		r := l.PortRules[i]
		if port < r.Start || port > r.End {
			continue
		}
		if r.Network == "" || strings.EqualFold(r.Network, network) {
			return true
		}
	}
	return false
}

func (l *Limiter) CheckPortTarget(network, destination string) (uint16, bool) {
	if !l.HasPortRules() {
		return 0, false
	}
	_, portStr := splitDestination(destination)
	portVal, err := strconv.Atoi(portStr)
	if err != nil || portVal < 1 || portVal > 65535 {
		return 0, false
	}
	port := uint16(portVal)
	if l.CheckPortRule(network, port) {
		return port, true
	}
	return 0, false
}

func (l *Limiter) CheckIPRule(host string) bool {
	l.ruleMu.RLock()
	if len(l.IPRules) == 0 {
		l.ruleMu.RUnlock()
		return false
	}
	rules := l.IPRules
	l.ruleMu.RUnlock()
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for i := range rules {
		if rules[i].Contains(addr) {
			return true
		}
	}
	return false
}

func (l *Limiter) CheckResolvedIPRule(ip net.IP) bool {
	if len(ip) == 0 {
		return false
	}
	l.ruleMu.RLock()
	if len(l.IPRules) == 0 {
		l.ruleMu.RUnlock()
		return false
	}
	rules := l.IPRules
	l.ruleMu.RUnlock()
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for i := range rules {
		if rules[i].Contains(addr) {
			return true
		}
	}
	return false
}

func compilePortRules(input []panel.PortRule) ([]panel.PortRule, error) {
	out := make([]panel.PortRule, 0, len(input))
	for i, r := range input {
		netName := strings.ToLower(strings.TrimSpace(r.Network))
		if netName != "" && netName != "tcp" && netName != "udp" {
			return nil, fmt.Errorf("invalid port rule %d network %q", i, r.Network)
		}
		if r.Start == 0 || r.End == 0 || r.Start > r.End {
			return nil, fmt.Errorf("invalid port rule %d range %d-%d", i, r.Start, r.End)
		}
		out = append(out, panel.PortRule{Network: netName, Start: r.Start, End: r.End})
	}
	return out, nil
}

func compileIPRules(input []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(input))
	for i, raw := range input {
		raw = strings.TrimSpace(raw)
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, addrErr := netip.ParseAddr(raw)
			if addrErr != nil {
				return nil, fmt.Errorf("invalid ip/cidr rule %d (%q): %w", i, raw, err)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() {
			addr := prefix.Addr().Unmap()
			bits := prefix.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			prefix = netip.PrefixFrom(addr, bits)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func (l *Limiter) ProtocolRulesSnapshot() []string {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	return append([]string(nil), l.ProtocolRules...)
}

func (l *Limiter) UpdateRule(rule *panel.Rules) error {
	snapshot, err := CompileRuleSnapshot(rule)
	if err != nil {
		return err
	}
	l.RestoreRules(snapshot)
	return nil
}
