package limiter

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/InazumaV/V2bX/api/panel"
)

const (
	normalizedDomainPrefix = `(?i)(?:^|\.)`
	normalizedDomainSuffix = `\.?$`
)

// extractSuffixDomain detects patterns produced by api/panel.normalizeDomainRule
// for plain hostnames/suffixes so they can be checked in O(1) via a hash map
// instead of evaluating a compiled NFA regex per rule.
func extractSuffixDomain(pattern string) (string, bool) {
	if !strings.HasPrefix(pattern, normalizedDomainPrefix) || !strings.HasSuffix(pattern, normalizedDomainSuffix) {
		return "", false
	}
	inner := pattern[len(normalizedDomainPrefix) : len(pattern)-len(normalizedDomainSuffix)]
	if inner == "" {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if ch == '\\' {
			if i+1 >= len(inner) {
				return "", false
			}
			i++
			esc := inner[i]
			if esc != '.' && esc != '-' {
				return "", false
			}
			b.WriteByte(esc)
			continue
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			b.WriteByte(ch)
			continue
		}
		return "", false
	}
	out := b.String()
	if !strings.Contains(out, ".") {
		return "", false
	}
	return out, true
}

func matchDomainSuffixMap(table map[string]struct{}, host string) bool {
	if len(table) == 0 || host == "" {
		return false
	}
	rem := host
	for {
		if _, hit := table[rem]; hit {
			return true
		}
		dot := strings.IndexByte(rem, '.')
		if dot < 0 {
			return false
		}
		rem = rem[dot+1:]
		if rem == "" {
			return false
		}
	}
}

func (l *Limiter) CheckDomainRule(destination string) (reject bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(destination), "."))
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	if len(l.DomainSuffixes) > 0 && matchDomainSuffixMap(l.DomainSuffixes, host) {
		return true
	}
	// Evaluate remaining explicit regexp rules.
	for i := range l.DomainRules {
		if l.DomainRules[i].MatchString(destination) {
			reject = true
			break
		}
	}
	return
}

func (l *Limiter) AddProxyLoopTargets(domains []string, ips []string) {
	l.ruleMu.Lock()
	defer l.ruleMu.Unlock()
	l.ruleVersion.Add(1)
	for _, raw := range domains {
		h := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimSpace(raw), "*."), "."))
		if h == "" || h == "localhost" || h == "example.com" {
			continue
		}
		if addr, err := netip.ParseAddr(h); err == nil && addr.IsValid() {
			if !addr.IsLoopback() {
				l.proxyLoopIPs = appendUniquePrefix(l.proxyLoopIPs, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			}
			continue
		}
		if l.proxyLoopDomains == nil {
			l.proxyLoopDomains = make(map[string]struct{})
		}
		l.proxyLoopDomains[h] = struct{}{}
	}
	for _, raw := range ips {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			l.proxyLoopIPs = appendUniquePrefix(l.proxyLoopIPs, normalizePrefix(prefix))
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil && addr.IsValid() {
			addr = addr.Unmap()
			l.proxyLoopIPs = appendUniquePrefix(l.proxyLoopIPs, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
}

func normalizePrefix(prefix netip.Prefix) netip.Prefix {
	if prefix.Addr().Is4In6() {
		addr := prefix.Addr().Unmap()
		bits := prefix.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		prefix = netip.PrefixFrom(addr, bits)
	}
	return prefix.Masked()
}

func appendUniquePrefix(list []netip.Prefix, p netip.Prefix) []netip.Prefix {
	for _, existing := range list {
		if existing == p {
			return list
		}
	}
	return append(list, p)
}

// LoadProxyLoopFile reads optional cluster node IP/CIDR/domain entries from path.
// Missing files are ignored silently so nodes without a cluster list stay clean.
func (l *Limiter) LoadProxyLoopFile(path string) {
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var domains, ips []string
	for _, line := range strings.Split(string(data), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		if _, err := netip.ParsePrefix(entry); err == nil {
			ips = append(ips, entry)
			continue
		}
		if _, err := netip.ParseAddr(entry); err == nil {
			ips = append(ips, entry)
			continue
		}
		domains = append(domains, entry)
	}
	if len(domains) > 0 || len(ips) > 0 {
		l.AddProxyLoopTargets(domains, ips)
	}
}

func (l *Limiter) CheckProxyLoop(destination string) bool {
	if l == nil {
		return false
	}
	l.ruleMu.RLock()
	hasDomains := len(l.proxyLoopDomains) > 0
	hasIPs := len(l.proxyLoopIPs) > 0
	if !hasDomains && !hasIPs {
		l.ruleMu.RUnlock()
		return false
	}
	host, _ := splitDestination(destination)
	if host == "" {
		l.ruleMu.RUnlock()
		return false
	}
	if hasIPs {
		if addr, err := netip.ParseAddr(host); err == nil && addr.IsValid() {
			addr = addr.Unmap()
			for i := range l.proxyLoopIPs {
				if l.proxyLoopIPs[i].Contains(addr) {
					l.ruleMu.RUnlock()
					return true
				}
			}
			l.ruleMu.RUnlock()
			return false
		}
	}
	matched := hasDomains && matchDomainSuffixMap(l.proxyLoopDomains, host)
	l.ruleMu.RUnlock()
	return matched
}

func (l *Limiter) CheckResolvedProxyLoopIP(ip net.IP) bool {
	if l == nil || len(ip) == 0 {
		return false
	}
	l.ruleMu.RLock()
	if len(l.proxyLoopIPs) == 0 {
		l.ruleMu.RUnlock()
		return false
	}
	rules := l.proxyLoopIPs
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
	return len(l.DomainSuffixes) > 0 || len(l.DomainRules) > 0
}

func (l *Limiter) HasProtocolRules() bool {
	l.ruleMu.RLock()
	defer l.ruleMu.RUnlock()
	return len(l.ProtocolRules) > 0
}

func (l *Limiter) HasProtocolRule(protocol string) bool {
	if protocol == "bittorrent" {
		return l.hasBitTorrentRule.Load()
	}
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
