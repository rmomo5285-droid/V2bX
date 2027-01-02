package limiter

import (
	"container/list"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/conf"
)

const (
	defaultAbuseWindow             = 10 * time.Second
	defaultAbuseScanWindow         = 60 * time.Second
	defaultAbuseBlock              = 60 * time.Second
	defaultMaxClientConnections    = 20
	defaultMaxOutboundConnections  = 300
	defaultOutboundRatePerMinute   = 450
	defaultMaxDistinctDestinations = 256
	defaultMaxDistinctIPTargets    = 128
	defaultMaxDistinctPorts        = 16
	defaultMaxFailedDistinctIPs    = 28
	defaultMaxFailedSubnets        = 16
	defaultMaxFailedPortsPerHost   = 10
	defaultMaxFailedDestinations   = 64
	defaultMaxTrackedUsers         = 10000
	defaultFailedDurationLimit     = 3 * time.Second
	maxHighPortUDPFoldPerSubnet    = 3
	maxTrackedPortHostsPerWindow   = 128
)

type AbuseDecision struct {
	Reject       bool
	Shadow       bool
	Reason       string
	BlockedUntil time.Time
	Count        int
}

type abuseTargetLimits struct {
	destinations int
	ipTargets    int
	ports        int
}

type abuseGuardSettings struct {
	legacyMode             bool
	shadowMode             bool
	window                 time.Duration
	block                  time.Duration
	maxClientConnections   int
	maxOutboundConnections int
	tcp                    abuseTargetLimits
	udp                    abuseTargetLimits
	// v2 zero-reply short-lived scan thresholds
	maxFailedIPs          int
	maxFailedSubnets      int
	maxFailedPortsPerHost int
	maxFailedDestinations int
	maxTrackedUsers       int
}

type abuseUserState struct {
	mu       sync.Mutex
	lastSeen time.Time
	client   abuseWindow
	tcp      abuseWindow
	udp      abuseWindow
}

type abuseGuard struct {
	settings     abuseGuardSettings
	mu           sync.RWMutex
	users        map[string]*abuseUserState
	nextGC       atomic.Int64
	nextEviction time.Time
}

// UDPFlowGuard bounds target fan-out over the current window of a UDP association.
type UDPFlowGuard struct {
	mu       sync.Mutex
	settings abuseGuardSettings
	lastSeen time.Time
	window   abuseWindow
}

type abuseWindow struct {
	blocked           AbuseDecision
	connections       []time.Time
	destinations      recentTargets
	ipTargets         recentTargets
	subnets           recentTargets
	ports             recentTargets
	portsByHost       map[string]*recentTargets
	highPortUDPSubnet map[string]int
}

type recentTarget struct {
	key  string
	seen time.Time
}

// Keep targets in last-seen order so active targets are refreshed and expired
// targets leave the window without visiting every entry on each UDP packet.
type recentTargets struct {
	entries map[string]*list.Element
	order   list.List
}

func (s *recentTargets) expire(cutoff time.Time) {
	for oldest := s.order.Front(); oldest != nil; oldest = s.order.Front() {
		target := oldest.Value.(*recentTarget)
		if target.seen.After(cutoff) {
			return
		}
		delete(s.entries, target.key)
		s.order.Remove(oldest)
	}
}

func (s *recentTargets) touch(key string, now, cutoff time.Time) int {
	s.expire(cutoff)
	if entry, ok := s.entries[key]; ok {
		entry.Value.(*recentTarget).seen = now
		if entry != s.order.Back() {
			s.order.MoveToBack(entry)
		}
	} else {
		if s.entries == nil {
			s.entries = make(map[string]*list.Element)
		}
		s.entries[key] = s.order.PushBack(&recentTarget{key: key, seen: now})
	}
	return len(s.entries)
}

func isAbuseExempt(network, host, port string) bool {
	if strings.EqualFold(network, "udp") {
		switch port {
		case "53", "123", "3478", "3479", "19302":
			return true
		}
	}
	if host != "" {
		if accesslog.IsDefaultProbeDomain(host) {
			return true
		}
		if matchDomainSuffixMap(speedtestExemptDomains, host) {
			return true
		}
	}
	return false
}

func isHighPortUDP(network, port string) bool {
	if !strings.EqualFold(network, "udp") || port == "" {
		return false
	}
	if port == "8000" {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 49152 && n <= 65535
}

func subnetKeyForAddr(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 16).Masked().String()
	}
	if addr.Is6() {
		return netip.PrefixFrom(addr, 48).Masked().String()
	}
	return ""
}

func newAbuseGuard(config *conf.AbuseGuardConfig) *abuseGuard {
	if config == nil || !config.Enable {
		return nil
	}
	if config.LegacyMode {
		return &abuseGuard{
			settings: abuseGuardSettings{
				legacyMode:             true,
				shadowMode:             config.ShadowMode,
				window:                 durationOrDefault(config.WindowSeconds, defaultAbuseWindow),
				block:                  durationOrDefault(config.BlockSeconds, defaultAbuseBlock),
				maxClientConnections:   thresholdOrDefault(config.MaxClientConnections, defaultMaxClientConnections),
				maxOutboundConnections: thresholdOrDefault(config.MaxOutboundConnections, defaultMaxOutboundConnections),
				tcp: abuseTargetLimits{
					destinations: thresholdOrDefault(config.MaxDistinctDestinations, defaultMaxDistinctDestinations),
					ipTargets:    thresholdOrDefault(config.MaxDistinctIPTargets, defaultMaxDistinctIPTargets),
					ports:        thresholdOrDefault(config.MaxDistinctPorts, defaultMaxDistinctPorts),
				},
				udp: abuseTargetLimits{
					destinations: thresholdOrDefault(config.MaxUDPDistinctDestinations,
						thresholdOrDefault(config.MaxDistinctDestinations, defaultMaxDistinctDestinations)),
					ipTargets: thresholdOrDefault(config.MaxUDPDistinctIPTargets,
						thresholdOrDefault(config.MaxDistinctIPTargets, defaultMaxDistinctIPTargets)),
					ports: thresholdOrDefault(config.MaxUDPDistinctPorts, 0),
				},
				maxTrackedUsers: intOrDefault(config.MaxTrackedUsers, defaultMaxTrackedUsers),
			},
			users: make(map[string]*abuseUserState),
		}
	}

	// Abuse Guard v2: intentionally supersedes legacy WindowSeconds/BlockSeconds/
	// MaxDistinctIPTargets=32/600s pinned in older node config.json files so
	// upgrading the binary immediately deploys the 1M-sample calibrated thresholds.
	return &abuseGuard{
		settings: abuseGuardSettings{
			legacyMode:             false,
			shadowMode:             config.ShadowMode,
			window:                 durationOrDefault(config.ScanWindowSeconds, defaultAbuseScanWindow),
			block:                  durationOrDefault(config.CooldownSeconds, defaultAbuseBlock),
			maxClientConnections:   thresholdOrDefault(config.MaxClientConnections, defaultMaxClientConnections),
			maxOutboundConnections: thresholdOrDefault(config.OutboundRatePerMinute, defaultOutboundRatePerMinute),
			tcp: abuseTargetLimits{
				destinations: thresholdOrDefault(config.MaxFailedDestinations, defaultMaxFailedDestinations),
				ipTargets:    thresholdOrDefault(config.MaxFailedDistinctIPs, defaultMaxFailedDistinctIPs),
				ports:        thresholdOrDefault(config.MaxFailedPortsPerHost, defaultMaxFailedPortsPerHost),
			},
			udp: abuseTargetLimits{
				destinations: thresholdOrDefault(config.MaxFailedDestinations, defaultMaxFailedDestinations),
				ipTargets:    thresholdOrDefault(config.MaxFailedDistinctIPs, defaultMaxFailedDistinctIPs),
				ports:        thresholdOrDefault(config.MaxFailedPortsPerHost, defaultMaxFailedPortsPerHost),
			},
			maxFailedIPs:          thresholdOrDefault(config.MaxFailedDistinctIPs, defaultMaxFailedDistinctIPs),
			maxFailedSubnets:      thresholdOrDefault(config.MaxFailedDistinctSubnets, defaultMaxFailedSubnets),
			maxFailedPortsPerHost: thresholdOrDefault(config.MaxFailedPortsPerHost, defaultMaxFailedPortsPerHost),
			maxFailedDestinations: thresholdOrDefault(config.MaxFailedDestinations, defaultMaxFailedDestinations),
			maxTrackedUsers:       intOrDefault(config.MaxTrackedUsers, defaultMaxTrackedUsers),
		},
		users: make(map[string]*abuseUserState),
	}
}

func durationOrDefault(seconds int, fallback time.Duration) time.Duration {
	const maxSeconds = int64(1<<63-1) / int64(4*time.Second)
	if seconds <= 0 || int64(seconds) > maxSeconds {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

func intOrDefault(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

func thresholdOrDefault(value, fallback int) int {
	if value == 0 {
		return fallback
	}
	return max(value, -1)
}

func (g *abuseGuard) applyShadow(d AbuseDecision) AbuseDecision {
	if d.Reject && g.settings.shadowMode {
		d.Reject = false
		d.Shadow = true
	}
	return d
}

func (g *abuseGuard) checkClientConnection(user string, now time.Time) AbuseDecision {
	state := g.lockState(user, now)
	if state == nil {
		return AbuseDecision{Reject: true, Reason: "tracker_capacity"}
	}
	defer state.mu.Unlock()

	now = state.touch(now)
	if decision := state.client.prepare(now); decision.Reject {
		return g.applyShadow(decision)
	}
	if count, exceeded := state.client.countConnection(now, g.settings.window, g.settings.maxClientConnections); exceeded {
		return g.applyShadow(state.client.block(now, g.settings.block, "client_connection_rate", count))
	}
	return AbuseDecision{}
}

func (l *Limiter) NewUDPFlowGuard() *UDPFlowGuard {
	if l == nil || l.abuse == nil {
		return nil
	}
	return &UDPFlowGuard{settings: l.abuse.settings}
}

func (g *UDPFlowGuard) Check(destination string) AbuseDecision {
	return g.check(destination, time.Now())
}

func (g *UDPFlowGuard) check(destination string, now time.Time) AbuseDecision {
	if g == nil {
		return AbuseDecision{}
	}
	host, port, _ := parseAbuseTarget(destination, true)
	if isAbuseExempt("udp", host, port) {
		return AbuseDecision{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	if now.Before(g.lastSeen) {
		now = g.lastSeen
	}
	g.lastSeen = now
	if decision := g.window.prepare(now); decision.Reject {
		if g.settings.shadowMode {
			decision.Reject = false
			decision.Shadow = true
		}
		return decision
	}
	limits := g.settings.udp
	if !g.settings.legacyMode {
		limits.ports = 0
	}
	d := g.window.checkTarget(destination, "udp", now, g.settings, limits, "udp_flow_")
	if d.Reject && g.settings.shadowMode {
		d.Reject = false
		d.Shadow = true
	}
	return d
}

func (g *UDPFlowGuard) DistinctTargets() uint16 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.window.destinations.expire(time.Now().Add(-g.settings.window))
	return uint16(min(len(g.window.destinations.entries), 65535))
}

func (g *abuseGuard) checkOutbound(user, destination string, now time.Time, network ...string) AbuseDecision {
	netName := "tcp"
	if len(network) > 0 && strings.EqualFold(network[0], "udp") {
		netName = "udp"
	}
	return g.checkOutboundActivity(user, destination, now, netName == "udp", true)
}

func (g *abuseGuard) checkOutboundActivity(user, destination string, now time.Time, udp, newConnection bool) AbuseDecision {
	netName := "tcp"
	if udp {
		netName = "udp"
	}
	host, port, _ := parseAbuseTarget(destination, true)
	if isAbuseExempt(netName, host, port) {
		return AbuseDecision{}
	}

	state := g.lockState(user, now)
	if state == nil {
		return AbuseDecision{Reject: true, Reason: "tracker_capacity"}
	}
	defer state.mu.Unlock()

	now = state.touch(now)
	if decision := state.client.activeBlock(now); decision.Reject {
		return g.applyShadow(decision)
	}
	window, limits := &state.tcp, g.settings.tcp
	if udp {
		window, limits = &state.udp, g.settings.udp
	}
	if decision := window.prepare(now); decision.Reject {
		return g.applyShadow(decision)
	}
	if newConnection {
		if count, exceeded := window.countConnection(now, g.settings.window, g.settings.maxOutboundConnections); exceeded {
			return g.applyShadow(window.block(now, g.settings.block, "outbound_connection_rate", count))
		}
	}
	// In v2, scan rules run post-close on zero-reply short-lived (<3s) connections only.
	if !g.settings.legacyMode {
		return AbuseDecision{}
	}
	return g.applyShadow(window.checkTarget(destination, netName, now, g.settings, limits, ""))
}

func (g *abuseGuard) recordOutboundResult(user, network, destination, resolvedIP string, downloadBytes uint64, duration time.Duration, rejectReason string, now time.Time) AbuseDecision {
	if g.settings.legacyMode || downloadBytes > 0 || duration >= defaultFailedDurationLimit || IsSilentDropReason(rejectReason) {
		return AbuseDecision{}
	}
	host, port, hostIsIP := parseAbuseTarget(destination, true)
	if isAbuseExempt(network, host, port) {
		return AbuseDecision{}
	}
	state := g.lockState(user, now)
	if state == nil {
		return AbuseDecision{}
	}
	defer state.mu.Unlock()

	now = state.touch(now)
	window := &state.tcp
	if strings.EqualFold(network, "udp") {
		window = &state.udp
	}
	if decision := window.prepare(now); decision.Reject {
		return g.applyShadow(decision)
	}

	cutoff := now.Add(-g.settings.window)
	if host != "" && g.settings.maxFailedDestinations > 0 {
		if count := window.destinations.touch(host, now, cutoff); count > g.settings.maxFailedDestinations {
			return g.applyShadow(window.block(now, g.settings.block, "distinct_destination_scan", count))
		}
	}

	var addr netip.Addr
	var hasIP bool
	if hostIsIP {
		if a, err := netip.ParseAddr(host); err == nil {
			addr, hasIP = a.Unmap(), true
		}
	} else if resolvedIP != "" {
		if a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(resolvedIP), "[]")); err == nil {
			addr, hasIP = a.Unmap(), true
		}
	}
	if hasIP && g.settings.maxFailedIPs > 0 {
		subnet := subnetKeyForAddr(addr)
		ipStr := addr.String()
		countIP := true
		if isHighPortUDP(network, port) && subnet != "" {
			if _, already := window.ipTargets.entries[ipStr]; !already {
				if window.highPortUDPSubnet == nil {
					window.highPortUDPSubnet = make(map[string]int)
				}
				if window.highPortUDPSubnet[subnet] >= maxHighPortUDPFoldPerSubnet {
					countIP = false
				} else {
					window.highPortUDPSubnet[subnet]++
				}
			}
		}
		if countIP {
			ipCount := window.ipTargets.touch(ipStr, now, cutoff)
			subnetCount := 0
			if subnet != "" {
				subnetCount = window.subnets.touch(subnet, now, cutoff)
			}
			minSubnets := g.settings.maxFailedSubnets
			if minSubnets <= 0 {
				minSubnets = 1
			}
			if ipCount >= g.settings.maxFailedIPs && subnetCount >= minSubnets {
				return g.applyShadow(window.block(now, g.settings.block, "distinct_ip_scan", ipCount))
			}
		}
	}

	if port != "" && host != "" && g.settings.maxFailedPortsPerHost > 0 {
		if window.portsByHost == nil {
			window.portsByHost = make(map[string]*recentTargets)
		}
		pt := window.portsByHost[host]
		if pt == nil {
			if len(window.portsByHost) >= maxTrackedPortHostsPerWindow {
				for k := range window.portsByHost {
					delete(window.portsByHost, k)
					break
				}
			}
			pt = &recentTargets{}
			window.portsByHost[host] = pt
		}
		if count := pt.touch(port, now, cutoff); count >= g.settings.maxFailedPortsPerHost {
			return g.applyShadow(window.block(now, g.settings.block, "distinct_port_scan", count))
		}
	}
	return AbuseDecision{}
}

func (w *abuseWindow) activeBlock(now time.Time) AbuseDecision {
	if now.Before(w.blocked.BlockedUntil) {
		return w.blocked
	}
	return AbuseDecision{}
}

func (w *abuseWindow) prepare(now time.Time) AbuseDecision {
	if decision := w.activeBlock(now); decision.Reject {
		return decision
	}
	if w.blocked.Reject {
		*w = abuseWindow{}
	}
	return AbuseDecision{}
}

func (w *abuseWindow) block(now time.Time, duration time.Duration, reason string, count int) AbuseDecision {
	w.blocked = AbuseDecision{Reject: true, Reason: reason, BlockedUntil: now.Add(duration), Count: count}
	return w.blocked
}

func (w *abuseWindow) countConnection(now time.Time, window time.Duration, limit int) (count int, exceeded bool) {
	if limit <= 0 {
		return 0, false
	}
	cutoff := now.Add(-window)
	expired := 0
	for expired < len(w.connections) && !w.connections[expired].After(cutoff) {
		expired++
	}
	w.connections = append(w.connections[expired:], now)
	return len(w.connections), len(w.connections) > limit
}

func (w *abuseWindow) checkTarget(destination, network string, now time.Time, settings abuseGuardSettings, limits abuseTargetLimits, prefix string) AbuseDecision {
	if limits.destinations <= 0 && limits.ipTargets <= 0 && limits.ports <= 0 {
		return AbuseDecision{}
	}
	host, port, isIP := parseAbuseTarget(destination, limits.ports > 0 || strings.EqualFold(network, "udp"))
	cutoff := now.Add(-settings.window)
	destinationReason, ipReason, portReason := "distinct_destination_scan", "distinct_ip_scan", "distinct_port_scan"
	if prefix == "udp_flow_" {
		destinationReason, ipReason, portReason = "udp_flow_destination_scan", "udp_flow_ip_scan", "udp_flow_port_scan"
	}
	if host != "" && limits.destinations > 0 {
		if count := w.destinations.touch(host, now, cutoff); count > limits.destinations {
			return w.block(now, settings.block, destinationReason, count)
		}
	}
	if isIP && limits.ipTargets > 0 {
		countIP := true
		if isHighPortUDP(network, port) {
			if addr, err := netip.ParseAddr(host); err == nil {
				subnet := subnetKeyForAddr(addr)
				if subnet != "" {
					if _, already := w.ipTargets.entries[host]; !already {
						if w.highPortUDPSubnet == nil {
							w.highPortUDPSubnet = make(map[string]int)
						}
						if w.highPortUDPSubnet[subnet] >= maxHighPortUDPFoldPerSubnet {
							countIP = false
						} else {
							w.highPortUDPSubnet[subnet]++
						}
					}
				}
			}
		}
		if countIP {
			if count := w.ipTargets.touch(host, now, cutoff); count > limits.ipTargets {
				return w.block(now, settings.block, ipReason, count)
			}
		}
	}
	if port != "" && limits.ports > 0 {
		if count := w.ports.touch(port, now, cutoff); count > limits.ports {
			return w.block(now, settings.block, portReason, count)
		}
	}
	return AbuseDecision{}
}

func (state *abuseUserState) touch(now time.Time) time.Time {
	if now.Before(state.lastSeen) {
		return state.lastSeen
	}
	state.lastSeen = now
	return now
}

func (g *abuseGuard) isBlocked(user string, now time.Time) AbuseDecision {
	state := g.lockExistingState(user)
	if state == nil {
		return AbuseDecision{}
	}
	defer state.mu.Unlock()
	return state.client.activeBlock(now)
}

func (g *abuseGuard) lockExistingState(user string) *abuseUserState {
	g.mu.RLock()
	state := g.users[user]
	if state != nil {
		state.mu.Lock()
	}
	g.mu.RUnlock()
	return state
}

func (g *abuseGuard) lockState(user string, now time.Time) *abuseUserState {
	if now.UnixNano() >= g.nextGC.Load() {
		g.cleanup(now)
	}
	if state := g.lockExistingState(user); state != nil {
		return state
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if state := g.users[user]; state != nil {
		state.mu.Lock()
		return state
	}
	if len(g.users) >= g.settings.maxTrackedUsers {
		if !now.Before(g.nextEviction) {
			g.cleanupLocked(now)
		}
		if len(g.users) >= g.settings.maxTrackedUsers {
			return nil
		}
	}
	state := &abuseUserState{lastSeen: now}
	state.mu.Lock()
	g.users[user] = state
	expires := now.Add(g.settings.window)
	if g.nextEviction.IsZero() || expires.Before(g.nextEviction) {
		g.nextEviction = expires
	}
	return state
}

func (g *abuseGuard) removeUser(user string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if state := g.users[user]; state != nil {
		state.mu.Lock()
		delete(g.users, user)
		state.mu.Unlock()
	}
}

func (g *abuseGuard) cleanup(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.UnixNano() < g.nextGC.Load() {
		return
	}
	g.cleanupLocked(now)
}

func (g *abuseGuard) cleanupLocked(now time.Time) {
	g.nextGC.Store(now.Add(g.settings.window).UnixNano())
	g.nextEviction = time.Time{}

	for user, state := range g.users {
		state.mu.Lock()
		expires := state.lastSeen.Add(g.settings.window)
		for _, deadline := range [...]time.Time{
			state.client.blocked.BlockedUntil,
			state.tcp.blocked.BlockedUntil,
			state.udp.blocked.BlockedUntil,
		} {
			if deadline.After(expires) {
				expires = deadline
			}
		}
		if !now.Before(expires) {
			delete(g.users, user)
		} else if g.nextEviction.IsZero() || expires.Before(g.nextEviction) {
			g.nextEviction = expires
		}
		state.mu.Unlock()
	}
}

func splitDestination(destination string) (host, port string) {
	host, port, _ = parseAbuseTarget(destination, true)
	return host, port
}

func parseAbuseTarget(destination string, needPort bool) (host, port string, isIP bool) {
	destination = strings.TrimSpace(destination)
	if destination == "" {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(destination)
	if err != nil {
		host = destination
		port = ""
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() {
			host = addr.WithZone("").Unmap().String()
		}
		isIP = true
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	if !needPort {
		return host, "", isIP
	}
	number, err := strconv.ParseUint(strings.TrimSpace(port), 10, 16)
	if err == nil {
		port = strconv.FormatUint(number, 10)
	} else {
		port = ""
	}
	return host, port, isIP
}
