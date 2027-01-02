package dispatcher

import (
	"context"
	"errors"
	"fmt"
	stdnet "net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/InazumaV/V2bX/common/sockbuf"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

const defaultHappyEyeballsDelay = 300 * time.Millisecond

type directDialKey struct{}

type directDialResult struct {
	mu       sync.Mutex
	outbound *session.Outbound
	limiter  *limiter.Limiter
	ip       string
	action   string
	reason   string
	dialMs   uint16
}

func (r *directDialResult) set(ip, action, reason string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if action == "allow" || r.action != "allow" {
		r.ip, r.action, r.reason = ip, action, reason
	}
}

func (r *directDialResult) setDialMs(ms int64) {
	if r == nil || ms <= 0 {
		return
	}
	if ms > 65535 {
		ms = 65535
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dialMs == 0 || uint16(ms) < r.dialMs {
		r.dialMs = uint16(ms)
	}
}

func (r *directDialResult) details(origIP string) (string, string, string, uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ip, action := origIP, r.action
	if r.ip != "" && (ip == "" || action == "reject") {
		ip = r.ip
	}
	if action == "" {
		action = "unknown"
	}
	return ip, action, r.reason, r.dialMs
}

func classifyDialError(err error) string {
	if err == nil {
		return ""
	}
	var dnsErr *stdnet.DNSError
	if errors.As(err, &dnsErr) {
		return "dns_error"
	}
	var netErr stdnet.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "dial_timeout"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection_refused"
	}
	return "dial_error"
}

type underlyingSystemDialer interface {
	Dial(ctx context.Context, src net.Address, dest net.Destination, socket *internet.SocketConfig) (net.Conn, error)
	DestIpAddress() net.IP
}

type guardedSystemDialer struct {
	base          underlyingSystemDialer
	lookup        func(ctx context.Context, domain string, src net.Address) ([]netip.Addr, error)
	fallbackDelay time.Duration
}

func newGuardedSystemDialer() *guardedSystemDialer {
	return &guardedSystemDialer{
		base:          &internet.DefaultSystemDialer{},
		fallbackDelay: defaultHappyEyeballsDelay,
	}
}

func init() {
	internet.UseAlternativeSystemDialer(newGuardedSystemDialer())
}

func (d *guardedSystemDialer) DestIpAddress() net.IP {
	if d.base != nil {
		return d.base.DestIpAddress()
	}
	return nil
}

func (d *guardedSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, socket *internet.SocketConfig) (net.Conn, error) {
	result, _ := ctx.Value(directDialKey{}).(*directDialResult)
	outbounds := session.OutboundsFromContext(ctx)
	if result == nil || len(outbounds) == 0 || outbounds[len(outbounds)-1] != result.outbound {
		return d.base.Dial(ctx, src, dest, socket)
	}
	if reason, blocked := limiter.CheckSafetyDestination(xrayNetworkName(dest.Network), formatXrayDestinationTarget(dest)); blocked {
		ipStr := ""
		if dest.Address.Family().IsIP() {
			if addr, ok := netip.AddrFromSlice(dest.Address.IP()); ok {
				ipStr = addr.Unmap().String()
			}
		}
		result.set(ipStr, "reject", "safety:"+reason)
		return nil, &limiter.DestinationSafetyError{Reason: reason, Target: formatXrayDestinationTarget(dest)}
	}
	if dest.Address.Family().IsIP() {
		return d.dialSingleIP(ctx, src, dest, socket, result)
	}

	addrs, err := d.resolveDomain(ctx, dest.Address.Domain(), src)
	if err != nil {
		result.set("", "error", "dial_error")
		return nil, err
	}

	safeAddrs, firstUnsafe := filterSafeResolvedAddrs(addrs)
	if len(safeAddrs) == 0 {
		if firstUnsafe.IsValid() {
			ipStr := firstUnsafe.Unmap().String()
			result.set(ipStr, "reject", "safety:private_or_special_ip")
			return nil, &limiter.DestinationSafetyError{Reason: "private_or_special_ip", Target: ipStr}
		}
		result.set("", "error", "dial_error")
		return nil, errors.New("no addresses for direct outbound destination")
	}

	allowedAddrs, firstPanelBlocked := filterAllowedPanelAddrs(result.limiter, safeAddrs)
	if len(allowedAddrs) == 0 {
		ipStr := firstPanelBlocked.Unmap().String()
		result.set(ipStr, "reject", "panel_ip")
		return nil, fmt.Errorf("destination rejected by panel IP rule: %s", ipStr)
	}

	ordered := interleaveAddressFamilies(allowedAddrs)
	if len(ordered) == 1 || dest.Network != net.Network_TCP {
		var firstErr error
		var firstIP string
		for _, addr := range ordered {
			ipDest := dest
			ipDest.Address = net.IPAddress(addr.AsSlice())
			conn, dialErr := d.dialRawIP(ctx, src, ipDest, socket, result.limiter)
			ipStr := addr.String()
			if dialErr == nil {
				result.set(ipStr, "allow", "")
				return conn, nil
			}
			if firstErr == nil {
				firstErr = dialErr
				firstIP = ipStr
			}
		}
		result.set(firstIP, "error", "dial_error")
		return nil, firstErr
	}

	return d.dialHappyEyeballsTCP(ctx, src, dest, ordered, socket, result)
}

func (d *guardedSystemDialer) resolveDomain(ctx context.Context, domain string, src net.Address) ([]netip.Addr, error) {
	if d.lookup != nil {
		return d.lookup(ctx, domain, src)
	}
	if ips, err := internet.LookupForIP(domain, internet.DomainStrategy_USE_IP, src); err == nil && len(ips) > 0 {
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if addr, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, addr.Unmap())
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	} else if err != nil && !strings.Contains(err.Error(), "DNS client not initialized") {
		// Xray internal DNS is configured and explicitly failed (e.g. NXDOMAIN or DNS block rule).
		return nil, err
	}
	return stdnet.DefaultResolver.LookupNetIP(ctx, "ip", domain)
}

func filterSafeResolvedAddrs(addrs []netip.Addr) (safe []netip.Addr, firstUnsafe netip.Addr) {
	safe = make([]netip.Addr, 0, len(addrs))
	for _, raw := range addrs {
		if !raw.IsValid() {
			continue
		}
		addr := raw.Unmap()
		if limiter.IsUnsafeAddr(addr) {
			if !firstUnsafe.IsValid() {
				firstUnsafe = addr
			}
			continue
		}
		duplicate := false
		for _, existing := range safe {
			if existing == addr {
				duplicate = true
				break
			}
		}
		if !duplicate {
			safe = append(safe, addr)
		}
	}
	return safe, firstUnsafe
}

func filterAllowedPanelAddrs(l *limiter.Limiter, addrs []netip.Addr) (allowed []netip.Addr, firstBlocked netip.Addr) {
	if l == nil {
		return addrs, netip.Addr{}
	}
	hasPanel := l.HasIPRules()
	allowed = make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if (hasPanel && l.CheckResolvedIPRule(addr.AsSlice())) || l.CheckResolvedProxyLoopIP(addr.AsSlice()) {
			if !firstBlocked.IsValid() {
				firstBlocked = addr
			}
			continue
		}
		allowed = append(allowed, addr)
	}
	return allowed, firstBlocked
}

// interleaveAddressFamilies alternates IPv6 and IPv4 candidates (RFC 6555)
// while preserving the resolver's preferred leading family.
func interleaveAddressFamilies(addrs []netip.Addr) []netip.Addr {
	if len(addrs) <= 2 {
		return addrs
	}
	leadV6 := addrs[0].Is6()
	var primary, secondary []netip.Addr
	for _, addr := range addrs {
		if addr.Is6() == leadV6 {
			primary = append(primary, addr)
		} else {
			secondary = append(secondary, addr)
		}
	}
	if len(secondary) == 0 {
		return primary
	}
	out := make([]netip.Addr, 0, len(addrs))
	i, j := 0, 0
	for i < len(primary) || j < len(secondary) {
		if i < len(primary) {
			out = append(out, primary[i])
			i++
		}
		if j < len(secondary) {
			out = append(out, secondary[j])
			j++
		}
	}
	return out
}

func (d *guardedSystemDialer) dialHappyEyeballsTCP(
	ctx context.Context,
	src net.Address,
	dest net.Destination,
	addrs []netip.Addr,
	socket *internet.SocketConfig,
	result *directDialResult,
) (net.Conn, error) {
	type attemptResult struct {
		conn net.Conn
		ip   string
		err  error
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	delay := d.fallbackDelay
	if delay <= 0 {
		delay = defaultHappyEyeballsDelay
	}

	resCh := make(chan attemptResult, len(addrs))
	nextIdx := 0
	inFlight := 0

	launchNext := func() {
		addr := addrs[nextIdx]
		nextIdx++
		inFlight++
		ipDest := dest
		ipDest.Address = net.IPAddress(addr.AsSlice())
		ipStr := addr.String()
		go func() {
			conn, err := d.dialRawIP(raceCtx, src, ipDest, socket, result.limiter)
			resCh <- attemptResult{conn: conn, ip: ipStr, err: err}
		}()
	}

	launchNext()
	timer := time.NewTimer(delay)
	defer timer.Stop()

	var firstErr error
	var firstIP string

	for inFlight > 0 || nextIdx < len(addrs) {
		var timerCh <-chan time.Time
		if nextIdx < len(addrs) {
			timerCh = timer.C
		}
		select {
		case res := <-resCh:
			inFlight--
			if res.err == nil {
				cancel()
				if inFlight > 0 {
					go func(remaining int) {
						for i := 0; i < remaining; i++ {
							late := <-resCh
							if late.conn != nil {
								_ = late.conn.Close()
							}
						}
					}(inFlight)
				}
				result.set(res.ip, "allow", "")
				return res.conn, nil
			}
			if firstErr == nil {
				firstErr = res.err
				firstIP = res.ip
			}
			// Fast-fail immediately to the next candidate when current attempt errors out.
			if nextIdx < len(addrs) && inFlight == 0 {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				launchNext()
				if nextIdx < len(addrs) {
					timer.Reset(delay)
				}
			}
		case <-timerCh:
			if nextIdx < len(addrs) {
				launchNext()
				if nextIdx < len(addrs) {
					timer.Reset(delay)
				}
			}
		}
	}

	result.set(firstIP, "error", classifyDialError(firstErr))
	return nil, firstErr
}

func (d *guardedSystemDialer) dialSingleIP(ctx context.Context, src net.Address, dest net.Destination, socket *internet.SocketConfig, result *directDialResult) (net.Conn, error) {
	addr, _ := netip.AddrFromSlice(dest.Address.IP())
	addr = addr.Unmap()
	ipStr := addr.String()
	if limiter.IsUnsafeAddr(addr) {
		result.set(ipStr, "reject", "safety:private_or_special_ip")
		return nil, fmt.Errorf("destination rejected by node safety rule: private_or_special_ip (%s)", ipStr)
	}
	if result.limiter != nil && result.limiter.CheckResolvedProxyLoopIP(addr.AsSlice()) {
		result.set(ipStr, "reject", "safety:proxy_loop")
		return nil, fmt.Errorf("destination rejected by node safety rule: proxy_loop (%s)", ipStr)
	}
	if result.limiter != nil && result.limiter.CheckResolvedIPRule(addr.AsSlice()) {
		result.set(ipStr, "reject", "panel_ip")
		return nil, fmt.Errorf("destination rejected by panel IP rule: %s", ipStr)
	}
	dialStart := time.Now()
	conn, err := d.dialRawIP(ctx, src, dest, socket, result.limiter)
	result.setDialMs(time.Since(dialStart).Milliseconds())
	if err != nil {
		result.set(ipStr, "error", classifyDialError(err))
		return nil, err
	}
	result.set(ipStr, "allow", "")
	return conn, nil
}

func (d *guardedSystemDialer) dialRawIP(ctx context.Context, src net.Address, dest net.Destination, socket *internet.SocketConfig, l *limiter.Limiter) (net.Conn, error) {
	conn, err := d.base.Dial(ctx, src, dest, socket)
	if err != nil {
		return nil, err
	}
	// Preserve outer *net.PacketConnWrapper pointer for xray-core freedom Cone UDP
	// while enforcing post-resolution safety checks on subsequent WriteTo targets.
	if wrapper, ok := conn.(*net.PacketConnWrapper); ok && wrapper.PacketConn != nil {
		sockbuf.TuneUDPConn(wrapper.PacketConn, 1<<20)
		wrapper.PacketConn = &guardedPacketConn{PacketConn: wrapper.PacketConn, limiter: l}
	}
	return conn, nil
}

type guardedPacketConn struct {
	stdnet.PacketConn
	limiter *limiter.Limiter
}

func (g *guardedPacketConn) WriteTo(p []byte, addr stdnet.Addr) (int, error) {
	switch a := addr.(type) {
	case *stdnet.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok && limiter.IsUnsafeAddr(ip) {
			return 0, &limiter.DestinationSafetyError{Reason: "private_or_special_ip", Target: a.String()}
		}
		if g.limiter != nil && g.limiter.CheckResolvedProxyLoopIP(a.IP) {
			return 0, &limiter.DestinationSafetyError{Reason: "proxy_loop", Target: a.String()}
		}
		if g.limiter != nil && g.limiter.CheckResolvedIPRule(a.IP) {
			return 0, fmt.Errorf("destination rejected by panel IP rule: %s", a.String())
		}
	default:
		if addr != nil {
			if reason, reject := limiter.CheckSafetyDestination("udp", addr.String()); reject {
				return 0, &limiter.DestinationSafetyError{Reason: reason, Target: addr.String()}
			}
		}
	}
	return g.PacketConn.WriteTo(p, addr)
}
