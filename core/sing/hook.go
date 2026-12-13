package sing

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/common/rate"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.ConnectionTracker = (*HookServer)(nil)

type HookServer struct {
	flowsMu sync.Mutex
	flows   map[string]map[io.Closer]*flowLifetime
	users   *UserMap
	counter sync.Map //map[string]*counter.TrafficCounter
}

func (h *HookServer) ModeList() []string {
	return nil
}

func (h *HookServer) trackFlow(user string, conn io.Closer, flow *flowLifetime) {
	h.flowsMu.Lock()
	defer h.flowsMu.Unlock()
	if h.flows == nil {
		h.flows = make(map[string]map[io.Closer]*flowLifetime)
	}
	if h.flows[user] == nil {
		h.flows[user] = make(map[io.Closer]*flowLifetime)
	}
	flow.untrack = func() {
		h.flowsMu.Lock()
		defer h.flowsMu.Unlock()
		delete(h.flows[user], conn)
		if len(h.flows[user]) == 0 {
			delete(h.flows, user)
		}
	}
	h.flows[user][conn] = flow
}

func (h *HookServer) trackedNodeUsers(tag string) []string {
	h.flowsMu.Lock()
	defer h.flowsMu.Unlock()
	var users []string
	for user := range h.flows {
		if strings.HasPrefix(user, format.UserTag(tag, "")) {
			users = append(users, user)
		}
	}
	return users
}

func (h *HookServer) closeUserFlows(user string) {
	h.flowsMu.Lock()
	connections := h.flows[user]
	delete(h.flows, user)
	h.flowsMu.Unlock()
	for conn := range connections {
		_ = conn.Close()
	}
	for _, flow := range connections {
		<-flow.done
	}
}

type rejectedConn struct{ net.Conn }
type rejectedPacketConn struct{ N.PacketConn }

func (rejectedConn) RouteRejected()       {}
func (rejectedPacketConn) RouteRejected() {}

func outboundInfo(ob adapter.Outbound) (tag string, isBlock bool) {
	if ob == nil {
		return "", false
	}
	return ob.Tag(), ob.Type() == C.TypeBlock
}

func (h *HookServer) RoutedConnection(_ context.Context, conn net.Conn, m adapter.InboundContext, _ adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	l, err := limiter.GetLimiter(m.Inbound)
	if err != nil {
		log.Warn("get limiter for ", m.Inbound, " error: ", err)
		_ = conn.Close()
		return rejectedConn{conn}
	}
	taguuid := format.UserTag(m.Inbound, m.User)
	if h.users != nil {
		h.users.mapLock.RLock()
		defer h.users.mapLock.RUnlock()
		if _, active := h.users.uidMap[taguuid]; !active {
			_ = conn.Close()
			return rejectedConn{conn}
		}
	}
	ip := m.Source.Addr.String()
	outTag, isBlock := outboundInfo(matchOutbound)
	if b, r := l.CheckLimit(taguuid, ip, true, true); r {
		recordRejectedDestination(l, taguuid, m, "tcp", "device_limit", outTag)
		conn.Close()
		if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "connection_or_device_limit"); shouldLog {
			log.Error(fmt.Sprintf(
				"Rejected user %s source %s: reason=connection_or_device_limit suppressed=%d",
				m.User, ip, suppressed))
		}
		return rejectedConn{conn}
	} else if b != nil {
		conn = rate.NewConnRateLimiter(conn, b)
	}
	if l != nil {
		destStr := m.Destination.AddrString()
		if m.Domain != "" && !m.Destination.IsFqdn() {
			destStr = m.Domain
		}
		destination := m.Destination.String()
		protocol := m.Protocol
		if isBlock {
			recordRejectedDestination(l, taguuid, m, "tcp", "route_block", outTag)
			conn.Close()
			return rejectedConn{conn}
		}
		if reason, reject := limiter.CheckSafetyDestination("tcp", destination); reject {
			recordRejectedDestination(l, taguuid, m, "tcp", "safety:"+reason, outTag)
			if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "safety:"+reason); shouldLog {
				log.Error(fmt.Sprintf(
					"Node safety rule rejected user %s target %s: reason=%s suppressed=%d",
					m.User,
					destination,
					reason,
					suppressed))
			}
			conn.Close()
			return rejectedConn{conn}
		}
		if m.Domain != "" {
			if reason, reject := limiter.CheckSafetyDestination("tcp", net.JoinHostPort(m.Domain, "443")); reject {
				recordRejectedDestination(l, taguuid, m, "tcp", "safety:"+reason, outTag)
				conn.Close()
				return rejectedConn{conn}
			}
		}
		if l.CheckDomainRule(destStr) {
			recordRejectedDestination(l, taguuid, m, "tcp", "panel_domain", outTag)
			if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "panel_domain"); shouldLog {
				log.Error(fmt.Sprintf(
					"Panel rule rejected user %s target %s: reason=panel_domain suppressed=%d",
					m.User,
					destStr,
					suppressed))
			}
			conn.Close()
			return rejectedConn{conn}
		}
		if len(protocol) != 0 {
			if l.CheckProtocolRule(protocol) {
				recordRejectedDestination(l, taguuid, m, "tcp", "panel_protocol:"+protocol, outTag)
				if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "panel_protocol:"+protocol); shouldLog {
					log.Error(fmt.Sprintf(
						"Panel protocol rule rejected user %s target %s: reason=panel_protocol suppressed=%d",
						m.User,
						protocol,
						suppressed))
				}
				conn.Close()
				return rejectedConn{conn}
			}
		}
		if decision := l.CheckOutbound(taguuid, m.Destination.String()); decision.Reject {
			recordRejectedDestination(l, taguuid, m, "tcp", "abuse:"+decision.Reason, outTag)
			if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "abuse:"+decision.Reason); shouldLog {
				log.Error(fmt.Sprintf(
					"Abuse guard rejected user %s target %s: reason=%s count=%d blocked_until=%s suppressed=%d",
					m.User,
					m.Destination.String(),
					decision.Reason,
					decision.Count,
					decision.BlockedUntil.UTC().Format(time.RFC3339),
					suppressed))
			}
			conn.Close()
			return rejectedConn{conn}
		}
	}
	t := counter.LoadOrCreate(&h.counter, m.Inbound)
	return trackConnection(conn, l, t.GetCounter(m.User), m, outTag, h)
}

func (h *HookServer) RoutedPacketConnection(_ context.Context, conn N.PacketConn, m adapter.InboundContext, _ adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	l, err := limiter.GetLimiter(m.Inbound)
	if err != nil {
		log.Warn("get limiter for ", m.Inbound, " error: ", err)
		_ = conn.Close()
		return rejectedPacketConn{conn}
	}
	ip := m.Source.Addr.String()
	taguuid := format.UserTag(m.Inbound, m.User)
	if h.users != nil {
		h.users.mapLock.RLock()
		defer h.users.mapLock.RUnlock()
		if _, active := h.users.uidMap[taguuid]; !active {
			_ = conn.Close()
			return rejectedPacketConn{conn}
		}
	}
	outTag, isBlock := outboundInfo(matchOutbound)
	if b, r := l.CheckLimit(taguuid, ip, false, false); r {
		recordRejectedDestination(l, taguuid, m, "udp", "device_limit", outTag)
		conn.Close()
		if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "connection_or_device_limit"); shouldLog {
			log.Error(fmt.Sprintf(
				"Rejected user %s source %s: reason=connection_or_device_limit suppressed=%d",
				m.User, ip, suppressed))
		}
		return rejectedPacketConn{conn}
	} else if b != nil {
		//conn = rate.NewPacketConnCounter(conn, b)
	}
	if l != nil {
		destStr := m.Destination.AddrString()
		if m.Domain != "" && !m.Destination.IsFqdn() {
			destStr = m.Domain
		}
		destination := m.Destination.String()
		protocol := m.Protocol
		if isBlock {
			recordRejectedDestination(l, taguuid, m, "udp", "route_block", outTag)
			conn.Close()
			return rejectedPacketConn{conn}
		}
		if reason, reject := limiter.CheckSafetyDestination("udp", destination); reject {
			recordRejectedDestination(l, taguuid, m, "udp", "safety:"+reason, outTag)
			if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "safety:"+reason); shouldLog {
				log.Error(fmt.Sprintf(
					"Node safety rule rejected user %s target %s: reason=%s suppressed=%d",
					m.User,
					destination,
					reason,
					suppressed))
			}
			conn.Close()
			return rejectedPacketConn{conn}
		}
		if m.Domain != "" {
			if reason, reject := limiter.CheckSafetyDestination("udp", net.JoinHostPort(m.Domain, "443")); reject {
				recordRejectedDestination(l, taguuid, m, "udp", "safety:"+reason, outTag)
				conn.Close()
				return rejectedPacketConn{conn}
			}
		}
		if l.CheckDomainRule(destStr) {
			recordRejectedDestination(l, taguuid, m, "udp", "panel_domain", outTag)
			if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "panel_domain"); shouldLog {
				log.Error(fmt.Sprintf(
					"Panel rule rejected user %s target %s: reason=panel_domain suppressed=%d",
					m.User,
					destStr,
					suppressed))
			}
			conn.Close()
			return rejectedPacketConn{conn}
		}
		if len(protocol) != 0 {
			if l.CheckProtocolRule(protocol) {
				recordRejectedDestination(l, taguuid, m, "udp", "panel_protocol:"+protocol, outTag)
				if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "panel_protocol:"+protocol); shouldLog {
					log.Error(fmt.Sprintf(
						"Panel protocol rule rejected user %s target %s: reason=panel_protocol suppressed=%d",
						m.User,
						protocol,
						suppressed))
				}
				conn.Close()
				return rejectedPacketConn{conn}
			}
		}
		if decision := l.CheckOutbound(taguuid, m.Destination.String()); decision.Reject {
			recordRejectedDestination(l, taguuid, m, "udp", "abuse:"+decision.Reason, outTag)
			if shouldLog, suppressed := l.ShouldLogRejection(taguuid, "abuse:"+decision.Reason); shouldLog {
				log.Error(fmt.Sprintf(
					"Abuse guard rejected user %s target %s: reason=%s count=%d blocked_until=%s suppressed=%d",
					m.User,
					m.Destination.String(),
					decision.Reason,
					decision.Count,
					decision.BlockedUntil.UTC().Format(time.RFC3339),
					suppressed))
			}
			conn.Close()
			return rejectedPacketConn{conn}
		}
	}
	t := counter.LoadOrCreate(&h.counter, m.Inbound)
	return trackPacketConnection(conn, l, t.GetCounter(m.User), m, outTag, h)
}
