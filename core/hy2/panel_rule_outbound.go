package hy2

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	"go.uber.org/zap"
)

var errPanelRuleRejected = errors.New("destination rejected by panel rule")
var errSafetyRuleRejected = errors.New("destination rejected by node safety rule")
var errOutboundDialFailed = errors.New("outbound dial failed")

func safetyRuleRejection(reason, target string) error {
	return fmt.Errorf("%w: %w", errSafetyRuleRejected, &limiter.DestinationSafetyError{Reason: reason, Target: target})
}

type panelRuleOutbound struct {
	tag      string
	outbound server.Outbound
	logger   *zap.Logger
}

func (o *panelRuleOutbound) TCP(info *server.RequestInfo, reqAddr string) (net.Conn, error) {
	if err := o.check("tcp", reqAddr); err != nil {
		return nil, err
	}
	conn, err := o.outbound.TCP(info, reqAddr)
	if err != nil {
		if policyRejectionReason(err) != "" {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", errOutboundDialFailed, err)
	}
	return conn, nil
}

// CheckUDP also checks the configured Hysteria ACL when a session changes target.
func (o *panelRuleOutbound) CheckUDP(info *server.RequestInfo, reqAddr string) error {
	if err := o.check("udp", reqAddr); err != nil {
		return err
	}
	return o.outbound.CheckUDP(info, reqAddr)
}

func (o *panelRuleOutbound) UDP(info *server.RequestInfo, reqAddr string) (server.UDPConn, error) {
	if err := o.check("udp", reqAddr); err != nil {
		return nil, err
	}
	conn, err := o.outbound.UDP(info, reqAddr)
	if err != nil {
		return nil, err
	}
	limit, err := limiter.GetLimiter(o.tag)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("get limiter for %s: %w", o.tag, err)
	}
	return &panelRuleUDPConn{
		UDPConn: conn,
		check: func(reqAddr string) error {
			return o.CheckUDP(info, reqAddr)
		},
		flow:   limit.NewUDPFlowGuard(),
		tag:    o.tag,
		logger: o.logger,
	}, nil
}

func (o *panelRuleOutbound) check(network, reqAddr string) error {
	l, err := limiter.GetLimiter(o.tag)
	if err != nil {
		return fmt.Errorf("get limiter for %s: %w", o.tag, err)
	}
	destination := destinationHost(reqAddr)
	if reason, reject := limiter.CheckSafetyDestination(network, reqAddr); reject {
		return safetyRuleRejection(reason, reqAddr)
	}
	if l.CheckProxyLoop(reqAddr) {
		return safetyRuleRejection("proxy_loop", reqAddr)
	}
	if port, reject := l.CheckPortTarget(network, reqAddr); reject {
		return &policyRejectError{cause: fmt.Errorf("%w: %s/%d", errPanelRuleRejected, network, port), reason: "panel_port"}
	}
	if l.CheckIPRule(destination) {
		return &policyRejectError{cause: fmt.Errorf("%w: %s", errPanelRuleRejected, destination), reason: "panel_ip"}
	}
	if l.CheckDomainRule(destination) {
		return &policyRejectError{cause: fmt.Errorf("%w: %s", errPanelRuleRejected, destination), reason: "panel_domain"}
	}
	return nil
}

type panelRuleUDPConn struct {
	server.UDPConn
	check  func(reqAddr string) error
	flow   *limiter.UDPFlowGuard
	tag    string
	logger *zap.Logger
}

func (c *panelRuleUDPConn) WriteTo(b []byte, addr string) (int, error) {
	if err := c.check(addr); err != nil {
		return 0, err
	}
	if decision := c.flow.Check(addr); decision.Reject {
		if c.logger != nil {
			if limit, err := limiter.GetLimiter(c.tag); err == nil {
				if shouldLog, suppressed := limit.ShouldLogRejection("unknown:"+c.tag, "abuse_udp_flow:"+decision.Reason); shouldLog {
					c.logger.Warn("abuse guard rejected UDP flow target",
						zap.String("tag", c.tag),
						zap.String("target", addr),
						zap.String("reason", decision.Reason),
						zap.Int("count", decision.Count),
						zap.Int("suppressed", suppressed))
				}
			}
		}
		return 0, fmt.Errorf("%w: %s count=%d", errAbuseGuardRejected, decision.Reason, decision.Count)
	}
	return c.UDPConn.WriteTo(b, addr)
}

// safeResolvedPluggableOutbound sits immediately behind Hysteria2's DNS Resolver
// and rejects any domain whose resolved IPv4 or IPv6 address falls into private,
// loopback, link-local, or cloud-metadata space before any socket is opened.
type safeResolvedPluggableOutbound struct {
	tag      string
	next     outbounds.PluggableOutbound
	resolver func(outbounds.PluggableOutbound) outbounds.PluggableOutbound
}

func (s *safeResolvedPluggableOutbound) checkResolved(network string, reqAddr *outbounds.AddrEx) error {
	if reqAddr == nil {
		return nil
	}
	hostPort := net.JoinHostPort(reqAddr.Host, strconv.Itoa(int(reqAddr.Port)))
	if reason, reject := limiter.CheckSafetyDestination(network, hostPort); reject {
		return safetyRuleRejection(reason, hostPort)
	}
	var panelLimiter *limiter.Limiter
	if s.tag != "" {
		if l, err := limiter.GetLimiter(s.tag); err == nil {
			panelLimiter = l
		}
	}
	if info := reqAddr.ResolveInfo; info != nil {
		v4BadReason, v4Bad := limiter.CheckResolvedIP(info.IPv4)
		v6BadReason, v6Bad := limiter.CheckResolvedIP(info.IPv6)
		if !v4Bad && panelLimiter != nil && panelLimiter.CheckResolvedProxyLoopIP(info.IPv4) {
			v4BadReason, v4Bad = "proxy_loop", true
		}
		if !v6Bad && panelLimiter != nil && panelLimiter.CheckResolvedProxyLoopIP(info.IPv6) {
			v6BadReason, v6Bad = "proxy_loop", true
		}
		v4PanelBad := !v4Bad && panelLimiter != nil && panelLimiter.CheckResolvedIPRule(info.IPv4)
		v6PanelBad := !v6Bad && panelLimiter != nil && panelLimiter.CheckResolvedIPRule(info.IPv6)
		v4Rejected := v4Bad || v4PanelBad
		v6Rejected := v6Bad || v6PanelBad
		hasSafeV4 := len(info.IPv4) > 0 && !v4Rejected
		hasSafeV6 := len(info.IPv6) > 0 && !v6Rejected
		if v4Rejected {
			if !hasSafeV6 {
				target := net.JoinHostPort(info.IPv4.String(), strconv.Itoa(int(reqAddr.Port)))
				if v4Bad {
					return safetyRuleRejection(v4BadReason, target)
				}
				return &policyRejectError{cause: fmt.Errorf("%w: %s", errPanelRuleRejected, target), reason: "panel_ip"}
			}
			info.IPv4 = nil
		}
		if v6Rejected {
			if !hasSafeV4 {
				target := net.JoinHostPort(info.IPv6.String(), strconv.Itoa(int(reqAddr.Port)))
				if v6Bad {
					return safetyRuleRejection(v6BadReason, target)
				}
				return &policyRejectError{cause: fmt.Errorf("%w: %s", errPanelRuleRejected, target), reason: "panel_ip"}
			}
			info.IPv6 = nil
		}
	}
	return nil
}

func (s *safeResolvedPluggableOutbound) TCP(reqAddr *outbounds.AddrEx) (net.Conn, error) {
	if err := s.checkResolved("tcp", reqAddr); err != nil {
		return nil, err
	}
	return s.next.TCP(reqAddr)
}

func (s *safeResolvedPluggableOutbound) UDP(reqAddr *outbounds.AddrEx) (outbounds.UDPConn, error) {
	if err := s.checkResolved("udp", reqAddr); err != nil {
		return nil, err
	}
	conn, err := s.next.UDP(reqAddr)
	if err != nil || s.resolver == nil {
		return conn, err
	}
	return &safeResolvedUDPConn{
		UDPConn: conn,
		// The resolver populates ResolveInfo on the same address passed to WriteTo.
		resolver: s.resolver(&resolveOnlyOutbound{}),
		guard:    s,
	}, nil
}

type resolveOnlyOutbound struct {
	outbounds.PluggableOutbound
}

func (*resolveOnlyOutbound) CheckUDP(*outbounds.AddrEx) error { return nil }

type safeResolvedUDPConn struct {
	outbounds.UDPConn
	resolver outbounds.PluggableOutbound
	guard    *safeResolvedPluggableOutbound
}

func (c *safeResolvedUDPConn) WriteTo(b []byte, addr *outbounds.AddrEx) (int, error) {
	if addr.ResolveInfo == nil {
		if err := c.resolver.CheckUDP(addr); err != nil {
			return 0, err
		}
	}
	if err := c.guard.checkResolved("udp", addr); err != nil {
		return 0, err
	}
	return c.UDPConn.WriteTo(b, addr)
}

func (s *safeResolvedPluggableOutbound) CheckUDP(reqAddr *outbounds.AddrEx) error {
	if err := s.checkResolved("udp", reqAddr); err != nil {
		return err
	}
	return s.next.CheckUDP(reqAddr)
}
