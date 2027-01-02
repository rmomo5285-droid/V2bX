package hy2

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/common/sockbuf"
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
	tag                 string
	outbound            server.Outbound
	logger              *zap.Logger
	authenticatedPolicy bool
	hasACL              bool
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
	limit, err := limiter.GetLimiter(o.tag)
	if err != nil {
		return nil, fmt.Errorf("get limiter for %s: %w", o.tag, err)
	}
	if err := o.checkWithLimiter(limit, "udp", reqAddr); err != nil {
		return nil, err
	}
	conn, err := o.outbound.UDP(info, reqAddr)
	if err != nil {
		return nil, err
	}
	checkACL := !o.authenticatedPolicy || o.hasACL
	return &panelRuleUDPConn{
		UDPConn:             conn,
		limit:               limit,
		authenticatedPolicy: o.authenticatedPolicy,
		checkOutboundACL:    checkACL,
		checkPanel: func(target string) error {
			return o.check("udp", target)
		},
		checkACL: func(target string) error {
			return o.outbound.CheckUDP(info, target)
		},
		flow:            limit.NewUDPFlowGuard(),
		tag:             o.tag,
		logger:          o.logger,
		lastCheckedAddr: reqAddr,
		lastRuleVer:     limit.RuleVersion(),
		lastACLAddr:     reqAddr,
	}, nil
}

func (o *panelRuleOutbound) check(network, reqAddr string) error {
	l, err := limiter.GetLimiter(o.tag)
	if err != nil {
		return fmt.Errorf("get limiter for %s: %w", o.tag, err)
	}
	return o.checkWithLimiter(l, network, reqAddr)
}

func (o *panelRuleOutbound) checkWithLimiter(l *limiter.Limiter, network, reqAddr string) error {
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
	limit               *limiter.Limiter
	authenticatedPolicy bool
	checkOutboundACL    bool
	checkPanel          func(reqAddr string) error
	checkACL            func(reqAddr string) error
	flow                *limiter.UDPFlowGuard
	tag                 string
	logger              *zap.Logger
	lastCheckedAddr     string
	lastRuleVer         uint64
	lastACLAddr         string
	lastFlowAddr        string
	lastFlowSec         int64
}

func (c *panelRuleUDPConn) WriteTo(b []byte, addr string) (int, error) {
	if !c.authenticatedPolicy {
		ruleVer := c.limit.RuleVersion()
		if addr != c.lastCheckedAddr || ruleVer != c.lastRuleVer {
			if err := c.checkPanel(addr); err != nil {
				return 0, err
			}
			c.lastCheckedAddr = addr
			c.lastRuleVer = ruleVer
		}
	}
	if c.checkOutboundACL && addr != c.lastACLAddr {
		if err := c.checkACL(addr); err != nil {
			return 0, err
		}
		c.lastACLAddr = addr
	}
	if c.flow != nil {
		nowSec := time.Now().Unix()
		if addr != c.lastFlowAddr || nowSec != c.lastFlowSec {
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
			c.lastFlowAddr = addr
			c.lastFlowSec = nowSec
		}
	}
	return c.UDPConn.WriteTo(b, addr)
}

// safeResolvedPluggableOutbound sits immediately behind Hysteria2's DNS Resolver
// and rejects any domain whose resolved IPv4 or IPv6 address falls into private,
// loopback, link-local, or cloud-metadata space before any socket is opened.
type safeResolvedPluggableOutbound struct {
	tag           string
	next          outbounds.PluggableOutbound
	resolver      func(outbounds.PluggableOutbound) outbounds.PluggableOutbound
	cachedLimiter atomic.Pointer[limiter.Limiter]
}

func (s *safeResolvedPluggableOutbound) panelLimiter() *limiter.Limiter {
	if s.tag == "" {
		return nil
	}
	if cached := s.cachedLimiter.Load(); cached != nil && !cached.IsClosed() {
		return cached
	}
	l, err := limiter.GetLimiter(s.tag)
	if err != nil {
		return nil
	}
	s.cachedLimiter.Store(l)
	return l
}

func (s *safeResolvedPluggableOutbound) checkResolved(network string, reqAddr *outbounds.AddrEx) error {
	if reqAddr == nil {
		return nil
	}
	hostPort := net.JoinHostPort(reqAddr.Host, strconv.Itoa(int(reqAddr.Port)))
	if reason, reject := limiter.CheckSafetyDestination(network, hostPort); reject {
		return safetyRuleRejection(reason, hostPort)
	}
	panelLimiter := s.panelLimiter()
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
	if err != nil {
		return nil, err
	}
	sockbuf.TuneUDPConn(conn, 1<<20)
	if s.resolver == nil {
		return conn, nil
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
