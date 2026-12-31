package sing

import (
	"context"
	"fmt"
	"net"
	"os"

	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type udpPacketPolicy struct {
	ctx      context.Context
	limit    *limiter.Limiter
	user     string
	metadata adapter.InboundContext
	outbound string
	flow     *limiter.UDPFlowGuard
}

func newUDPPacketPolicy(ctx context.Context, limit *limiter.Limiter, user string, metadata adapter.InboundContext, outbound string) *udpPacketPolicy {
	return &udpPacketPolicy{ctx: ctx, limit: limit, user: user, metadata: metadata, outbound: outbound, flow: limit.NewUDPFlowGuard()}
}

func (p *udpPacketPolicy) checkTarget(destination M.Socksaddr, domain, protocol string) string {
	if reason, reject := limiter.CheckSafetyDestination("udp", destination.String()); reject {
		return "safety:" + reason
	}
	if p.limit.CheckPortRule("udp", destination.Port) {
		return "panel_port"
	}
	host := destination.AddrString()
	if p.limit.CheckIPRule(host) {
		return "panel_ip"
	}
	if p.limit.CheckDomainRule(host) {
		return "panel_domain"
	}
	if domain != "" && domain != host {
		if reason, reject := limiter.CheckSafetyDestination("udp", net.JoinHostPort(domain, "443")); reject {
			return "safety:" + reason
		}
		if p.limit.CheckDomainRule(domain) {
			return "panel_domain"
		}
	}
	if protocol != "" && p.limit.CheckProtocolRule(protocol) {
		return "panel_protocol:" + protocol
	}
	return ""
}

func (p *udpPacketPolicy) checkPacket(tracked *onlinePacketConn) func(*buf.Buffer, M.Socksaddr) error {
	return func(buffer *buf.Buffer, destination M.Socksaddr) error {
		// The initial FakeIP address is translated by the router after this
		// hook. Only use the mapped host for that exact address; other
		// addresses are checked as sent by the client.
		target := destination
		if p.metadata.FakeIP && target.IsIP() && target.Addr == p.metadata.OriginDestination.Addr {
			target.Addr = p.metadata.Destination.Addr
			target.Fqdn = p.metadata.Destination.Fqdn
		}
		if !target.IsValid() {
			return p.rejectPacket(tracked, target, "", "", "invalid_destination")
		}

		var sniffed adapter.InboundContext
		p.sniffPacket(buffer.Bytes(), &sniffed)
		domain, protocol := sniffed.Domain, sniffed.Protocol
		if target == p.metadata.Destination {
			if domain == "" {
				domain = p.metadata.Domain
			}
			if protocol == "" {
				protocol = p.metadata.Protocol
			}
		}
		if reason := p.checkTarget(target, domain, protocol); reason != "" {
			return p.rejectPacket(tracked, target, domain, protocol, reason)
		}
		if p.flow != nil {
			address := target.String()
			if decision := p.limit.CheckUDPDatagram(p.user, address); decision.Reject {
				return p.rejectPacket(tracked, target, domain, protocol, "abuse:"+decision.Reason)
			}
			if decision := p.flow.Check(address); decision.Reject {
				return p.rejectPacket(tracked, target, domain, protocol, "abuse:"+decision.Reason)
			}
		}
		tracked.recordTarget(target.AddrString())
		return nil
	}
}

func (p *udpPacketPolicy) sniffPacket(payload []byte, metadata *adapter.InboundContext) {
	// Only run the relevant recognizers. QUIC can expose the requested
	// hostname when the destination itself is an IP.
	if len(payload) == 0 {
		return
	}
	if len(payload) >= 1200 && payload[0]&0xc0 == 0xc0 &&
		(p.limit.HasDomainRules() || p.limit.HasProtocolRule(C.ProtocolQUIC)) {
		_ = sniff.QUICClientHello(p.ctx, metadata, payload)
	}
	if metadata.Protocol != "" || !p.limit.HasProtocolRules() {
		return
	}
	for _, candidate := range udpProtocolSniffers {
		if p.limit.HasProtocolRule(candidate.protocol) {
			if err := candidate.sniff(p.ctx, metadata, payload); err == nil && metadata.Protocol != "" {
				return
			}
		}
	}
}

var udpProtocolSniffers = []struct {
	protocol string
	sniff    sniff.PacketSniffer
}{
	{C.ProtocolDNS, sniff.DomainNameQuery},
	{C.ProtocolSTUN, sniff.STUNMessage},
	{C.ProtocolBitTorrent, sniff.UDPTracker},
	{C.ProtocolBitTorrent, sniffUTPSyn},
	{C.ProtocolDTLS, sniff.DTLSRecord},
	{C.ProtocolNTP, sniff.NTP},
}

func sniffUTPSyn(ctx context.Context, metadata *adapter.InboundContext, payload []byte) error {
	// The version nibble alone is weak evidence on arbitrary traffic. A SYN
	// has a specific packet type, zero ACK and no application payload.
	if len(payload) != 20 || payload[0] != 0x41 || payload[1] != 0 || payload[18] != 0 || payload[19] != 0 {
		return os.ErrInvalid
	}
	return sniff.UTP(ctx, metadata, payload)
}

func (p *udpPacketPolicy) rejectPacket(tracked *onlinePacketConn, destination M.Socksaddr, domain, protocol, reason string) error {
	metadata := p.metadata
	metadata.Destination = destination
	metadata.Domain = domain
	metadata.Protocol = protocol
	metadata.FakeIP = false
	metadata.OriginDestination = M.Socksaddr{}
	metadata.RouteOriginalDestination = M.Socksaddr{}
	recordRejectedDestination(p.limit, p.user, metadata, "udp", reason, p.outbound)
	p.logReject(destination, reason)
	_ = tracked.Close()
	return fmt.Errorf("UDP packet rejected: %s", reason)
}

func (p *udpPacketPolicy) logReject(destination M.Socksaddr, reason string) {
	if shouldLog, suppressed := p.limit.ShouldLogRejection(p.user, reason); shouldLog {
		log.Error(fmt.Sprintf("UDP policy rejected user %s target %s: reason=%s suppressed=%d",
			p.limit.UserLabel(p.user), destination, reason, suppressed))
	}
}
