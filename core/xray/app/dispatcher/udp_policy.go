package dispatcher

import (
	"context"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// udpPolicyReader checks the packet destination after mux decodes it, before
// the selected handler reads it. Rejecting a packet leaves its association open.
type udpPolicyReader struct {
	buf.Reader
	ctx        context.Context
	limiter    *limiter.Limiter
	fallback   net.Destination
	userEmail  string
	sourceIP   string
	outTag     string
	lastDest   net.Destination
	lastTarget string
}

func (r *udpPolicyReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		packets, err := r.Reader.ReadMultiBuffer()
		if allowed := r.filter(packets); len(allowed) != 0 || err != nil {
			return allowed, err
		}
	}
}

func (r *udpPolicyReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	reader, ok := r.Reader.(buf.TimeoutReader)
	if !ok {
		return nil, buf.ErrNotTimeoutReader
	}
	deadline := time.Now().Add(timeout)
	for {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		packets, err := reader.ReadMultiBufferTimeout(timeout)
		if allowed := r.filter(packets); len(allowed) != 0 || err != nil {
			return allowed, err
		}
		timeout = time.Until(deadline)
		if timeout <= 0 {
			return nil, buf.ErrReadTimeout
		}
	}
}

func (r *udpPolicyReader) Interrupt() { common.Interrupt(r.Reader) }

func (r *udpPolicyReader) Close() error { return common.Close(r.Reader) }

func (r *udpPolicyReader) filter(packets buf.MultiBuffer) buf.MultiBuffer {
	allowed := packets[:0]
	for _, packet := range packets {
		if packet == nil {
			continue
		}
		destination := r.fallback
		if packet.UDP != nil {
			destination = *packet.UDP
		}
		if destination.Network != net.Network_UDP || destination.Address == nil {
			packet.Release()
			continue
		}
		var target string
		if r.lastTarget != "" && destination == r.lastDest {
			target = r.lastTarget
		} else {
			target = formatXrayDestinationTarget(destination)
			r.lastDest = destination
			r.lastTarget = target
		}
		reject := r.rejectionReason(destination, target)
		if reject == "" {
			allowed = append(allowed, packet)
			continue
		}
		packet.Release()
		if logEvent, suppressed := r.limiter.ShouldLogRejection(r.userEmail, reject); logEvent {
			r.limiter.RecordAccessDetail(r.userEmail, r.sourceIP, "udp", target, accesslog.Details{
				Action:       "reject",
				RejectReason: reject,
				CoreType:     "xray",
				OutboundTag:  r.outTag,
			})
			errors.LogInfo(r.ctx, "Rejected UDP packet for user ", r.limiter.UserLabel(r.userEmail),
				" target ", target, ": reason=", reject, " suppressed=", suppressed)
		}
	}
	clear(packets[len(allowed):])
	return allowed
}

func (r *udpPolicyReader) rejectionReason(destination net.Destination, target string) string {
	if _, active := r.limiter.UserLimitInfo.Load(r.userEmail); !active {
		return "inactive_user"
	}
	if reason, reject := limiter.CheckSafetyDestination("udp", target); reject {
		return "safety:" + reason
	}
	if r.limiter.CheckProxyLoop(target) {
		return "safety:proxy_loop"
	}
	if r.limiter.HasPortRules() && r.limiter.CheckPortRule("udp", uint16(destination.Port)) {
		return "panel_port"
	}
	if r.limiter.HasIPRules() && destination.Address != nil && r.limiter.CheckIPRule(destination.Address.String()) {
		return "panel_ip"
	}
	if r.limiter.HasDomainRules() && r.limiter.CheckDomainRule(destination.Address.String()) {
		return "panel_domain"
	}
	if decision := r.limiter.CheckUDPDatagram(r.userEmail, target); decision.Reject {
		return "abuse:" + decision.Reason
	}
	return ""
}
