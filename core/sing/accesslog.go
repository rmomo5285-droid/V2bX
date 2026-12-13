package sing

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const maxTrackedUDPSessionTargets = 256

type singOutboundResult struct {
	mu  sync.Mutex
	ip  netip.Addr
	err error
}

func (r *singOutboundResult) ReportOutboundResult(ip netip.Addr, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ip.IsValid() {
		r.ip = ip.Unmap()
	}
	if err != nil {
		r.err = err
	}
}

func (r *singOutboundResult) details(originalIP string) (string, string, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var rejected *limiter.DestinationSafetyError
	if errors.As(r.err, &rejected) {
		host := rejected.Target
		if ip, _, err := net.SplitHostPort(host); err == nil {
			host = ip
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			originalIP = addr.Unmap().String()
		}
		return originalIP, "reject", "safety:" + rejected.Reason
	}
	if r.err != nil {
		return originalIP, "error", "dial_error"
	}
	if originalIP == "" && r.ip.IsValid() {
		originalIP = r.ip.String()
	}
	return originalIP, "allow", ""
}

type onlineConn struct {
	N.ExtendedConn
	*singOutboundResult
	*flowLifetime
}

func (c *onlineConn) Close() error {
	return c.flowLifetime.close(c.ExtendedConn.Close)
}

// Preserve the protocol writer's headroom and buffer metadata through tracking.
func (c *onlineConn) Upstream() any { return c.ExtendedConn }

type onlinePacketConn struct {
	N.PacketConn
	*singOutboundResult
	*flowLifetime
	targetsMu sync.Mutex
	targets   map[string]struct{}
}

func (c *onlinePacketConn) Upstream() any { return c.PacketConn }

func (c *onlinePacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	destination, err = c.PacketConn.ReadPacket(buffer)
	if err == nil && destination.IsValid() {
		c.recordTarget(destination.AddrString())
	}
	return destination, err
}

func (c *onlinePacketConn) recordTarget(host string) {
	if host == "" {
		return
	}
	c.targetsMu.Lock()
	defer c.targetsMu.Unlock()
	if c.targets == nil {
		c.targets = make(map[string]struct{}, 4)
	}
	if len(c.targets) < maxTrackedUDPSessionTargets {
		c.targets[host] = struct{}{}
	}
}

func (c *onlinePacketConn) distinctTargets() uint16 {
	c.targetsMu.Lock()
	defer c.targetsMu.Unlock()
	n := len(c.targets)
	if n == 0 {
		return 1
	}
	return uint16(n)
}

func (c *onlinePacketConn) Close() error {
	return c.flowLifetime.close(c.PacketConn.Close)
}

type flowLifetime struct {
	mu      sync.Mutex
	closed  bool
	cancel  context.CancelFunc
	done    chan struct{}
	finish  func()
	untrack func()
}

// BeginForwarding lets the connection manager defer accounting until both
// copy directions have returned, even when the inbound socket closes sooner.
func (f *flowLifetime) BeginForwarding(ctx context.Context) (context.Context, func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ctx, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	f.cancel = cancel
	return ctx, func() {
		cancel()
		f.complete()
	}
}

func (f *flowLifetime) close(closeConn func() error) error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	cancel := f.cancel
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	err := closeConn()
	if cancel == nil {
		f.complete()
	}
	return err
}

func (f *flowLifetime) complete() {
	f.finish()
	if f.untrack != nil {
		f.untrack()
	}
	close(f.done)
}

func trackConnection(conn net.Conn, l *limiter.Limiter, storage *counter.TrafficStorage, m adapter.InboundContext, outboundTag string, hook *HookServer) net.Conn {
	user := format.UserTag(m.Inbound, m.User)
	source := m.Source.Addr.String()
	target, origIP := extractSingTarget(m)
	protocol := m.Protocol
	start := time.Now()
	var connUp, connDown atomic.Int64
	result := new(singOutboundResult)
	device := l.AcquireDevice(user, source)
	flow := &flowLifetime{done: make(chan struct{}), finish: func() {
		device.Close()
		ip, action, reason := result.details(origIP)
		l.RecordAccessDetail(user, source, "tcp", target, accesslog.Details{
			StartTime: start, OrigDestIP: ip, Action: action, RejectReason: reason,
			SniffProtocol: protocol, OutboundTag: outboundTag, CoreType: "sing",
			UploadBytes: uint64(max(0, connUp.Load())), DownloadBytes: uint64(max(0, connDown.Load())), TrafficTracked: true,
		})
	}}

	tracked := &onlineConn{
		ExtendedConn:       bufio.NewExtendedConn(conn),
		singOutboundResult: result,
		flowLifetime:       flow,
	}
	hook.trackFlow(user, tracked, flow)
	return counter.NewConnCounterWithConnStats(tracked, storage, &connUp, &connDown)
}

func trackPacketConnection(conn N.PacketConn, l *limiter.Limiter, storage *counter.TrafficStorage, m adapter.InboundContext, outboundTag string, hook *HookServer) N.PacketConn {
	user := format.UserTag(m.Inbound, m.User)
	source := m.Source.Addr.String()
	target, origIP := extractSingTarget(m)
	protocol := m.Protocol
	start := time.Now()
	var connUp, connDown atomic.Int64
	result := new(singOutboundResult)

	initialTargets := make(map[string]struct{}, 4)
	if h := m.Destination.AddrString(); h != "" {
		initialTargets[h] = struct{}{}
	}
	flow := &flowLifetime{done: make(chan struct{})}
	device := l.AcquireDevice(user, source)
	tracked := &onlinePacketConn{
		PacketConn:         conn,
		singOutboundResult: result,
		flowLifetime:       flow,
		targets:            initialTargets,
	}
	flow.finish = func() {
		device.Close()
		ip, action, reason := result.details(origIP)
		l.RecordAccessDetail(user, source, "udp", target, accesslog.Details{
			StartTime:      start,
			OrigDestIP:     ip,
			Action:         action,
			RejectReason:   reason,
			SniffProtocol:  protocol,
			OutboundTag:    outboundTag,
			CoreType:       "sing",
			UploadBytes:    uint64(max(0, connUp.Load())),
			DownloadBytes:  uint64(max(0, connDown.Load())),
			TrafficTracked: true,
			UDPTargets:     tracked.distinctTargets(),
		})
	}
	hook.trackFlow(user, tracked, flow)
	return counter.NewPacketConnCounterWithConnStats(tracked, storage, &connUp, &connDown)
}

func recordRejectedDestination(l *limiter.Limiter, user string, m adapter.InboundContext, network, reason, outboundTag string) {
	target, origIP := extractSingTarget(m)
	l.RecordAccessDetail(user, m.Source.Addr.String(), network, target, accesslog.Details{
		OrigDestIP:     origIP,
		Action:         "reject",
		RejectReason:   reason,
		SniffProtocol:  m.Protocol,
		OutboundTag:    outboundTag,
		CoreType:       "sing",
		TrafficTracked: true,
	})
}

func extractSingTarget(m adapter.InboundContext) (target, origIP string) {
	target = m.Destination.String()
	if m.Domain != "" && !m.Destination.IsFqdn() {
		if !m.FakeIP && m.Destination.Addr.IsValid() {
			origIP = m.Destination.Addr.Unmap().String()
		}
		target = net.JoinHostPort(m.Domain, strconv.Itoa(int(m.Destination.Port)))
	} else if !m.FakeIP {
		if m.RouteOriginalDestination.Addr.IsValid() {
			origIP = m.RouteOriginalDestination.Addr.Unmap().String()
		} else if m.OriginDestination.Addr.IsValid() {
			origIP = m.OriginDestination.Addr.Unmap().String()
		}
	}
	return target, origIP
}
