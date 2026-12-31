package dispatcher

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/internal/testaccesslog"
	"github.com/InazumaV/V2bX/limiter"
	xdispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type testManager struct {
	outbound.Manager
	handler outbound.Handler
}

func (m *testManager) GetDefaultHandler() outbound.Handler { return m.handler }

type testHandler struct {
	outbound.Handler
	during func(*transport.Link)
}

func (*testHandler) Tag() string                                     { return "direct-out" }
func (h *testHandler) Dispatch(_ context.Context, l *transport.Link) { h.during(l) }

func TestXrayRouteUploadsTCPAndUDPAndTracksHalfClose(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	l := limiter.AddLimiter("xray-report", &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	l.NodeID = 3
	defer limiter.DeleteLimiter("xray-report")
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
			Tag:    "xray-report",
			User:   &protocol.MemoryUser{Email: "xray-report|u"},
			Source: net.TCPDestination(net.ParseAddress("198.51.100.1"), 12345),
		})
		orig := net.Destination{Network: network, Address: net.ParseAddress("93.184.216.34"), Port: 443}
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{OriginalTarget: orig}})
		r, w := pipe.New()
		link := &transport.Link{Reader: r, Writer: w}
		h := &testHandler{during: func(link *transport.Link) {
			if len(l.ActiveDeviceSnapshot()[42]) != 1 {
				t.Fatal("route not tracked")
			}
			if _, err := link.Reader.(buf.TimeoutReader).ReadMultiBufferTimeout(time.Millisecond); err != buf.ErrReadTimeout {
				t.Fatalf("timeout handshake read not preserved: %v", err)
			}
			common.Close(link.Writer)
			if len(l.ActiveDeviceSnapshot()[42]) != 1 {
				t.Fatal("half close removed active opposite direction")
			}
			common.Interrupt(link.Reader)
		}}
		d := &DefaultDispatcher{ohm: &testManager{handler: h}}
		d.routedDispatch(ctx, link, net.Destination{Network: network, Address: net.ParseAddress("example.com"), Port: 443}, l, "tls")
		e := testaccesslog.Next(t, events)
		if e.Network != strings.ToLower(network.String()) || e.UserID != 42 || e.NodeID != 3 ||
			e.Host != "example.com" || e.DestIP != "93.184.216.34" ||
			e.SniffProtocol != "tls" || e.OutboundTag != "direct-out" || e.CoreType != "xray" || e.Action != "allow" {
			t.Fatalf("wrong core event: %+v", e)
		}
		if len(l.ActiveDeviceSnapshot()) != 0 {
			t.Fatal("completed route retained device")
		}
	}
}

// Regression test for Linux splice / XTLS Vision zero-copy traffic accounting:
// xray-core's CopyRawConnIfExist asserts `link.Writer.(*dispatcher.SizeStatWriter)`
// directly without unwrapping. Wrapping onlineWriter outside SizeStatWriter caused
// all spliced downlink bytes to go uncounted.
func TestXrayTrackLinkPreservesOutermostSizeStatWriterForSplice(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	l := limiter.AddLimiter("xray-splice", &conf.LimitConfig{}, []panel.UserInfo{{Id: 99, Uuid: "vision-user"}}, nil)
	l.NodeID = 8
	defer limiter.DeleteLimiter("xray-splice")

	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:    "xray-splice",
		User:   &protocol.MemoryUser{Email: "xray-splice|vision-user"},
		Source: net.TCPDestination(net.ParseAddress("198.51.100.9"), 54321),
	})
	dest := net.Destination{Network: net.Network_TCP, Address: net.ParseAddress("video.example.com"), Port: 443}
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{OriginalTarget: dest, Target: dest}})

	const splicedDownBytes = int64(128 * 1024 * 1024) // 128 MiB simulated kernel splice
	const splicedUpBytes = int64(4 * 1024 * 1024)     // 4 MiB simulated uplink

	var d DefaultDispatcher
	d.ActivateUser(session.InboundFromContext(ctx).User)
	inboundLink, outboundLink, lim, cs, err := d.getLink(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.flow.finish()
	ctx = context.WithValue(ctx, xrayConnStatsKey{}, cs)
	d.ohm = &testManager{handler: &testHandler{during: func(link *transport.Link) {
		inStat, okIn := inboundLink.Writer.(*xdispatcher.SizeStatWriter)
		if !okIn {
			t.Fatalf("inboundLink.Writer outermost type = %T, must be *dispatcher.SizeStatWriter for splice", inboundLink.Writer)
		}
		outStat, okOut := link.Writer.(*xdispatcher.SizeStatWriter)
		if !okOut {
			t.Fatalf("outbound link.Writer outermost type = %T, must be *dispatcher.SizeStatWriter for splice", link.Writer)
		}
		inStat.Counter.Add(splicedUpBytes)
		outStat.Counter.Add(splicedDownBytes)
		common.Close(inboundLink.Writer)
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
	}}}

	d.routedDispatch(ctx, outboundLink, dest, lim, "tls")

	e := testaccesslog.Next(t, events)
	if e.UploadBytes != uint64(splicedUpBytes) || e.DownloadBytes != uint64(splicedDownBytes) || e.TrafficTracked != 1 {
		t.Fatalf("accesslog missed spliced bytes: %+v", e)
	}
	v, ok := d.Counter.Load("xray-splice")
	if !ok {
		t.Fatal("missing xray node traffic counter")
	}
	tc := v.(*counter.TrafficCounter)
	if gotUp, gotDown := tc.GetUpCount("xray-splice|vision-user"), tc.GetDownCount("xray-splice|vision-user"); gotUp != splicedUpBytes || gotDown != splicedDownBytes {
		t.Fatalf("user billing missed spliced bytes: up=%d down=%d, want %d/%d", gotUp, gotDown, splicedUpBytes, splicedDownBytes)
	}
}

var _ buf.Reader = (*onlineReader)(nil)
var _ buf.TimeoutReader = (*onlineReader)(nil)

type blockedTestHandler struct{ testHandler }

func (*blockedTestHandler) Tag() string                 { return "block" }
func (*blockedTestHandler) GetOutbound() proxy.Outbound { return nil }

func TestXrayBlockedRouteDoesNotConsumeDeviceOrOutboundLimits(t *testing.T) {
	limiter.Init()
	const tag = "xray-blocked"
	const user = tag + "|u"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{AbuseGuardConfig: &conf.AbuseGuardConfig{
		Enable: true, MaxOutboundConnections: 1,
	}}, []panel.UserInfo{{Id: 42, Uuid: "u", DeviceLimit: 1}}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag: tag, User: &protocol.MemoryUser{Email: user},
		Source: net.TCPDestination(net.ParseAddress("198.51.100.1"), 12345),
	})
	dest := net.TCPDestination(net.ParseAddress("example.test"), 443)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{OriginalTarget: dest, Target: dest}})
	blockedCalls := 0
	h := &blockedTestHandler{testHandler{during: func(link *transport.Link) {
		blockedCalls++
		lease, reject := l.AdmitDevice(user, "198.51.100.2")
		if reject {
			t.Fatal("blackhole route occupied a device slot")
		}
		lease.Close()
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
	}}}
	d := &DefaultDispatcher{ohm: &testManager{handler: h}}
	for range 2 {
		reader, writer := pipe.New()
		d.routedDispatch(ctx, &transport.Link{Reader: reader, Writer: writer}, dest, l, "")
	}
	if blockedCalls != 2 {
		t.Fatalf("blackhole handler ran %d times", blockedCalls)
	}
	if decision := l.CheckOutboundNetwork(user, "tcp", "example.test:443"); decision.Reject {
		t.Fatalf("blackhole route consumed outbound quota: %+v", decision)
	}
}
