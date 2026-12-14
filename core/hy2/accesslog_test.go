package hy2

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/internal/testaccesslog"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	"go.uber.org/zap"
)

type dummyHyStream struct{ server.HyStream }

func TestNativeHy2AccessUploadAndConnectionLifetime(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	l := limiter.AddLimiter("hy-report", &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	l.NodeID = 3
	defer limiter.DeleteLimiter("hy-report")
	streams := &hy2StreamUsers{}
	logger := &serverLogger{Tag: "hy-report", logger: zap.NewNop(), streamUsers: streams}
	hook := &HookServer{Tag: "hy-report", logger: zap.NewNop(), StreamUsers: streams, EventLogger: logger}
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 12345}
	id1, id2 := newAuthID("u"), newAuthID("u")
	logger.Connect(addr, id1, 0)
	logger.Connect(addr, id2, 0)

	// Simulate traced TCP stream with sniffed domain rewrite and Tx/Rx byte accounting.
	st := &server.StreamStats{AuthID: id1, InitialTime: time.Now().Add(-40 * time.Millisecond)}
	st.ReqAddr.Store("93.184.216.34:443")
	st.HookedReqAddr.Store("example.com:443")
	st.State.Store(server.StreamStateEstablished)
	st.Tx.Store(8192)
	st.Rx.Store(2048)
	stream := &dummyHyStream{}
	hook.TraceStream(stream, st)
	logger.TCPRequest(addr, id1, "example.com:443")
	hook.UntraceStream(stream)

	tcpEvent := testaccesslog.Next(t, events)
	if tcpEvent.UserID != 42 || tcpEvent.NodeID != 3 || tcpEvent.Network != "tcp" ||
		tcpEvent.UserIP != "198.51.100.1" || tcpEvent.Host != "example.com" ||
		tcpEvent.DestIP != "93.184.216.34" || tcpEvent.UploadBytes != 8192 ||
		tcpEvent.DownloadBytes != 2048 || tcpEvent.TrafficTracked != 1 || tcpEvent.CoreType != "hy2" {
		t.Fatalf("wrong hy2 TCP event: %+v", tcpEvent)
	}

	logger.UDPRequest(addr, id2, 1, "[2001:db8::1]:443")
	for i := 0; i < 8; i++ {
		l.GetOnlineDevice()
		if len(l.ActiveDeviceSnapshot()[42]) != 1 {
			t.Fatal("long-lived QUIC client vanished")
		}
	}
	logger.Disconnect(addr, id1, nil)
	if len(l.ActiveDeviceSnapshot()[42]) != 1 {
		t.Fatal("one disconnect removed a second session")
	}
	// NAT rebinding does not change the connection identity; Disconnect flushes live UDP session.
	logger.Disconnect(&net.UDPAddr{IP: addr.IP, Port: 54321}, id2, nil)
	udpEvent := testaccesslog.Next(t, events)
	if udpEvent.Network != "udp" || udpEvent.DestIP != "2001:db8::1" || udpEvent.TrafficTracked != 0 || udpEvent.CoreType != "hy2" {
		t.Fatalf("wrong hy2 UDP event: %+v", udpEvent)
	}
	if len(l.ActiveDeviceSnapshot()) != 0 || len(logger.devices) != 0 {
		t.Fatal("disconnect retained online state")
	}

	logger.Connect(addr, id1, 0)
	defer logger.Disconnect(addr, id1, nil)
	hook.TraceStream(stream, st)
	// Closing an existing stream after user revocation or node limiter teardown still emits its original UID/NodeID.
	l.UserLimitInfo.Delete("hy-report|u")
	limiter.DeleteLimiter("hy-report")
	hook.UntraceStream(stream)
	revokedEvent := testaccesslog.Next(t, events)
	if revokedEvent.UserID != 42 || revokedEvent.NodeID != 3 || revokedEvent.UploadBytes != 8192 || revokedEvent.DownloadBytes != 2048 {
		t.Fatalf("wrong hy2 TCP event after revocation/teardown: %+v", revokedEvent)
	}
}

func TestSessionIdentityPreservesUserAccounting(t *testing.T) {
	limiter.Init()
	limiter.AddLimiter("hy-accounting", &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	defer limiter.DeleteLimiter("hy-accounting")
	hook := &HookServer{Tag: "hy-accounting", logger: zap.NewNop()}
	for i := 0; i < 2; i++ {
		if !hook.LogTraffic(newAuthID("u"), 100, 200) {
			t.Fatal("internal session identity failed accounting")
		}
	}
	v, ok := hook.Counter.Load("hy-accounting")
	if !ok {
		t.Fatal("counter missing")
	}
	c := v.(*counter.TrafficCounter)
	if c.Len() != 1 || c.GetUpCount("u") != 200 || c.GetDownCount("u") != 400 {
		t.Fatal("per-session identities split user accounting")
	}
}

func TestRevokedUserTerminatesAuthenticatedTraffic(t *testing.T) {
	limiter.Init()
	user := panel.UserInfo{Id: 42, Uuid: "revoked"}
	l := limiter.AddLimiter("revocation", &conf.LimitConfig{}, []panel.UserInfo{user}, nil)
	defer limiter.DeleteLimiter("revocation")
	hook := &HookServer{Tag: "revocation", logger: zap.NewNop()}
	session := newAuthID(user.Uuid)
	if !hook.LogTraffic(session, 1, 2) {
		t.Fatal("valid user rejected")
	}
	l.UpdateUser("revocation", nil, []panel.UserInfo{user})
	if hook.LogTraffic(session, 1, 2) {
		t.Fatal("revoked QUIC session was allowed to continue")
	}
}

func TestNativeHy2OutboundDialErrorLoggedWithoutDuplicatingCopyErrors(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	l := limiter.AddLimiter("hy-dial-err", &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	l.NodeID = 9
	defer limiter.DeleteLimiter("hy-dial-err")

	streams := &hy2StreamUsers{}
	logger := &serverLogger{Tag: "hy-dial-err", logger: zap.NewNop(), streamUsers: streams}
	hook := &HookServer{Tag: "hy-dial-err", logger: zap.NewNop(), StreamUsers: streams, EventLogger: logger}
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 23456}
	id := newAuthID("u")
	logger.Connect(addr, id, 0)
	defer logger.Disconnect(addr, id, nil)

	// 1. Outbound TCP dial failure emits action="error", reject_reason="dial_error" once.
	stFail := &server.StreamStats{AuthID: id, InitialTime: time.Now()}
	stFail.ReqAddr.Store("unreachable.example.com:443")
	stFail.State.Store(server.StreamStateConnecting)
	s1 := &dummyHyStream{}
	hook.TraceStream(s1, stFail)
	logger.TCPRequest(addr, id, "unreachable.example.com:443")
	logger.TCPError(addr, id, "unreachable.example.com:443", fmt.Errorf("%w: connection refused", errOutboundDialFailed))
	hook.UntraceStream(s1)

	dialErrEvent := testaccesslog.Next(t, events)
	if dialErrEvent.Action != "error" || dialErrEvent.RejectReason != "dial_error" || dialErrEvent.CoreType != "hy2" {
		t.Fatalf("expected hy2 dial_error event, got %+v", dialErrEvent)
	}

	// 2. Post-establishment stream reset error does NOT emit a spurious dial_error.
	stOK := &server.StreamStats{AuthID: id, InitialTime: time.Now()}
	stOK.ReqAddr.Store("ok.example.com:443")
	stOK.State.Store(server.StreamStateEstablished)
	stOK.Tx.Store(128)
	stOK.Rx.Store(512)
	s2 := &dummyHyStream{}
	hook.TraceStream(s2, stOK)
	logger.TCPRequest(addr, id, "ok.example.com:443")
	logger.TCPError(addr, id, "ok.example.com:443", errors.New("connection reset by peer"))
	hook.UntraceStream(s2)

	okEvent := testaccesslog.Next(t, events)
	if okEvent.Action != "allow" || okEvent.UploadBytes != 128 || okEvent.DownloadBytes != 512 {
		t.Fatalf("expected single allow event after established stream close, got %+v", okEvent)
	}
}

func TestNativeHy2SafetyRejectionsIncludeResolvedIP(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	l := limiter.AddLimiter("hy-safety-detail", &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	l.NodeID = 9
	defer limiter.DeleteLimiter("hy-safety-detail")
	logger := &serverLogger{Tag: "hy-safety-detail", logger: zap.NewNop(), streamUsers: &hy2StreamUsers{}}
	source := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 23456}
	authID := newAuthID("u")
	defer logger.Disconnect(source, authID, nil)
	guard := &safeResolvedPluggableOutbound{}

	for _, network := range []string{"tcp", "udp"} {
		for i, tc := range []struct {
			name string
			host string
			ip   string
		}{
			{name: "resolved_ipv4", host: "rebind.example", ip: "169.254.169.254"},
			{name: "resolved_ipv6", host: "rebind.example", ip: "fc00::1"},
			{name: "metadata_hostname", host: "metadata.google.internal"},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				addr := &outbounds.AddrEx{Host: tc.host, Port: 443}
				if tc.ip != "" {
					addr.ResolveInfo = &outbounds.ResolveInfo{}
					ip := net.ParseIP(tc.ip)
					if ip.To4() != nil {
						addr.ResolveInfo.IPv4 = ip
					} else {
						addr.ResolveInfo.IPv6 = ip
					}
				}
				err := guard.checkResolved(network, addr)
				if !errors.Is(err, errSafetyRuleRejected) {
					t.Fatalf("expected safety rejection, got %v", err)
				}
				// Preserve the structured address through another outbound wrapper.
				err = fmt.Errorf("wrapped outbound: %w", err)
				target := net.JoinHostPort(tc.host, "443")
				if network == "tcp" {
					logger.TCPError(source, authID, target, err)
				} else {
					logger.UDPRequest(source, authID, uint32(i), target)
					logger.UDPError(source, authID, uint32(i), err)
				}
				event := testaccesslog.Next(t, events)
				if event.Action != "reject" || event.RejectReason != "safety:private_or_special_ip" ||
					event.Host != tc.host || event.DestIP != tc.ip || event.UserID != 42 ||
					event.NodeID != 9 || event.CoreType != "hy2" || event.Network != network {
					t.Fatalf("rejected %s destination lost details: %+v", network, event)
				}
			})
		}
	}
}

func TestNativeHy2OutboundDialErrorCategories(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	l := limiter.AddLimiter("hy-dial-detail", &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	l.NodeID = 9
	defer limiter.DeleteLimiter("hy-dial-detail")
	logger := &serverLogger{Tag: "hy-dial-detail", logger: zap.NewNop(), streamUsers: &hy2StreamUsers{}}
	source := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 23456}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "dns_error", err: &net.DNSError{Name: "missing.example", Err: "no such host", IsNotFound: true}},
		{name: "dial_timeout", err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}},
		{name: "connection_refused", err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}},
		{name: "dial_error", err: errors.New("other dial failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger.TCPError(source, "u", "target.example:443", fmt.Errorf("%w: %w", errOutboundDialFailed, tc.err))
			event := testaccesslog.Next(t, events)
			if event.Action != "error" || event.RejectReason != tc.name || event.Host != "target.example" || event.UserID != 42 || event.CoreType != "hy2" {
				t.Fatalf("dial error lost category: %+v", event)
			}
		})
	}
}
