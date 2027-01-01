package hy2

import (
	"net"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/internal/testaccesslog"
	"github.com/InazumaV/V2bX/limiter"
	"go.uber.org/zap"
)

func TestNativeHy2UDPErrorWithStatsEmitsBytesTargetsAndAfterRemoval(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	const tag = "hy-udp-stats-test"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{{Id: 77, Uuid: "u77"}}, nil)
	l.NodeID = 15
	l.EntryTag = "gz-bgp-01"
	logger := &serverLogger{Tag: tag, OutboundTag: "direct", logger: zap.NewNop()}
	source := &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 45000}

	logger.UDPRequest(source, "u77", 9001, "1.1.1.1:53")
	logger.recordUDPTarget("u77", 9001, "8.8.8.8:53")
	logger.recordUDPTarget("u77", 9001, "8.8.8.8:53") // dedup

	// Remove limiter before close to verify cached uid/nodeID still emits.
	limiter.DeleteLimiter(tag)
	logger.UDPErrorWithStats(source, "u77", 9001, 1234, 5678, nil)

	ev := testaccesslog.Next(t, events)
	if ev.Network != "udp" || ev.NodeID != 15 || ev.UserID != 77 || ev.CoreType != "hy2" {
		t.Fatalf("unexpected identity fields: %+v", ev)
	}
	if ev.UploadBytes != 1234 || ev.DownloadBytes != 5678 || ev.TrafficTracked != 1 {
		t.Fatalf("unexpected UDP byte stats: up=%d down=%d tracked=%d", ev.UploadBytes, ev.DownloadBytes, ev.TrafficTracked)
	}
	if ev.UDPTargets != 2 || ev.OutboundTag != "direct" || ev.EntryTag != "gz-bgp-01" || ev.CloseReason != "idle_timeout" {
		t.Fatalf("unexpected UDP enrichment: targets=%d out=%q entry=%q close=%q", ev.UDPTargets, ev.OutboundTag, ev.EntryTag, ev.CloseReason)
	}
}

func TestNativeHy2PanelRuleExactRejectReasons(t *testing.T) {
	limiter.Init()
	const tag = "hy-panel-reason"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{{Id: 1, Uuid: "u1"}}, nil)
	defer limiter.DeleteLimiter(tag)
	if err := l.UpdateRule(&panel.Rules{
		Ports:   []panel.PortRule{{Network: "tcp", Start: 2525, End: 2525}},
		IPCIDRs: []string{"93.184.216.0/24"},
		Regexp:  []string{`blocked\.example`},
	}); err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}
	ob := &panelRuleOutbound{tag: tag, logger: zap.NewNop()}
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"93.184.216.34:2525", "panel_port"},
		{"93.184.216.34:443", "panel_ip"},
		{"blocked.example:443", "panel_domain"},
	} {
		err := ob.check("tcp", tc.target)
		if got := detailedPolicyRejectionReason("tcp", tc.target, err); got != tc.want {
			t.Fatalf("target %s: got reason %q (err=%v), want %q", tc.target, got, err, tc.want)
		}
	}
}
