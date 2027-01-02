package limiter

import (
	"strconv"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
)

func TestAbuseGuardBlocksDistinctIPScan(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:                  true,
		LegacyMode:              true,
		WindowSeconds:           10,
		MaxClientConnections:    100,
		MaxOutboundConnections:  100,
		MaxDistinctDestinations: 100,
		MaxDistinctIPTargets:    2,
		MaxDistinctPorts:        100,
		BlockSeconds:            60,
		MaxTrackedUsers:         10,
	})
	now := time.Unix(1000, 0)
	user := "node|uuid"

	if decision := guard.checkOutbound(user, "192.0.2.1:22", now); decision.Reject {
		t.Fatalf("first target rejected: %#v", decision)
	}
	if decision := guard.checkOutbound(user, "192.0.2.2:22", now); decision.Reject {
		t.Fatalf("second target rejected: %#v", decision)
	}
	decision := guard.checkOutbound(user, "192.0.2.3:22", now)
	if !decision.Reject || decision.Reason != "distinct_ip_scan" {
		t.Fatalf("third IP decision = %#v", decision)
	}
	if decision := guard.checkOutbound(user, "example.com:443", now.Add(time.Second)); !decision.Reject {
		t.Fatal("blocked user was allowed before the block expired")
	}
}

func TestAbuseGuardResetsAfterBlock(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:                  true,
		LegacyMode:              true,
		WindowSeconds:           1,
		MaxClientConnections:    1,
		MaxOutboundConnections:  100,
		MaxDistinctDestinations: 100,
		MaxDistinctIPTargets:    100,
		MaxDistinctPorts:        100,
		BlockSeconds:            2,
		MaxTrackedUsers:         10,
	})
	now := time.Unix(2000, 0)
	user := "node|uuid"
	if decision := guard.checkClientConnection(user, now); decision.Reject {
		t.Fatalf("first connection rejected: %#v", decision)
	}
	if decision := guard.checkClientConnection(user, now); !decision.Reject {
		t.Fatal("connection burst was not blocked")
	}
	if decision := guard.checkClientConnection(user, now.Add(3*time.Second)); decision.Reject {
		t.Fatalf("connection remained blocked after expiry: %#v", decision)
	}
}

func TestAbuseGuardRejectsNewStateAtCapacity(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:          true,
		MaxTrackedUsers: 1,
	})
	now := time.Unix(3000, 0)
	if decision := guard.checkClientConnection("first", now); decision.Reject {
		t.Fatalf("first user rejected: %#v", decision)
	}
	decision := guard.checkClientConnection("second", now)
	if !decision.Reject || decision.Reason != "tracker_capacity" {
		t.Fatalf("capacity decision = %#v", decision)
	}
}

func TestUDPFlowGuardBlocksSameSessionTargetFanout(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:                  true,
		LegacyMode:              true,
		MaxDistinctDestinations: 10,
		MaxDistinctIPTargets:    2,
		MaxDistinctPorts:        2,
	})
	flow := (&Limiter{abuse: guard}).NewUDPFlowGuard()
	if decision := flow.Check("192.0.2.1:5355"); decision.Reject {
		t.Fatalf("first target rejected: %+v", decision)
	}
	if decision := flow.Check("192.0.2.2:5355"); decision.Reject {
		t.Fatalf("second target rejected: %+v", decision)
	}
	decision := flow.Check("192.0.2.3:5355")
	if !decision.Reject || decision.Reason != "udp_flow_ip_scan" {
		t.Fatalf("third IP decision = %+v, want udp_flow_ip_scan", decision)
	}
	if decision := flow.Check("192.0.2.1:5356"); !decision.Reject {
		t.Fatal("blocked UDP flow became usable again")
	}
}

func TestSplitDestination(t *testing.T) {
	tests := []struct {
		input string
		host  string
		port  string
	}{
		{"Example.COM:443", "example.com", "443"},
		{"[2001:db8::1]:53", "2001:db8::1", "53"},
		{"192.0.2.1", "192.0.2.1", ""},
		{"[2001:0DB8:0:0::1]:0053", "2001:db8::1", "53"},
		{"[::ffff:192.0.2.1]:53", "192.0.2.1", "53"},
		{"Example.COM.:00443", "example.com", "443"},
	}
	for _, test := range tests {
		host, port := splitDestination(test.input)
		if host != test.host || port != test.port {
			t.Fatalf("splitDestination(%q) = %q, %q; want %q, %q", test.input, host, port, test.host, test.port)
		}
	}
}

func TestAbuseGuardSeparatesTCPAndUDP(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:                  true,
		LegacyMode:              true,
		MaxOutboundConnections:  3,
		MaxDistinctPorts:        1,
		MaxUDPDistinctIPTargets: 2,
	})
	now := time.Unix(1000, 0)
	const user = "node|uuid"
	if decision := guard.checkOutbound(user, "example.test:443", now); decision.Reject {
		t.Fatalf("first TCP destination rejected: %+v", decision)
	}
	if decision := guard.checkOutbound(user, "example.test:8443", now); decision.Reason != "distinct_port_scan" {
		t.Fatalf("TCP port decision = %+v", decision)
	}
	if decision := guard.isBlocked(user, now); decision.Reject {
		t.Fatalf("TCP cooldown incorrectly blocked the authenticated session: %+v", decision)
	}
	if decision := guard.checkOutbound(user, "192.0.2.1:50001", now, "udp"); decision.Reject {
		t.Fatalf("TCP cooldown incorrectly blocked UDP: %+v", decision)
	}
	for port := 50001; port <= 50020; port++ {
		target := "192.0.2.1:" + strconv.Itoa(port)
		if decision := guard.checkOutboundActivity(user, target, now, true, false); decision.Reject {
			t.Fatalf("UDP datagram to %s rejected: %+v", target, decision)
		}
	}
	guard.checkOutboundActivity(user, "192.0.2.2:50001", now, true, false)
	if decision := guard.checkOutboundActivity(user, "192.0.2.3:50001", now, true, false); decision.Reason != "distinct_ip_scan" {
		t.Fatalf("UDP destination check = %+v", decision)
	}

	const independent = "node|other-uuid"
	for i := 1; i <= 3; i++ {
		target := "192.0.2." + strconv.Itoa(i) + ":50001"
		guard.checkOutboundActivity(independent, target, now, true, false)
	}
	if decision := guard.checkOutbound(independent, "example.test:443", now); decision.Reject {
		t.Fatalf("UDP cooldown incorrectly blocked TCP: %+v", decision)
	}
}

func TestAbuseGuardUsesRollingTargetAndConnectionWindows(t *testing.T) {
	const target = "example.test:443"
	start := time.Unix(1000, 0)
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:                  true,
		LegacyMode:              true,
		WindowSeconds:           10,
		MaxOutboundConnections:  2,
		MaxDistinctDestinations: 2,
	})
	for _, offset := range []time.Duration{0, 9 * time.Second, 10 * time.Second} {
		if decision := guard.checkOutbound("connections", target, start.Add(offset)); decision.Reject {
			t.Fatalf("expected an accepted connection at %s, got %+v", offset, decision)
		}
	}
	if decision := guard.checkOutbound("connections", target, start.Add(11*time.Second)); decision.Reason != "outbound_connection_rate" {
		t.Fatalf("connection window dropped recent activity: %+v", decision)
	}
	for i, offset := range []time.Duration{0, 9 * time.Second, 10 * time.Second} {
		destination := "asset" + strconv.Itoa(i) + ".example.test:443"
		if decision := guard.checkOutboundActivity("targets", destination, start.Add(offset), true, false); decision.Reject {
			t.Fatalf("expected an accepted target at %s, got %+v", offset, decision)
		}
	}
	if decision := guard.checkOutboundActivity("targets", "new.example.test:443", start.Add(11*time.Second), true, false); decision.Reason != "distinct_destination_scan" {
		t.Fatalf("destination window dropped recent targets: %+v", decision)
	}
}

func TestUDPFlowGuardRecoversAfterCooldown(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{Enable: true, LegacyMode: true, WindowSeconds: 2, BlockSeconds: 3, MaxUDPDistinctIPTargets: 1})
	flow := (&Limiter{abuse: guard}).NewUDPFlowGuard()
	start := time.Unix(1000, 0)
	flow.check("192.0.2.1:50001", start)
	if decision := flow.check("192.0.2.2:50002", start.Add(2*time.Second)); decision.Reject {
		t.Fatalf("retained an expired target: %+v", decision)
	}
	blocked := flow.check("192.0.2.3:50003", start.Add(3*time.Second))
	if blocked.Reason != "udp_flow_ip_scan" || !blocked.BlockedUntil.Equal(start.Add(6*time.Second)) {
		t.Fatalf("block = %+v", blocked)
	}
	if decision := flow.check("192.0.2.2:50002", start.Add(5*time.Second)); decision != blocked {
		t.Fatalf("cooldown changed after a rejected packet: %+v", decision)
	}
	if decision := flow.check("192.0.2.2:50002", start.Add(6*time.Second)); decision.Reject {
		t.Fatalf("flow failed to recover after cooldown: %+v", decision)
	}
}

func TestAbuseGuardCapacityReclaimsIdleEntriesAndRetainsCooldowns(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable: true, LegacyMode: true, MaxTrackedUsers: 1, MaxClientConnections: 1, WindowSeconds: 2, BlockSeconds: 6,
	})
	start := time.Unix(1000, 0)
	guard.checkClientConnection("old", start)
	if decision := guard.checkClientConnection("current", start.Add(2*time.Second)); decision.Reject {
		t.Fatalf("idle entry retained at capacity: %+v", decision)
	}
	if decision := guard.checkClientConnection("current", start.Add(2*time.Second)); decision.Reason != "client_connection_rate" {
		t.Fatalf("expected a client cooldown: %+v", decision)
	}
	if decision := guard.checkClientConnection("new", start.Add(4*time.Second)); decision.Reason != "tracker_capacity" {
		t.Fatalf("active cooldown was dropped: %+v", decision)
	}
	if decision := guard.checkClientConnection("new", start.Add(8*time.Second)); decision.Reject {
		t.Fatalf("expired cooldown retained at capacity: %+v", decision)
	}
}

func TestUpdateUserKeepsAbuseStateAndDeviceLeases(t *testing.T) {
	Init()
	user := panel.UserInfo{Id: 42, Uuid: "credential", SpeedLimit: 5, DeviceLimit: 2}
	const tag = "metadata"
	const key = "metadata|credential"
	l := AddLimiter(tag, &conf.LimitConfig{DeviceLimitGrace: -1, AbuseGuardConfig: &conf.AbuseGuardConfig{Enable: true, LegacyMode: true, MaxDistinctPorts: 1}}, []panel.UserInfo{user}, nil)
	t.Cleanup(func() { DeleteLimiter(tag) })
	l.CheckOutbound(key, "example.test:443")
	before := l.CheckOutbound(key, "example.test:8443")
	if !before.Reject {
		t.Fatal("expected a TCP cooldown")
	}
	lease := l.AcquireDevice(key, "192.0.2.5")
	t.Cleanup(lease.Close)
	updated := user
	updated.SpeedLimit = 8
	l.UpdateUser(tag, []panel.UserInfo{updated}, []panel.UserInfo{user})
	if after := l.CheckOutbound(key, "example.test:443"); after != before {
		t.Fatalf("metadata update lost TCP cooldown: before=%+v after=%+v", before, after)
	}
	if len(l.ActiveDeviceSnapshot()[user.Id]) != 1 {
		t.Fatal("metadata update lost an active device")
	}
	bucket, reject := l.CheckLimit(key, "192.0.2.5", true, false)
	if reject || bucket == nil || bucket.Rate() != 1_000_000 {
		t.Fatalf("speed update = (%v, %v)", bucket, reject)
	}
	if label := l.UserLabel(key); label != "uid=42" {
		t.Fatalf("user label = %q", label)
	}
}

func TestAbuseGuardReclaimsAtCapacityBetweenScheduledCleanups(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{Enable: true, LegacyMode: true, MaxTrackedUsers: 1, WindowSeconds: 4})
	start := time.Unix(1000, 0)
	guard.checkClientConnection("old", start)
	guard.checkClientConnection("old", start.Add(time.Second))
	// Scheduled cleanup at t+4 sees the t+1 use, which expires at t+5.
	guard.checkClientConnection("waiting", start.Add(4*time.Second))
	if decision := guard.checkClientConnection("waiting", start.Add(5*time.Second)); decision.Reject {
		t.Fatalf("eligible idle entry retained until next scheduled cleanup: %+v", decision)
	}
}

func TestAbuseGuardPreservesRefreshedStateAcrossCleanup(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{Enable: true, MaxClientConnections: 1})
	start := time.Unix(1000, 0)
	guard.checkClientConnection("user", start)
	combination := guard.lockExistingState("user")
	if combination == nil {
		t.Fatal("missing state before refresh")
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		guard.cleanup(start.Add(12 * time.Second))
	}()
	combination.touch(start.Add(11 * time.Second))
	combination.mu.Unlock()
	<-finished
	refreshed := guard.lockExistingState("user")
	if refreshed == nil {
		t.Fatal("cleanup removed a refreshed user")
	}
	defer refreshed.mu.Unlock()
	if refreshed != combination {
		t.Fatal("cleanup replaced a refreshed state")
	}
}

func TestAbuseGuardDoesNotRecreateRemovedUser(t *testing.T) {
	Init()
	const tag = "removed-user"
	user := panel.UserInfo{Id: 42, Uuid: "gone"}
	l := AddLimiter(tag, &conf.LimitConfig{AbuseGuardConfig: &conf.AbuseGuardConfig{Enable: true, MaxTrackedUsers: 1}}, []panel.UserInfo{user}, nil)
	t.Cleanup(func() { DeleteLimiter(tag) })
	l.CheckOutbound("removed-user|gone", "example.test:443")
	l.UpdateUser(tag, nil, []panel.UserInfo{user})

	if decision := l.CheckUDPDatagram("removed-user|gone", "example.test:443"); decision.Reason != "inactive_user" {
		t.Fatalf("removed user's stale packet reached the tracker: %+v", decision)
	}
	l.UpdateUser(tag, []panel.UserInfo{{Id: 43, Uuid: "new"}}, nil)
	if decision := l.CheckOutbound("removed-user|new", "example.test:443"); decision.Reject {
		t.Fatalf("removed user retained tracker capacity: %+v", decision)
	}
}

func TestAbuseGuardV2SupersedesLegacyThresholdsAndExemptsNoise(t *testing.T) {
	// Legacy 32/600s values in old config.json must NOT lock v2 into 10-minute cooldowns.
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:               true,
		WindowSeconds:        10,
		BlockSeconds:         600,
		MaxDistinctIPTargets: 32,
	})
	if guard.settings.legacyMode || guard.settings.shadowMode {
		t.Fatalf("unexpected mode defaults: %+v", guard.settings)
	}
	if guard.settings.block != 60*time.Second || guard.settings.window != 60*time.Second {
		t.Fatalf("expected 60s/60s v2 defaults, got window=%v block=%v", guard.settings.window, guard.settings.block)
	}

	now := time.Unix(5000, 0)
	const user = "n|u"

	// Exempt UDP ports (DNS 53, NTP 123, STUN 3478/3479, WebRTC 19302) & probes never penalize.
	for _, target := range []string{"1.1.1.1:53", "129.6.15.28:123", "198.51.100.1:3478", "198.51.100.2:3479", "142.250.1.1:19302", "www.gstatic.com:443", "speed.cloudflare.com:443"} {
		if d := guard.recordOutboundResult(user, "udp", target, "", 0, 50*time.Millisecond, "", now); d.Reject {
			t.Fatalf("exempt target %s triggered abuse: %+v", target, d)
		}
	}

	// Normal traffic with downloadBytes > 0 or duration >= 3s never counts toward scan.
	for i := 1; i <= 40; i++ {
		target := "10." + strconv.Itoa(i) + ".0.1:443"
		if d := guard.recordOutboundResult(user, "tcp", target, "", 128, 100*time.Millisecond, "", now); d.Reject {
			t.Fatalf("successful response triggered scan: %+v", d)
		}
		if d := guard.recordOutboundResult(user, "tcp", target, "", 0, 4*time.Second, "", now); d.Reject {
			t.Fatalf("long-lived session triggered scan: %+v", d)
		}
		if d := guard.recordOutboundResult(user, "tcp", target, "", 0, 100*time.Millisecond, "safety:proxy_loop", now); d.Reject {
			t.Fatalf("silent drop triggered scan: %+v", d)
		}
	}

	// True zero-reply short-lived scan across distinct /16 subnets triggers at 28 IPs & >=16 subnets.
	for i := 1; i <= 27; i++ {
		target := strconv.Itoa(i) + ".1.1.1:443"
		if d := guard.recordOutboundResult(user, "tcp", target, "", 0, 100*time.Millisecond, "", now); d.Reject {
			t.Fatalf("premature IP scan reject at %d: %+v", i, d)
		}
	}
	dec := guard.recordOutboundResult(user, "tcp", "28.1.1.1:443", "", 0, 100*time.Millisecond, "", now)
	if !dec.Reject || dec.Reason != "distinct_ip_scan" {
		t.Fatalf("expected distinct_ip_scan at 28th failed IP across 28 /16s, got %+v", dec)
	}
}

func TestAbuseGuardV2PerHostPortScanAndShadowMode(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:     true,
		ShadowMode: true,
	})
	now := time.Unix(6000, 0)
	const user = "n|shadow"
	for port := 1; port <= 9; port++ {
		d := guard.recordOutboundResult(user, "tcp", "93.184.216.34:"+strconv.Itoa(port), "", 0, 100*time.Millisecond, "", now)
		if d.Reject || d.Shadow {
			t.Fatalf("premature port scan at port %d: %+v", port, d)
		}
	}
	d := guard.recordOutboundResult(user, "tcp", "93.184.216.34:10", "", 0, 100*time.Millisecond, "", now)
	if d.Reject || !d.Shadow || d.Reason != "distinct_port_scan" {
		t.Fatalf("expected shadow distinct_port_scan at 10th port on same host, got %+v", d)
	}
	// Pre-dial check must also stay shadow (non-blocking).
	if pre := guard.checkOutbound(user, "example.com:443", now); pre.Reject || !pre.Shadow {
		t.Fatalf("expected shadow cooldown on pre-dial, got %+v", pre)
	}
}

func TestAbuseGuardV2HighPortUDPFolding(t *testing.T) {
	guard := newAbuseGuard(&conf.AbuseGuardConfig{
		Enable:                   true,
		MaxFailedDistinctIPs:     4,
		MaxFailedDistinctSubnets: 1,
	})
	now := time.Unix(7000, 0)
	const user = "n|game"
	// 10 distinct IPs in the same /16 on UDP 8000 / high ports fold to at most 3 counted IPs.
	for i := 1; i <= 10; i++ {
		target := "45.60." + strconv.Itoa(i) + ".1:8000"
		if d := guard.recordOutboundResult(user, "udp", target, "", 0, 100*time.Millisecond, "", now); d.Reject {
			t.Fatalf("high-port UDP same /16 should fold to <=3 and not trigger at %d: %+v", i, d)
		}
	}
}
