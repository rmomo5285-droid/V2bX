package hy2

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	"go.uber.org/zap"
)

func TestAuthenticatedUDPChecksLaterPayloadAndSharesUIDAcrossSessions(t *testing.T) {
	limiter.Init()
	limit := limiter.AddLimiter("udp-policy", &conf.LimitConfig{AbuseGuardConfig: &conf.AbuseGuardConfig{
		Enable: true, LegacyMode: true, MaxUDPDistinctIPTargets: 2,
	}}, []panel.UserInfo{{Id: 42, Uuid: "user"}}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter("udp-policy") })
	if err := limit.UpdateRule(&panel.Rules{Protocol: []string{"bittorrent"}}); err != nil {
		t.Fatal(err)
	}
	hook := newPolicyRequestHook("udp-policy", nil, nil, zap.NewNop())
	first, second := newAuthID("user"), newAuthID("user")
	if err := hook.CheckUDPAssociation(first, 1, "1.1.1.1:443"); err != nil {
		t.Fatal(err)
	}
	if err := hook.CheckUDPPacket(first, 1, "1.1.1.1:443", []byte("normal")); err != nil {
		t.Fatal(err)
	}
	if err := hook.CheckUDPPacket(first, 1, "1.1.1.1:443", []byte{0, 0, 4, 23, 39, 16, 25, 128}); !errors.Is(err, errPanelRuleRejected) {
		t.Fatalf("later BitTorrent packet bypassed policy: %v", err)
	}
	if err := hook.CheckUDPPacket(second, 2, "8.8.8.8:5555", nil); err != nil {
		t.Fatal(err)
	}
	if err := hook.CheckUDPPacket(second, 3, "9.9.9.9:5556", nil); !errors.Is(err, errAbuseGuardRejected) {
		t.Fatalf("scan across sessions bypassed UID limit: %v", err)
	}
	// A UDP-only block must not ask TrafficLogger to tear down the QUIC
	// connection carrying this account's healthy TCP streams.
	traffic := &HookServer{Tag: "udp-policy", logger: zap.NewNop()}
	if !traffic.LogTraffic(first, 1, 1) {
		t.Fatal("UDP scan disconnected healthy traffic")
	}
	if decision := limit.CheckOutboundNetwork("udp-policy|user", "tcp", "example.com:443"); decision.Reject {
		t.Fatalf("UDP scan blocked TCP: %+v", decision)
	}
}

func TestAuthenticatedUDPDynamicMediaPortsDoNotScan(t *testing.T) {
	limiter.Init()
	limiter.AddLimiter("udp-media", &conf.LimitConfig{AbuseGuardConfig: &conf.AbuseGuardConfig{Enable: true}}, []panel.UserInfo{{Id: 1, Uuid: "user"}}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter("udp-media") })
	hook := newPolicyRequestHook("udp-media", nil, nil, zap.NewNop())
	id := newAuthID("user")
	for i := 0; i < 150; i++ {
		if err := hook.CheckUDPPacket(id, 1, fmt.Sprintf("1.1.1.1:%d", 20000+i), nil); err != nil {
			t.Fatalf("media port %d rejected: %v", i, err)
		}
	}
	if err := hook.CheckUDPPacket(id, 1, "169.254.169.254:80", nil); !errors.Is(err, errSafetyRuleRejected) {
		t.Fatalf("metadata target was allowed: %v", err)
	}
}

type dnsResolverProbe struct {
	resolveOnlyOutbound
	calls int
	hosts []string
}

func (r *dnsResolverProbe) CheckUDP(addr *outbounds.AddrEx) error {
	r.calls++
	r.hosts = append(r.hosts, addr.Host)
	addr.ResolveInfo = &outbounds.ResolveInfo{IPv4: net.ParseIP("1.1.1.1").To4()}
	return nil
}

func TestDNSCacheReusesAnswersWithoutSharingMutableSafetyState(t *testing.T) {
	probe := &dnsResolverProbe{}
	factory := cachedOutboundResolver(func(outbounds.PluggableOutbound) outbounds.PluggableOutbound { return probe })
	resolver := factory(&resolveOnlyOutbound{})
	for i := 0; i < 5; i++ {
		addr := &outbounds.AddrEx{Host: "MEDIA.Example.", Port: 443}
		if err := resolver.CheckUDP(addr); err != nil {
			t.Fatal(err)
		}
		if !addr.ResolveInfo.IPv4.Equal(net.ParseIP("1.1.1.1")) {
			t.Fatal("safety filter mutated a cached answer")
		}
		addr.ResolveInfo.IPv4[0] = 127
	}
	if probe.calls != 1 {
		t.Fatalf("repeated UDP targets resolved %d times", probe.calls)
	}
	if err := resolver.CheckUDP(&outbounds.AddrEx{Host: "media.example", Port: 443}); err != nil {
		t.Fatal(err)
	}
	if probe.calls != 2 || probe.hosts[0] != "media.example." || probe.hosts[1] != "media.example" {
		t.Fatalf("absolute/relative DNS lookup semantics merged: %v", probe.hosts)
	}
}

func TestNativeAuthReservesDeviceAndMigratesWithoutEvictingOtherConnections(t *testing.T) {
	limiter.Init()
	limit := limiter.AddLimiter("auth-devices", &conf.LimitConfig{DeviceLimitGrace: -1}, []panel.UserInfo{{Id: 42, Uuid: "secret", DeviceLimit: 1}}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter("auth-devices") })
	events := &serverLogger{Tag: "auth-devices", logger: zap.NewNop()}
	auth := &nodeAuthenticator{
		tag: "auth-devices", logger: zap.NewNop(), events: events,
		users: &V2bX{usersMap: map[string]map[string]int{"auth-devices": {"secret": 42}}},
	}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345}
	ok, id := auth.Authenticate(addr, "secret", 0)
	if !ok || events.deviceIP(id) != addr.IP.String() {
		t.Fatal("authentication did not reserve device before returning")
	}
	t.Cleanup(func() { events.Disconnect(addr, id, nil) })
	other := &net.UDPAddr{IP: net.ParseIP("192.0.3.2"), Port: 23456}
	if ok, _ := auth.Authenticate(other, "secret", 0); ok {
		t.Fatal("new IP bypassed device limit")
	}
	hook := newPolicyRequestHook("auth-devices", nil, nil, zap.NewNop())
	hook.events = events
	if err := hook.CheckClientAddress(id, other); err != nil {
		t.Fatalf("sole active client could not migrate: %v", err)
	}
	if snapshot := limit.ActiveDeviceSnapshot()[42]; len(snapshot) != 1 || snapshot[0] != "192.0.3.0/24" {
		t.Fatalf("migration retained old device: %v", snapshot)
	}
	// A rejected second connection cannot signal an account-wide disconnect.
	traffic := &HookServer{Tag: "auth-devices", logger: zap.NewNop()}
	if !traffic.LogTraffic(id, 1, 1) {
		t.Fatal("rejected connection disconnected accepted client")
	}
}

func TestDeletedNativeUserSessionCannotReappearAfterReaddingSameUUID(t *testing.T) {
	limiter.Init()
	user := panel.UserInfo{Id: 42, Uuid: "secret"}
	limit := limiter.AddLimiter("auth-generation", &conf.LimitConfig{}, []panel.UserInfo{user}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter("auth-generation") })
	events := &serverLogger{Tag: "auth-generation", logger: zap.NewNop()}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345}
	id := newAuthID(user.Uuid)
	events.Connect(addr, id, 0)
	t.Cleanup(func() { events.Disconnect(addr, id, nil) })
	traffic := &HookServer{Tag: "auth-generation", logger: zap.NewNop(), EventLogger: events}
	if !traffic.LogTraffic(id, 1, 1) {
		t.Fatal("active identity rejected")
	}
	limit.UpdateUser("auth-generation", nil, []panel.UserInfo{user})
	limit.UpdateUser("auth-generation", []panel.UserInfo{user}, nil)
	if traffic.LogTraffic(id, 1, 1) || events.trackDevice(id, user.Uuid, addr, limit, false) {
		t.Fatal("old authenticated session was resurrected")
	}
}
