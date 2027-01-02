package hy2

import (
	"errors"
	"net"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	"go.uber.org/zap"
)

func TestHy2SessionFastPathRevocationAndIPMigration(t *testing.T) {
	limiter.Init()
	const tag = "hy2-fastpath"
	user := panel.UserInfo{Id: 101, Uuid: "fast-user", DeviceLimit: 1}
	l := limiter.AddLimiter(tag, &conf.LimitConfig{DeviceLimitGrace: -1}, []panel.UserInfo{user}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })

	authStore := &V2bX{usersMap: make(map[string]map[string]int)}
	hy := &Hysteria2{Auth: authStore, Logger: zap.NewNop()}
	if _, err := hy.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: []panel.UserInfo{user}}); err != nil {
		t.Fatal(err)
	}
	events := &serverLogger{Tag: tag, logger: zap.NewNop(), auth: authStore}
	auth := &nodeAuthenticator{tag: tag, users: authStore, logger: zap.NewNop(), events: events}
	hook := &HookServer{Tag: tag, auth: authStore, logger: zap.NewNop(), EventLogger: events}
	policy := newPolicyRequestHook(tag, nil, nil, zap.NewNop())
	policy.events = events
	policy.auth = authStore

	addr1 := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 40000}
	addr2 := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 40001}
	ok, id := auth.Authenticate(addr1, user.Uuid, 0)
	if !ok {
		t.Fatal("Authenticate failed")
	}

	// Fast path traffic and client address check.
	if !hook.LogTraffic(id, 128, 256) {
		t.Fatal("LogTraffic fast path rejected active session")
	}
	if err := policy.CheckClientAddress(id, addr1); err != nil {
		t.Fatalf("CheckClientAddress fast path failed: %v", err)
	}
	if got := events.deviceIP(id); got != addr1.IP.String() {
		t.Fatalf("deviceIP = %q, want %q", got, addr1.IP.String())
	}

	// IP migration updates device lease and cached session IP.
	if err := policy.CheckClientAddress(id, addr2); err != nil {
		t.Fatalf("CheckClientAddress migration failed: %v", err)
	}
	if got := events.deviceIP(id); got != addr2.IP.String() {
		t.Fatalf("deviceIP after migration = %q, want %q", got, addr2.IP.String())
	}
	if !hook.LogTraffic(id, 64, 64) {
		t.Fatal("LogTraffic failed after IP migration")
	}

	// DelUsersWithTraffic immediately revokes authAlive flag on cached session.
	if _, err := hy.DelUsersWithTraffic([]panel.UserInfo{user}, tag, nil); err != nil {
		t.Fatal(err)
	}
	if hook.LogTraffic(id, 1, 1) {
		t.Fatal("revoked auth user continued LogTraffic")
	}
	if err := policy.CheckClientAddress(id, addr2); err == nil {
		t.Fatal("revoked auth user passed CheckClientAddress")
	}

	// Re-add user and verify limiter UpdateUser revocation also kills old session.
	if _, err := hy.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: []panel.UserInfo{user}}); err != nil {
		t.Fatal(err)
	}
	ok2, id2 := auth.Authenticate(addr2, user.Uuid, 0)
	if !ok2 {
		t.Fatal("second Authenticate failed")
	}
	if !hook.LogTraffic(id2, 10, 20) {
		t.Fatal("second session LogTraffic failed")
	}
	l.UpdateUser(tag, nil, []panel.UserInfo{user})
	if hook.LogTraffic(id2, 1, 1) {
		t.Fatal("limiter-revoked session continued LogTraffic")
	}
	if err := policy.CheckClientAddress(id2, addr2); err == nil {
		t.Fatal("limiter-revoked session passed CheckClientAddress")
	}

	// Disconnect revokes session even when user remains in auth/limiter.
	l.UpdateUser(tag, []panel.UserInfo{user}, nil)
	ok3, id3 := auth.Authenticate(addr2, user.Uuid, 0)
	if !ok3 {
		t.Fatal("third Authenticate failed")
	}
	events.Disconnect(addr2, id3, nil)
	if hook.LogTraffic(id3, 1, 1) {
		t.Fatal("disconnected session continued LogTraffic")
	}
	if err := policy.CheckClientAddress(id3, addr2); err == nil {
		t.Fatal("disconnected session passed CheckClientAddress")
	}
}

func TestHy2UDPPolicyCacheRespectsRuleUpdatesAndLaterBitTorrent(t *testing.T) {
	limiter.Init()
	const tag = "hy2-udp-cache"
	user := panel.UserInfo{Id: 202, Uuid: "udp-user"}
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{user}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })
	if err := l.UpdateRule(&panel.Rules{Protocol: []string{"bittorrent"}}); err != nil {
		t.Fatal(err)
	}

	authStore := &V2bX{usersMap: make(map[string]map[string]int)}
	hy := &Hysteria2{Auth: authStore, Logger: zap.NewNop()}
	if _, err := hy.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: []panel.UserInfo{user}}); err != nil {
		t.Fatal(err)
	}
	events := &serverLogger{Tag: tag, logger: zap.NewNop(), auth: authStore}
	auth := &nodeAuthenticator{tag: tag, users: authStore, logger: zap.NewNop(), events: events}
	hook := newPolicyRequestHook(tag, nil, nil, zap.NewNop())
	hook.events = events
	hook.auth = authStore

	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.30"), Port: 41000}
	ok, id := auth.Authenticate(addr, user.Uuid, 0)
	if !ok {
		t.Fatal("Authenticate failed")
	}
	t.Cleanup(func() { events.Disconnect(addr, id, nil) })

	// First packet populates udpAllowCache; second packet hits cache.
	if err := hook.CheckUDPPacket(id, 7, "allowed.example.com:443", []byte("ok1")); err != nil {
		t.Fatalf("first UDP packet failed: %v", err)
	}
	if err := hook.CheckUDPPacket(id, 7, "allowed.example.com:443", []byte("ok2")); err != nil {
		t.Fatalf("cached UDP packet failed: %v", err)
	}

	// Cache hit must still inspect later packets for BitTorrent signatures.
	btPacket := []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}
	if err := hook.CheckUDPPacket(id, 7, "allowed.example.com:443", btPacket); !errors.Is(err, errPanelRuleRejected) {
		t.Fatalf("cached target bypassed BitTorrent check: %v", err)
	}

	// Rule update bumps RuleVersion and immediately invalidates udpAllowCache.
	if err := l.UpdateRule(&panel.Rules{
		Protocol: []string{"bittorrent"},
		Regexp:   []string{`(?i)(^|\.)allowed\.example\.com$`},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hook.CheckUDPPacket(id, 7, "allowed.example.com:443", []byte("ok3")); !errors.Is(err, errPanelRuleRejected) {
		t.Fatalf("rule update did not invalidate UDP policy cache: %v", err)
	}
}

type tunableUDPConnStub struct {
	readBuf  int
	writeBuf int
}

func (c *tunableUDPConnStub) ReadFrom([]byte) (int, *outbounds.AddrEx, error) { return 0, nil, nil }
func (c *tunableUDPConnStub) WriteTo(b []byte, _ *outbounds.AddrEx) (int, error) {
	return len(b), nil
}
func (c *tunableUDPConnStub) Close() error { return nil }
func (c *tunableUDPConnStub) SetReadBuffer(bytes int) error {
	c.readBuf = bytes
	return nil
}
func (c *tunableUDPConnStub) SetWriteBuffer(bytes int) error {
	c.writeBuf = bytes
	return nil
}

type tunablePluggableStub struct {
	conn *tunableUDPConnStub
}

func (p *tunablePluggableStub) TCP(*outbounds.AddrEx) (net.Conn, error) { return nil, nil }
func (p *tunablePluggableStub) UDP(*outbounds.AddrEx) (outbounds.UDPConn, error) {
	p.conn = &tunableUDPConnStub{}
	return p.conn, nil
}
func (p *tunablePluggableStub) CheckUDP(*outbounds.AddrEx) error { return nil }

func TestSafeResolvedOutboundTunesUDPConnBuffer(t *testing.T) {
	inner := &tunablePluggableStub{}
	safe := &safeResolvedPluggableOutbound{next: inner}
	conn, err := safe.UDP(&outbounds.AddrEx{Host: "1.1.1.1", Port: 443})
	if err != nil {
		t.Fatalf("safe.UDP failed: %v", err)
	}
	_ = conn.Close()
	if inner.conn == nil {
		t.Fatal("inner.UDP was not called")
	}
	if inner.conn.readBuf != 1<<20 || inner.conn.writeBuf != 1<<20 {
		t.Fatalf("UDP socket buffers = (%d, %d), want (%d, %d)", inner.conn.readBuf, inner.conn.writeBuf, 1<<20, 1<<20)
	}
}

func BenchmarkHy2LogTraffic(b *testing.B) {
	limiter.Init()
	const tag = "hy2-bench-logtraffic"
	user := panel.UserInfo{Id: 1, Uuid: "bench-user"}
	limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{user}, nil)
	b.Cleanup(func() { limiter.DeleteLimiter(tag) })
	authStore := &V2bX{usersMap: make(map[string]map[string]int)}
	hy := &Hysteria2{Auth: authStore, Logger: zap.NewNop()}
	_, _ = hy.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: []panel.UserInfo{user}})
	events := &serverLogger{Tag: tag, logger: zap.NewNop(), auth: authStore}
	auth := &nodeAuthenticator{tag: tag, users: authStore, logger: zap.NewNop(), events: events}
	hook := &HookServer{Tag: tag, auth: authStore, logger: zap.NewNop(), EventLogger: events}
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 12345}
	_, id := auth.Authenticate(addr, user.Uuid, 0)
	b.Cleanup(func() { events.Disconnect(addr, id, nil) })
	hook.LogTraffic(id, 1, 1) // warm storage pointer

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !hook.LogTraffic(id, 1024, 2048) {
			b.Fatal("LogTraffic returned false")
		}
	}
}

func BenchmarkHy2CheckClientAddress(b *testing.B) {
	limiter.Init()
	const tag = "hy2-bench-checkaddr"
	user := panel.UserInfo{Id: 1, Uuid: "bench-user"}
	limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{user}, nil)
	b.Cleanup(func() { limiter.DeleteLimiter(tag) })
	authStore := &V2bX{usersMap: make(map[string]map[string]int)}
	hy := &Hysteria2{Auth: authStore, Logger: zap.NewNop()}
	_, _ = hy.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: []panel.UserInfo{user}})
	events := &serverLogger{Tag: tag, logger: zap.NewNop(), auth: authStore}
	auth := &nodeAuthenticator{tag: tag, users: authStore, logger: zap.NewNop(), events: events}
	policy := newPolicyRequestHook(tag, nil, nil, zap.NewNop())
	policy.events = events
	policy.auth = authStore
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 12345}
	_, id := auth.Authenticate(addr, user.Uuid, 0)
	b.Cleanup(func() { events.Disconnect(addr, id, nil) })

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := policy.CheckClientAddress(id, addr); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHy2CheckUDPPacket(b *testing.B) {
	limiter.Init()
	const tag = "hy2-bench-udp"
	user := panel.UserInfo{Id: 1, Uuid: "bench-user"}
	l := limiter.AddLimiter(tag, &conf.LimitConfig{AbuseGuardConfig: &conf.AbuseGuardConfig{Enable: true}}, []panel.UserInfo{user}, nil)
	_ = l.UpdateRule(&panel.Rules{Protocol: []string{"bittorrent"}})
	b.Cleanup(func() { limiter.DeleteLimiter(tag) })
	authStore := &V2bX{usersMap: make(map[string]map[string]int)}
	hy := &Hysteria2{Auth: authStore, Logger: zap.NewNop()}
	_, _ = hy.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: []panel.UserInfo{user}})
	events := &serverLogger{Tag: tag, logger: zap.NewNop(), auth: authStore}
	auth := &nodeAuthenticator{tag: tag, users: authStore, logger: zap.NewNop(), events: events}
	policy := newPolicyRequestHook(tag, nil, nil, zap.NewNop())
	policy.events = events
	policy.auth = authStore
	addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 12345}
	_, id := auth.Authenticate(addr, user.Uuid, 0)
	b.Cleanup(func() { events.Disconnect(addr, id, nil) })
	payload := []byte("hello quic packet")
	_ = policy.CheckUDPPacket(id, 9, "1.1.1.1:443", payload)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := policy.CheckUDPPacket(id, 9, "1.1.1.1:443", payload); err != nil {
			b.Fatal(err)
		}
	}
}
