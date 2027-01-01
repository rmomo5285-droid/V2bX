package dispatcher

import (
	"context"
	"errors"
	stdnet "net"
	"net/netip"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

type stubUnderlyingDialer struct {
	onDial func(ctx context.Context, dest net.Destination) (net.Conn, error)
}

func (s *stubUnderlyingDialer) Dial(ctx context.Context, _ net.Address, dest net.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	return s.onDial(ctx, dest)
}

func (*stubUnderlyingDialer) DestIpAddress() net.IP { return nil }

func directTestContext() (context.Context, *directDialResult) {
	ob := &session.Outbound{}
	res := &directDialResult{outbound: ob}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{ob})
	ctx = context.WithValue(ctx, directDialKey{}, res)
	return ctx, res
}

func TestGuardedSystemDialerFiltersPlaceholderUnsafeRecordAndFallsBackWithHappyEyeballs(t *testing.T) {
	var dialed []string
	d := &guardedSystemDialer{
		fallbackDelay: 20 * time.Millisecond,
		lookup: func(_ context.Context, _ string, _ net.Address) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("::1"),                  // placeholder loopback AAAA must be stripped, not dialed
				netip.MustParseAddr("2606:4700:4700::1111"), // simulated blackholed IPv6
				netip.MustParseAddr("93.184.216.34"),        // healthy public IPv4
			}, nil
		},
		base: &stubUnderlyingDialer{
			onDial: func(ctx context.Context, dest net.Destination) (net.Conn, error) {
				ip := dest.Address.IP().String()
				if ip == "::1" {
					t.Errorf("unsafe ::1 address must never be dialed")
				}
				if ip == "2606:4700:4700::1111" {
					// Simulate blackholed IPv6 SYN hanging until context cancel.
					<-ctx.Done()
					return nil, ctx.Err()
				}
				dialed = append(dialed, ip)
				c1, c2 := stdnet.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
	}

	ctx, res := directTestContext()
	start := time.Now()
	conn, err := d.Dial(ctx, nil, net.TCPDestination(net.ParseAddress("dualstack.example.com"), 443), nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected Happy Eyeballs fallback to public IPv4 to succeed, got: %v", err)
	}
	_ = conn.Close()
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Happy Eyeballs fallback took too long: %v", elapsed)
	}
	gotIP, gotAction, gotReason, _ := res.details("")
	if gotIP != "93.184.216.34" || gotAction != "allow" || gotReason != "" {
		t.Fatalf("unexpected dial result: ip=%q action=%q reason=%q", gotIP, gotAction, gotReason)
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34" {
		t.Fatalf("unexpected dialed endpoints: %v", dialed)
	}
}

func TestGuardedSystemDialerRejectsPureDNSRebindingToMetadata(t *testing.T) {
	called := false
	d := &guardedSystemDialer{
		lookup: func(_ context.Context, _ string, _ net.Address) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("100.100.100.200"),
			}, nil
		},
		base: &stubUnderlyingDialer{
			onDial: func(context.Context, net.Destination) (net.Conn, error) {
				called = true
				return nil, errors.New("should not dial")
			},
		},
	}

	ctx, res := directTestContext()
	conn, err := d.Dial(ctx, nil, net.TCPDestination(net.ParseAddress("rebind.attacker.example"), 80), nil)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("expected nil conn for metadata rebind")
	}
	var safetyErr *limiter.DestinationSafetyError
	if !errors.As(err, &safetyErr) {
		t.Fatalf("expected DestinationSafetyError, got %v", err)
	}
	if called {
		t.Fatal("underlying dialer was invoked for metadata IP")
	}
	gotIP, gotAction, gotReason, _ := res.details("")
	if gotIP != "169.254.169.254" || gotAction != "reject" || gotReason != "safety:private_or_special_ip" {
		t.Fatalf("unexpected reject details: ip=%q action=%q reason=%q", gotIP, gotAction, gotReason)
	}
}

type dummyPacketConn struct {
	stdnet.PacketConn
	writes int
}

func (p *dummyPacketConn) WriteTo(b []byte, _ stdnet.Addr) (int, error) {
	p.writes++
	return len(b), nil
}

func (*dummyPacketConn) Close() error { return nil }

func TestGuardedPacketConnBlocksMultiTargetUDPMetadataWrite(t *testing.T) {
	raw := &dummyPacketConn{}
	d := &guardedSystemDialer{
		base: &stubUnderlyingDialer{
			onDial: func(context.Context, net.Destination) (net.Conn, error) {
				return &net.PacketConnWrapper{
					PacketConn: raw,
					Dest:       &stdnet.UDPAddr{IP: stdnet.ParseIP("1.1.1.1"), Port: 53},
				}, nil
			},
		},
	}
	ctx, _ := directTestContext()
	conn, err := d.Dial(ctx, nil, net.UDPDestination(net.ParseAddress("1.1.1.1"), 53), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	wrapper, ok := conn.(*net.PacketConnWrapper)
	if !ok {
		t.Fatalf("outer UDP connection type = %T, must remain *net.PacketConnWrapper for freedom Cone NAT", conn)
	}
	if _, err := wrapper.PacketConn.WriteTo([]byte("dns"), &stdnet.UDPAddr{IP: stdnet.ParseIP("8.8.8.8"), Port: 53}); err != nil {
		t.Fatalf("public UDP WriteTo failed: %v", err)
	}
	if _, err := wrapper.PacketConn.WriteTo([]byte("rebind"), &stdnet.UDPAddr{IP: stdnet.ParseIP("100.100.100.200"), Port: 80}); err == nil {
		t.Fatal("expected metadata IP WriteTo on Cone UDP socket to be blocked")
	}
	if raw.writes != 1 {
		t.Fatalf("underlying UDP writes = %d, want 1", raw.writes)
	}
}

func TestGuardedSystemDialerRejectsDomainResolvingToPanelBlockedIP(t *testing.T) {
	l := &limiter.Limiter{}
	if err := l.UpdateRule(&panel.Rules{IPCIDRs: []string{"93.184.216.0/24"}}); err != nil {
		t.Fatalf("UpdateRule failed: %v", err)
	}

	t.Run("all resolved IPs blocked", func(t *testing.T) {
		called := false
		d := &guardedSystemDialer{
			lookup: func(_ context.Context, _ string, _ net.Address) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			},
			base: &stubUnderlyingDialer{
				onDial: func(context.Context, net.Destination) (net.Conn, error) {
					called = true
					return nil, errors.New("should not dial")
				},
			},
		}

		ctx, res := directTestContext()
		res.limiter = l
		conn, err := d.Dial(ctx, nil, net.TCPDestination(net.ParseAddress("blocked.example.com"), 443), nil)
		if conn != nil {
			_ = conn.Close()
			t.Fatal("expected nil conn for panel-blocked resolved IP")
		}
		if err == nil {
			t.Fatal("expected error for panel-blocked resolved IP")
		}
		if called {
			t.Fatal("underlying dialer was invoked for panel-blocked IP")
		}
		gotIP, gotAction, gotReason, _ := res.details("")
		if gotIP != "93.184.216.34" || gotAction != "reject" || gotReason != "panel_ip" {
			t.Fatalf("unexpected reject details: ip=%q action=%q reason=%q", gotIP, gotAction, gotReason)
		}
	})

	t.Run("falls back to allowed public IP", func(t *testing.T) {
		var dialed []string
		d := &guardedSystemDialer{
			lookup: func(_ context.Context, _ string, _ net.Address) ([]netip.Addr, error) {
				return []netip.Addr{
					netip.MustParseAddr("93.184.216.34"),
					netip.MustParseAddr("8.8.8.8"),
				}, nil
			},
			base: &stubUnderlyingDialer{
				onDial: func(_ context.Context, dest net.Destination) (net.Conn, error) {
					ip := dest.Address.IP().String()
					if ip == "93.184.216.34" {
						t.Errorf("panel-blocked IP must never be dialed")
					}
					dialed = append(dialed, ip)
					c1, c2 := stdnet.Pipe()
					_ = c2.Close()
					return c1, nil
				},
			},
		}

		ctx, res := directTestContext()
		res.limiter = l
		conn, err := d.Dial(ctx, nil, net.TCPDestination(net.ParseAddress("mixed.example.com"), 443), nil)
		if err != nil {
			t.Fatalf("expected fallback to allowed IP to succeed, got: %v", err)
		}
		_ = conn.Close()
		gotIP, gotAction, gotReason, _ := res.details("")
		if gotIP != "8.8.8.8" || gotAction != "allow" || gotReason != "" {
			t.Fatalf("unexpected dial result: ip=%q action=%q reason=%q", gotIP, gotAction, gotReason)
		}
		if len(dialed) != 1 || dialed[0] != "8.8.8.8" {
			t.Fatalf("unexpected dialed endpoints: %v", dialed)
		}
	})

	t.Run("cone UDP WriteTo blocks panel IP", func(t *testing.T) {
		raw := &dummyPacketConn{}
		d := &guardedSystemDialer{
			base: &stubUnderlyingDialer{
				onDial: func(context.Context, net.Destination) (net.Conn, error) {
					return &net.PacketConnWrapper{
						PacketConn: raw,
						Dest:       &stdnet.UDPAddr{IP: stdnet.ParseIP("8.8.8.8"), Port: 53},
					}, nil
				},
			},
		}
		ctx, res := directTestContext()
		res.limiter = l
		conn, err := d.Dial(ctx, nil, net.UDPDestination(net.ParseAddress("8.8.8.8"), 53), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		wrapper := conn.(*net.PacketConnWrapper)
		if _, err := wrapper.PacketConn.WriteTo([]byte("ok"), &stdnet.UDPAddr{IP: stdnet.ParseIP("1.1.1.1"), Port: 53}); err != nil {
			t.Fatalf("allowed UDP WriteTo failed: %v", err)
		}
		if _, err := wrapper.PacketConn.WriteTo([]byte("blocked"), &stdnet.UDPAddr{IP: stdnet.ParseIP("93.184.216.34"), Port: 53}); err == nil {
			t.Fatal("expected panel-blocked IP WriteTo on Cone UDP socket to be blocked")
		}
		if raw.writes != 1 {
			t.Fatalf("underlying UDP writes = %d, want 1", raw.writes)
		}
	})
}
