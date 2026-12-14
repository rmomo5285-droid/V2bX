package sing

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testDatagram struct {
	target  string
	payload string
}

type datagramConn struct {
	N.PacketConn
	read []testDatagram
	sent []testDatagram
}

func (*datagramConn) Close() error { return nil }

func (c *datagramConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if len(c.read) == 0 {
		return M.Socksaddr{}, io.EOF
	}
	packet := c.read[0]
	c.read = c.read[1:]
	_, err := buffer.WriteString(packet.payload)
	return M.ParseSocksaddr(packet.target), err
}

func (c *datagramConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	c.sent = append(c.sent, testDatagram{destination.String(), string(buffer.Bytes())})
	return nil
}

func TestSingChecksEveryForwardedDatagram(t *testing.T) {
	for _, tc := range []struct {
		name, expected string
		second         testDatagram
		rules          panel.Rules
		abuse          conf.AbuseGuardConfig
	}{
		{"safety", "safety:private_or_special_ip", testDatagram{"127.0.0.1:443", "two"}, panel.Rules{}, conf.AbuseGuardConfig{}},
		{"domain", "panel_domain", testDatagram{"blocked.example:443", "two"}, panel.Rules{Regexp: []string{`^blocked\.example$`}}, conf.AbuseGuardConfig{}},
		{"protocol", "panel_protocol:bittorrent", testDatagram{"1.1.1.1:443", "\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x00\x00\x00\x01"}, panel.Rules{Protocol: []string{"bittorrent"}}, conf.AbuseGuardConfig{}},
		{"uid_abuse", "abuse:distinct_ip_scan", testDatagram{"1.1.1.1:443", "two"}, panel.Rules{}, conf.AbuseGuardConfig{Enable: true, MaxOutboundConnections: 1, MaxUDPDistinctIPTargets: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limiter.Init()
			const tag = "sing-udp-policy"
			l := limiter.AddLimiter(tag, &conf.LimitConfig{AbuseGuardConfig: &tc.abuse}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
			t.Cleanup(func() { limiter.DeleteLimiter(tag) })
			if err := l.UpdateRule(&tc.rules); err != nil {
				t.Fatal(err)
			}
			metadata := adapter.InboundContext{
				Inbound: tag, User: "u",
				Source: M.ParseSocksaddr("198.51.100.1:1234"), Destination: M.ParseSocksaddr("8.8.8.8:443"),
			}
			in := &datagramConn{read: []testDatagram{{"8.8.8.8:443", "ok"}, tc.second}}
			cached := buf.NewPacket()
			_, _ = cached.WriteString("one")
			conn := (&HookServer{}).RoutedPacketConnection(context.Background(), bufio.NewCachedPacketConn(in, cached, metadata.Destination), metadata, nil, nil)
			t.Cleanup(func() { _ = conn.Close() })
			out := new(datagramConn)
			if n, err := bufio.CopyPacket(out, conn); n != 5 || err == nil || !strings.Contains(err.Error(), tc.expected) {
				t.Fatalf("copied bytes %d, error %v, expected %q", n, err, tc.expected)
			}
			if len(out.sent) != 2 || out.sent[0] != (testDatagram{"8.8.8.8:443", "one"}) || out.sent[1] != (testDatagram{"8.8.8.8:443", "ok"}) {
				t.Fatalf("unexpected forwarded packets: %+v", out.sent)
			}
		})
	}
}

func TestSingUDPAdmissionSharesDeviceLimit(t *testing.T) {
	limiter.Init()
	const tag = "sing-udp-devices"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u", DeviceLimit: 1}}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })
	hook := new(HookServer)
	metadata := adapter.InboundContext{
		Inbound: tag, User: "u", Destination: M.ParseSocksaddr("8.8.8.8:443"),
	}
	open := func(source string) N.PacketConn {
		metadata.Source = M.ParseSocksaddr(source)
		return hook.RoutedPacketConnection(context.Background(), new(datagramConn), metadata, nil, nil)
	}
	first := open("198.51.100.1:1234")
	t.Cleanup(func() { _ = first.Close() })
	rejected := open("198.51.100.2:1234")
	if _, ok := rejected.(interface{ RouteRejected() }); !ok {
		t.Fatal("UDP admitted a second device with a one-device limit")
	}
	if len(l.ActiveDeviceSnapshot()[42]) != 1 {
		t.Fatal("wrong active device count")
	}
	_ = first.Close()
	second := open("198.51.100.2:1234")
	t.Cleanup(func() { _ = second.Close() })
	out := new(datagramConn)
	if _, err := bufio.CopyPacket(out, second); !errors.Is(err, io.EOF) {
		t.Fatalf("released slot did not admit UDP device: %v", err)
	}
}
