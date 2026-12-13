package sing

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/internal/testaccesslog"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/route"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testPacketConn struct{ N.PacketConn }

func (*testPacketConn) Close() error { return nil }

func TestSingTCPAndUDPAccessUploadAndClose(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	l := limiter.AddLimiter("sing-report", &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	l.NodeID = 3
	defer limiter.DeleteLimiter("sing-report")
	hook := &HookServer{}
	m := adapter.InboundContext{
		Inbound:     "sing-report",
		User:        "u",
		Source:      M.ParseSocksaddr("198.51.100.1:12345"),
		Destination: M.ParseSocksaddr("93.184.216.34:443"),
		Domain:      "example.com",
		Protocol:    "tls",
	}
	a, b := net.Pipe()
	defer b.Close()
	tcp := hook.RoutedConnection(context.Background(), a, m, nil, nil)
	udp := hook.RoutedPacketConnection(context.Background(), &testPacketConn{}, m, nil, nil)

	doneIO := make(chan struct{})
	go func() {
		defer close(doneIO)
		_, _ = b.Write([]byte("hello"))
		buf := make([]byte, 9)
		_, _ = io.ReadFull(b, buf)
	}()
	readBuf := make([]byte, 5)
	if _, err := io.ReadFull(tcp, readBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := tcp.Write([]byte("world1234")); err != nil {
		t.Fatal(err)
	}
	<-doneIO

	for i := 0; i < 8; i++ {
		l.GetOnlineDevice()
		if len(l.ActiveDeviceSnapshot()[42]) != 1 {
			t.Fatal("sing flow vanished between snapshots")
		}
	}
	tcp.Close()
	tcpEvent := testaccesslog.Next(t, events)
	if tcpEvent.UserID != 42 || tcpEvent.NodeID != 3 || tcpEvent.Network != "tcp" ||
		tcpEvent.Host != "example.com" || tcpEvent.DestIP != "93.184.216.34" ||
		tcpEvent.SniffProtocol != "tls" || tcpEvent.CoreType != "sing" ||
		tcpEvent.Action != "allow" || tcpEvent.UploadBytes != 5 || tcpEvent.DownloadBytes != 9 ||
		tcpEvent.TrafficTracked != 1 {
		t.Fatalf("wrong sing TCP event: %+v", tcpEvent)
	}
	if len(l.ActiveDeviceSnapshot()[42]) != 1 {
		t.Fatal("TCP close removed live UDP session")
	}
	udp.Close()
	udpEvent := testaccesslog.Next(t, events)
	if udpEvent.Network != "udp" || udpEvent.Host != "example.com" || udpEvent.DestIP != "93.184.216.34" ||
		udpEvent.Action != "allow" || udpEvent.UDPTargets != 1 {
		t.Fatalf("wrong sing UDP event: %+v", udpEvent)
	}
	if len(l.ActiveDeviceSnapshot()) != 0 {
		t.Fatal("closed sing flows retained")
	}

	// Rejected private/metadata target emits immediate action=reject event.
	rejectCtx := adapter.InboundContext{
		Inbound:     "sing-report",
		User:        "u",
		Source:      M.ParseSocksaddr("198.51.100.1:12345"),
		Destination: M.ParseSocksaddr("169.254.169.254:80"),
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	_ = hook.RoutedConnection(context.Background(), c1, rejectCtx, nil, nil)
	rej := testaccesslog.Next(t, events)
	if rej.Action != "reject" || rej.RejectReason != "safety:private_or_special_ip" || rej.DestIP != "169.254.169.254" {
		t.Fatalf("expected safety rejection event, got %+v", rej)
	}
}

type fixedDialer struct {
	N.Dialer
	conn net.Conn
}

func (d fixedDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.conn, nil
}

func TestSingRetirementSettlesForwardedBytes(t *testing.T) {
	events := testaccesslog.Start(t)
	limiter.Init()
	const tag = "sing-retire"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{{Id: 42, Uuid: "u"}}, nil)
	l.NodeID = 3
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })
	hook := &HookServer{}
	metadata := adapter.InboundContext{
		Inbound:     tag,
		User:        "u",
		Source:      M.ParseSocksaddr("198.51.100.1:1234"),
		Destination: M.ParseSocksaddr("example.com:443"),
	}
	inbound, client := net.Pipe()
	outbound, remote := net.Pipe()
	t.Cleanup(func() { client.Close(); remote.Close() })
	_ = client.SetDeadline(time.Now().Add(time.Second))
	_ = remote.SetDeadline(time.Now().Add(time.Second))
	tracked := hook.RoutedConnection(context.Background(), inbound, metadata, nil, nil)
	manager := route.NewConnectionManager(log.NewNOPFactory().Logger())
	manager.NewConnection(context.Background(), fixedDialer{conn: outbound}, tracked, metadata, func(error) {})

	written := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte("upload"))
		written <- err
	}()
	if _, err := io.ReadFull(remote, make([]byte, len("upload"))); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	hook.closeUserFlows(format.UserTag(tag, "u"))
	got := testaccesslog.Next(t, events)
	if got.UploadBytes != uint64(len("upload")) || got.DownloadBytes != 0 {
		t.Fatalf("traffic was finalized before forwarding exited: %+v", got)
	}
}
