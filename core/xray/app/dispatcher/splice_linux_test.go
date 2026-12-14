package dispatcher

import (
	"bytes"
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/internal/testaccesslog"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
)

func TestXrayKernelSpliceAccountsRealTCPBytes(t *testing.T) {
	pair := func() (*stdnet.TCPConn, *stdnet.TCPConn) {
		t.Helper()
		listener, err := stdnet.ListenTCP("tcp4", &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		left, err := stdnet.DialTCP("tcp4", nil, listener.Addr().(*stdnet.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { left.Close() })
		right, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { right.Close() })
		for _, conn := range []*stdnet.TCPConn{left, right} {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		}
		return left, right
	}

	events := testaccesslog.Start(t)
	limiter.Init()
	const tag = "xray-real-splice"
	const user = tag + "|vision"
	limit := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{{Id: 99, Uuid: "vision"}}, nil)
	limit.NodeID = 8
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })

	source, readConn := pair()
	writeConn, sink := pair()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = session.ContextWithInbound(ctx, &session.Inbound{
		Tag: tag, User: &protocol.MemoryUser{Email: user}, CanSpliceCopy: 1,
		Source: net.TCPDestination(net.ParseAddress("198.51.100.9"), 54321),
	})
	target := net.TCPDestination(net.ParseAddress("example.com"), 443)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{OriginalTarget: target, Target: target, CanSpliceCopy: 1}})
	var d DefaultDispatcher
	d.ActivateUser(session.InboundFromContext(ctx).User)
	in, out, limit, stats, err := d.getLink(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer stats.flow.finish()
	ctx = context.WithValue(ctx, xrayConnStatsKey{}, stats)
	payload := bytes.Repeat([]byte("actual kernel TCP data\n"), 350000)
	written := make(chan error, 1)
	go func() {
		_, err := io.Copy(source, bytes.NewReader(payload))
		_ = source.CloseWrite()
		written <- err
	}()
	received := make(chan struct {
		payload []byte
		err     error
	}, 1)
	go func() {
		data, err := io.ReadAll(sink)
		received <- struct {
			payload []byte
			err     error
		}{data, err}
	}()
	d.ohm = &testManager{handler: &testHandler{during: func(link *transport.Link) {
		timer := signal.CancelAfterInactivity(ctx, cancel, time.Second*5)
		if err := proxy.CopyRawConnIfExist(ctx, readConn, writeConn, link.Writer, timer, nil); err != nil {
			t.Fatal(err)
		}
		_ = writeConn.CloseWrite()
		common.Close(in.Writer)
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
	}}}
	d.routedDispatch(ctx, out, target, limit, "tls")
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	got := <-received
	if got.err != nil || !bytes.Equal(got.payload, payload) {
		t.Fatalf("received %d of %d bytes: %v", len(got.payload), len(payload), got.err)
	}
	event := testaccesslog.Next(t, events)
	billing, _ := d.Counter.Load(tag)
	if event.DownloadBytes != uint64(len(payload)) || billing.(*counter.TrafficCounter).GetDownCount(user) != int64(len(payload)) {
		t.Fatalf("downlink should match TCP bytes sent and received (%d): %+v", len(payload), event)
	}
	t.Logf("TCP payload, user billing and access log each counted %d bytes", len(payload))
}
