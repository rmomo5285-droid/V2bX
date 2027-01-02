package dispatcher

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type udpPolicyTestReader struct {
	batches  []buf.MultiBuffer
	timeouts []time.Duration
}

func (r *udpPolicyTestReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(r.batches) == 0 {
		return nil, io.EOF
	}
	batch := r.batches[0]
	r.batches = r.batches[1:]
	return batch, nil
}

func (r *udpPolicyTestReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	r.timeouts = append(r.timeouts, timeout)
	return r.ReadMultiBuffer()
}

func testUDPPacket(host string) *buf.Buffer {
	packet := buf.New()
	packet.WriteByte(1)
	if host != "" {
		destination := net.UDPDestination(net.ParseAddress(host), 443)
		packet.UDP = &destination
	}
	return packet
}

func TestUDPPolicyReaderSkipsBlockedBatchesAndChecksEachDestination(t *testing.T) {
	limiter.Init()
	const tag = "xray-udp-policy"
	const user = tag + "|test-user"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{AbuseGuardConfig: &conf.AbuseGuardConfig{
		Enable: true, LegacyMode: true, MaxUDPDistinctIPTargets: 1,
	}}, []panel.UserInfo{{Id: 12, Uuid: "test-user"}}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })
	if err := l.UpdateRule(&panel.Rules{Regexp: []string{"^blocked[.]example$"}}); err != nil {
		t.Fatal(err)
	}
	safety := testUDPPacket("127.0.0.1")
	domain := testUDPPacket("blocked.example")
	first := testUDPPacket("")
	later := testUDPPacket("8.8.8.8")
	excess := testUDPPacket("1.1.1.1")
	reader := &udpPolicyTestReader{batches: []buf.MultiBuffer{
		{safety, nil, domain}, {first, later, excess},
	}}
	r := &udpPolicyReader{
		Reader: reader, ctx: context.Background(), limiter: l, userEmail: user,
		fallback: net.UDPDestination(net.ParseAddress("8.8.8.8"), 443),
	}
	result, err := r.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(result)
	if err != nil || len(result) != 2 || result[0] != first || result[1] != later {
		t.Fatalf("filtered multi-buffer: %v, %v", result, err)
	}
	if len(reader.timeouts) != 2 || reader.timeouts[1] > reader.timeouts[0] {
		t.Fatalf("read timeout was restarted: %v", reader.timeouts)
	}
	if _, err := r.ReadMultiBuffer(); err != io.EOF {
		t.Fatalf("EOF after all packets read: %v", err)
	}
	if decision := l.CheckOutboundNetwork(user, "tcp", "example.test:443"); decision.Reject {
		t.Fatalf("UDP cooldown rejected a TCP request: %+v", decision)
	}
}

func TestUDPPolicyReaderDropsPacketsAfterUserRemoval(t *testing.T) {
	limiter.Init()
	const tag = "xray-udp-inactive"
	user := panel.UserInfo{Id: 12, Uuid: "test-user"}
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{user}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })
	r := &udpPolicyReader{
		Reader: &udpPolicyTestReader{batches: []buf.MultiBuffer{{testUDPPacket("8.8.8.8")}}},
		ctx:    context.Background(), limiter: l, userEmail: tag + "|" + user.Uuid,
	}
	l.UpdateUser(tag, nil, []panel.UserInfo{user})
	result, err := r.ReadMultiBuffer()
	defer buf.ReleaseMulti(result)
	if len(result) != 0 || err != io.EOF {
		t.Fatalf("removed user packet reached outbound: %v, %v", result, err)
	}
}
