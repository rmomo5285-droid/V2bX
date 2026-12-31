package rate

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/juju/ratelimit"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testPacketConn struct {
	N.PacketConn
	written int
}

func (*testPacketConn) Close() error                     { return nil }
func (*testPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (*testPacketConn) SetReadDeadline(time.Time) error  { return nil }

func (c *testPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	_, err := buffer.WriteString("up")
	return M.ParseSocksaddr("1.1.1.1:443"), err
}

func (c *testPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	c.written += buffer.Len()
	return nil
}

func TestPacketRateLimitSharesBudgetAndCloseUnblocks(t *testing.T) {
	upstream := new(testPacketConn)
	bucket := ratelimit.NewBucket(time.Hour, 4)
	conn := NewPacketConnRateLimiter(upstream, WrapBucket(bucket), nil)
	t.Cleanup(func() { _ = conn.Close() })
	buffer := buf.NewPacket()
	if _, err := conn.ReadPacket(buffer); err != nil {
		buffer.Release()
		t.Fatal(err)
	}
	buffer.Release()
	if got := bucket.Available(); got != 2 {
		t.Fatalf("upload did not consume shared tokens: %d", got)
	}
	buffer = buf.NewPacket()
	_, _ = buffer.WriteString("dn")
	if err := conn.WritePacket(buffer, M.Socksaddr{}); err != nil {
		t.Fatal(err)
	}
	if got := bucket.Available(); got != 0 {
		t.Fatalf("download did not consume shared tokens: %d", got)
	}

	result := make(chan error, 1)
	go func() {
		buffer := buf.NewPacket()
		_, _ = buffer.WriteString("blocked")
		result <- conn.WritePacket(buffer, M.Socksaddr{})
	}()
	waitForReservation(t, bucket)
	_ = conn.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) || upstream.written != 2 {
			t.Fatalf("close forwarded a blocked packet: bytes=%d err=%v", upstream.written, err)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not cancel token wait")
	}
}

func TestPacketRateWaitUsesNewDeadline(t *testing.T) {
	bucket := ratelimit.NewBucket(time.Hour, 1)
	_ = bucket.Take(1)
	conn := NewPacketConnRateLimiter(new(testPacketConn), WrapBucket(bucket), nil)
	t.Cleanup(func() { _ = conn.Close() })
	result := make(chan error, 1)
	go func() {
		buffer := buf.NewPacket()
		defer buffer.Release()
		_, err := conn.ReadPacket(buffer)
		result <- err
	}()
	waitForReservation(t, bucket)
	if err := conn.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("got %v, expected deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline did not cancel token wait")
	}
}

func waitForReservation(t *testing.T, bucket *ratelimit.Bucket) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for bucket.Available() >= 0 {
		if time.Now().After(deadline) {
			t.Fatal("packet never reserved tokens")
		}
		time.Sleep(time.Millisecond)
	}
}
