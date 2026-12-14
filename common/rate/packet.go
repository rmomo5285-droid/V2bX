package rate

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/juju/ratelimit"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// PacketConnRateLimiter applies one byte bucket to both directions of a
// packet connection. It keeps the packet connection in the route so that
// packet readers and writers cannot unwrap around the limiter.
type PacketConnRateLimiter struct {
	N.PacketConn
	limiter *ratelimit.Bucket
	done    chan struct{}
	once    sync.Once
	check   func(*buf.Buffer, M.Socksaddr) error

	readDeadline  pipe.Deadline
	writeDeadline pipe.Deadline
}

func NewPacketConnRateLimiter(conn N.PacketConn, bucket *ratelimit.Bucket, check func(*buf.Buffer, M.Socksaddr) error) *PacketConnRateLimiter {
	return &PacketConnRateLimiter{
		PacketConn:    conn,
		limiter:       bucket,
		done:          make(chan struct{}),
		check:         check,
		readDeadline:  pipe.MakeDeadline(),
		writeDeadline: pipe.MakeDeadline(),
	}
}

func (c *PacketConnRateLimiter) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	if c.check != nil {
		if err := c.check(buffer, destination); err != nil {
			return M.Socksaddr{}, err
		}
	}
	if err := c.wait(int64(buffer.Len()), &c.readDeadline); err != nil {
		// The reader's caller retains ownership of the buffer on errors.
		return M.Socksaddr{}, err
	}
	return destination, nil
}

func (c *PacketConnRateLimiter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if buffer.Len() > 0 {
		if err := c.wait(int64(buffer.Len()), &c.writeDeadline); err != nil {
			// WritePacket owns the buffer after it is called. Consume it here as
			// well when the packet never reaches the upstream writer.
			buffer.Release()
			return err
		}
	}
	return c.PacketConn.WritePacket(buffer, destination)
}

func (c *PacketConnRateLimiter) wait(size int64, deadline *pipe.Deadline) error {
	if size == 0 || c.limiter == nil {
		return nil
	}
	select {
	case <-c.done:
		return net.ErrClosed
	case <-deadline.Wait():
		return os.ErrDeadlineExceeded
	default:
	}

	// FIFO reservations share the same bucket with the user's other flows.
	// The bucket does not support returning tokens after a cancellation.
	delay := c.limiter.Take(size)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.done:
		return net.ErrClosed
	case <-deadline.Wait():
		return os.ErrDeadlineExceeded
	}
}

func (c *PacketConnRateLimiter) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.PacketConn.Close()
}

func (c *PacketConnRateLimiter) SetDeadline(deadline time.Time) error {
	c.readDeadline.Set(deadline)
	c.writeDeadline.Set(deadline)
	return c.PacketConn.SetDeadline(deadline)
}

func (c *PacketConnRateLimiter) SetReadDeadline(deadline time.Time) error {
	c.readDeadline.Set(deadline)
	return c.PacketConn.SetReadDeadline(deadline)
}

func (c *PacketConnRateLimiter) SetWriteDeadline(deadline time.Time) error {
	c.writeDeadline.Set(deadline)
	return c.PacketConn.SetWriteDeadline(deadline)
}

// Upstream keeps headroom and other metadata visible while ReaderReplaceable
// and WriterReplaceable stay absent, so route copying cannot bypass this
// limiter through sing's unwrapping fast path.
func (c *PacketConnRateLimiter) Upstream() any { return c.PacketConn }
