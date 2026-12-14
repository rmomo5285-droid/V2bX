package dispatcher

import (
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

var _ buf.TimeoutReader = (*CounterReader)(nil)

type CounterReader struct {
	Reader  buf.TimeoutReader
	Counter *atomic.Int64
	Conn    *atomic.Int64
}

func (c *CounterReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb, err := c.Reader.ReadMultiBufferTimeout(timeout)
	c.count(mb)
	return mb, err
}

func (c *CounterReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := c.Reader.ReadMultiBuffer()
	c.count(mb)
	return mb, err
}

func (c *CounterReader) count(mb buf.MultiBuffer) {
	if n := int64(mb.Len()); n > 0 {
		c.Counter.Add(n)
		if c.Conn != nil {
			c.Conn.Add(n)
		}
	}
}

func (c *CounterReader) Interrupt() {
	if wrapper, ok := c.Reader.(*buf.TimeoutWrapperReader); ok {
		common.Interrupt(wrapper.Reader)
		return
	}
	common.Interrupt(c.Reader)
}

func (c *CounterReader) Close() error {
	if wrapper, ok := c.Reader.(*buf.TimeoutWrapperReader); ok {
		return common.Close(wrapper.Reader)
	}
	return common.Close(c.Reader)
}
