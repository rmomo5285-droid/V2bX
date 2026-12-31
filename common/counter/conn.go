package counter

import (
	"net"
	"sync/atomic"
)

type connCounter struct {
	net.Conn
	storage  *TrafficStorage
	connUp   *atomic.Int64
	connDown *atomic.Int64
}

func (c *connCounter) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.storage.UpCounter.Add(int64(n))
		if c.connUp != nil {
			c.connUp.Add(int64(n))
		}
	}
	return n, err
}

func (c *connCounter) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.storage.DownCounter.Add(int64(n))
		if c.connDown != nil {
			c.connDown.Add(int64(n))
		}
	}
	return n, err
}

// NewConnCounter wraps a net.Conn to accumulate read/write bytes into s.
func NewConnCounter(conn net.Conn, s *TrafficStorage) net.Conn {
	return &connCounter{Conn: conn, storage: s}
}

// NewConnCounterWithConnStats updates both user-level billing counters and
// optional per-connection counters.
func NewConnCounterWithConnStats(conn net.Conn, s *TrafficStorage, connUp, connDown *atomic.Int64) net.Conn {
	return &connCounter{Conn: conn, storage: s, connUp: connUp, connDown: connDown}
}
