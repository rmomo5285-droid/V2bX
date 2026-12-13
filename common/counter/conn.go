package counter

import (
	"net"
	"sync/atomic"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/network"
)

// NewConnCounter wraps conn with sing's built-in Int64CounterConn so standard
// reads/writes, ReadWaiter fast paths, VectorisedWriter, and SyscallConn splice
// all account bytes without bypassing counters.
func NewConnCounter(conn net.Conn, s *TrafficStorage) net.Conn {
	return bufio.NewInt64CounterConn(conn, []*atomic.Int64{&s.UpCounter}, []*atomic.Int64{&s.DownCounter})
}

// NewConnCounterWithConnStats updates both user-level billing counters and
// per-connection access-log counters in a single CountFunc callback, preserving
// sing's UnwrapReader/UnwrapWriter zero-copy splice fast paths while halving
// wrapper slice/closure allocations per connection.
func NewConnCounterWithConnStats(conn net.Conn, s *TrafficStorage, connUp, connDown *atomic.Int64) net.Conn {
	if connUp == nil && connDown == nil {
		return NewConnCounter(conn, s)
	}
	return bufio.NewCounterConn(
		conn,
		[]network.CountFunc{func(n int64) {
			s.UpCounter.Add(n)
			if connUp != nil {
				connUp.Add(n)
			}
		}},
		[]network.CountFunc{func(n int64) {
			s.DownCounter.Add(n)
			if connDown != nil {
				connDown.Add(n)
			}
		}},
	)
}

// NewPacketConnCounter wraps a PacketConn with sing's built-in Int64CounterPacketConn.
func NewPacketConnCounter(conn network.PacketConn, s *TrafficStorage) network.PacketConn {
	return bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{&s.UpCounter}, nil, []*atomic.Int64{&s.DownCounter}, nil)
}

// NewPacketConnCounterWithConnStats updates both user-level billing counters
// and per-session access-log byte counters for UDP packet flows.
func NewPacketConnCounterWithConnStats(conn network.PacketConn, s *TrafficStorage, connUp, connDown *atomic.Int64) network.PacketConn {
	readCounters := []*atomic.Int64{&s.UpCounter}
	writeCounters := []*atomic.Int64{&s.DownCounter}
	if connUp != nil {
		readCounters = append(readCounters, connUp)
	}
	if connDown != nil {
		writeCounters = append(writeCounters, connDown)
	}
	return bufio.NewInt64CounterPacketConn(conn, readCounters, nil, writeCounters, nil)
}
