package sockbuf

import (
	"net"
	"testing"
)

func TestTuneUDPConnOnLoopbackUDP(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	TuneUDPConn(conn, 1<<20)
	TuneUDPConn(nil, 1<<20)
	TuneUDPConn(struct{}{}, 1<<20)
}
