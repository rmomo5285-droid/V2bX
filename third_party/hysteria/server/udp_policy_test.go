package server

import (
	"errors"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type packetPolicyIO struct {
	udpIO
	ids     []uint32
	addrs   []string
	payload [][]byte
	deny    bool
}

func (p *packetPolicyIO) CheckUDPPacket(id uint32, addr string, payload []byte) error {
	p.ids = append(p.ids, id)
	p.addrs = append(p.addrs, addr)
	p.payload = append(p.payload, append([]byte(nil), payload...))
	if p.deny {
		return errors.New("policy denied")
	}
	return nil
}

type policyUDPConn struct {
	UDPConn
	writes int
}

func (c *policyUDPConn) WriteTo(b []byte, _ string) (int, error) {
	c.writes++
	return len(b), nil
}

func TestUDPPolicyRejectsBeforeForwardAndChecksRewrittenAddress(t *testing.T) {
	policy := &packetPolicyIO{}
	conn := &policyUDPConn{}
	entry := &udpSessionEntry{ID: 42, IO: policy, conn: conn, OverrideAddr: "rewritten.example:443"}
	msg := &protocol.UDPMessage{Addr: "original.example:443", Data: []byte("first")}
	if n, err := entry.write(msg); n != 5 || err != nil {
		t.Fatalf("allowed packet failed: %d %v", n, err)
	}
	policy.deny = true
	msg.Data = []byte("later forbidden payload")
	if n, err := entry.write(msg); n != 0 || err == nil {
		t.Fatal("policy did not reject the triggering packet")
	}
	if conn.writes != 1 || len(policy.ids) != 2 || policy.ids[1] != 42 || policy.addrs[1] != entry.OverrideAddr || string(policy.payload[1]) != string(msg.Data) {
		t.Fatalf("policy bypass or incorrect identity/target: %+v writes=%d", policy, conn.writes)
	}
	policy.deny = false
	if _, err := entry.write(msg); err != nil || conn.writes != 2 {
		t.Fatal("a rejected packet permanently poisoned the association")
	}
}

func TestUDPSessionCapacityDropsNewIDsButKeepsExistingAssociations(t *testing.T) {
	policy := &packetPolicyIO{}
	manager := newUDPSessionManager(policy, nil, time.Minute)
	conn := &policyUDPConn{}
	existing := newUDPSessionEntry(0, policy, nil, nil)
	existing.conn = conn
	existing.OverrideAddr = "allowed.example:443"
	manager.m[0] = existing
	for id := uint32(1); id < maxUDPSessions; id++ {
		manager.m[id] = &udpSessionEntry{ID: id}
	}
	manager.feed(&protocol.UDPMessage{SessionID: maxUDPSessions, FragCount: 2, Data: []byte("partial")})
	if len(manager.m) != maxUDPSessions {
		t.Fatal("fragment-only session bypassed capacity limit")
	}
	manager.feed(&protocol.UDPMessage{SessionID: 0, FragCount: 1, Addr: "original.example:443", Data: []byte("ok")})
	if conn.writes != 1 {
		t.Fatal("capacity prevented an established association from forwarding")
	}
}
