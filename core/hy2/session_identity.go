package hy2

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
)

var authSequence atomic.Uint64

const sessionSeparator = "#v2bx-session#"

// Hysteria passes AuthID to every lifecycle callback. Give each authenticated
// QUIC connection an internal identity so a rebinding/migration or a rejected
// second connection cannot remove the first connection's device lease.
// All accounting, user lookup and policy hooks resolve it back to the UUID.
func newAuthID(uuid string) string {
	return uuid + sessionSeparator + strconv.FormatUint(authSequence.Add(1), 10)
}
func authUser(id string) string {
	if i := strings.LastIndex(id, sessionSeparator); i >= 0 {
		return id[:i]
	}
	return id
}

type hySessionIP struct {
	addr netip.Addr
	str  string
}

type udpAllowCache struct {
	sessionID uint32
	addr      string
	ruleVer   uint64
}

type hySession struct {
	authID       string
	user         string
	tagUUID      string
	uid          int
	limiter      *limiter.Limiter
	identity     *limiter.UserLimitInfo
	authAlive    atomic.Pointer[atomic.Bool]
	storage      atomic.Pointer[counter.TrafficStorage]
	ip           atomic.Pointer[hySessionIP]
	lastUDPAllow atomic.Pointer[udpAllowCache]
	revoked      atomic.Bool
}

func addrToNetip(addr net.Addr) (netip.Addr, bool) {
	var ip net.IP
	switch v := addr.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	default:
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func newHySessionIP(addr net.Addr) *hySessionIP {
	sip := &hySessionIP{str: extractIPFromAddr(addr)}
	if a, ok := addrToNetip(addr); ok {
		sip.addr = a
	}
	return sip
}

func (s *hySession) isValid(requireAuth bool) bool {
	if s == nil || s.revoked.Load() || s.limiter.IsClosed() || s.identity == nil || s.identity.Revoked.Load() {
		return false
	}
	if requireAuth {
		alive := s.authAlive.Load()
		if alive == nil || !alive.Load() {
			return false
		}
	}
	return true
}

type hyDevice struct {
	ip       string
	lease    *limiter.DeviceLease
	identity *limiter.UserLimitInfo
	session  *hySession
}

func (l *serverLogger) loadSession(authID string) *hySession {
	if v, ok := l.sessions.Load(authID); ok {
		return v.(*hySession)
	}
	return nil
}

func (l *serverLogger) ownsIdentity(authID string, identity *limiter.UserLimitInfo) bool {
	l.devicesMu.Lock()
	defer l.devicesMu.Unlock()
	device, ok := l.devices[authID]
	return ok && device.identity == identity
}

func (l *serverLogger) trackDevice(authID, uuid string, addr net.Addr, limit *limiter.Limiter, create bool) bool {
	ip := extractIPFromAddr(addr)
	var tagUUID string
	l.devicesMu.Lock()
	defer l.devicesMu.Unlock()
	if old, ok := l.devices[authID]; ok {
		if old.identity == nil || old.identity.Revoked.Load() {
			return false
		}
		tagUUID = format.UserTag(l.Tag, uuid)
		current, active := limit.UserLimitInfo.Load(tagUUID)
		if !active || current != old.identity {
			return false
		}
		if old.ip == ip {
			return true
		}
		if !old.lease.Move(ip) {
			return false
		}
		old.ip = ip
		if old.session != nil {
			old.session.ip.Store(newHySessionIP(addr))
		}
		l.devices[authID] = old
		return true
	} else if !create {
		return false
	}
	if l.devices == nil {
		l.devices = make(map[string]hyDevice)
	}
	tagUUID = format.UserTag(l.Tag, uuid)
	lease, reject := limit.AdmitDevice(tagUUID, ip)
	if reject {
		return false
	}
	current, active := limit.UserLimitInfo.Load(tagUUID)
	if !active {
		lease.Close()
		return false
	}
	ident := current.(*limiter.UserLimitInfo)
	sess := &hySession{
		authID:   authID,
		user:     uuid,
		tagUUID:  tagUUID,
		uid:      ident.UID,
		limiter:  limit,
		identity: ident,
	}
	sess.ip.Store(newHySessionIP(addr))
	if l.auth != nil {
		if authUID, alive, ok := l.auth.lookupUser(l.Tag, uuid); ok && authUID == ident.UID {
			sess.authAlive.Store(alive)
		}
	}
	l.devices[authID] = hyDevice{ip: ip, lease: lease, identity: ident, session: sess}
	l.sessions.Store(authID, sess)
	return true
}
