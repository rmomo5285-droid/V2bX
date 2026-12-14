package hy2

import (
	"net"
	"strconv"
	"strings"
	"sync/atomic"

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

type hyDevice struct {
	ip       string
	lease    *limiter.DeviceLease
	identity *limiter.UserLimitInfo
}

func (l *serverLogger) ownsIdentity(authID string, identity *limiter.UserLimitInfo) bool {
	l.devicesMu.Lock()
	defer l.devicesMu.Unlock()
	device, ok := l.devices[authID]
	return ok && device.identity == identity
}

func (l *serverLogger) trackDevice(authID, uuid string, addr net.Addr, limit *limiter.Limiter, create bool) bool {
	ip := extractIPFromAddr(addr)
	l.devicesMu.Lock()
	defer l.devicesMu.Unlock()
	if old, ok := l.devices[authID]; ok {
		current, active := limit.UserLimitInfo.Load(format.UserTag(l.Tag, uuid))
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
		l.devices[authID] = old
		return true
	} else if !create {
		return false
	}
	if l.devices == nil {
		l.devices = make(map[string]hyDevice)
	}
	lease, reject := limit.AdmitDevice(format.UserTag(l.Tag, uuid), ip)
	if reject {
		return false
	}
	current, active := limit.UserLimitInfo.Load(format.UserTag(l.Tag, uuid))
	if !active {
		lease.Close()
		return false
	}
	l.devices[authID] = hyDevice{ip: ip, lease: lease, identity: current.(*limiter.UserLimitInfo)}
	return true
}
