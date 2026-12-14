package hy2

import (
	"net"
	"sync"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

var _ server.Authenticator = &nodeAuthenticator{}

type V2bX struct {
	usersMap map[string]map[string]int
	mutex    sync.RWMutex
}

func (v *V2bX) authenticate(tag, auth string) bool {
	v.mutex.RLock()
	defer v.mutex.RUnlock()
	users := v.usersMap[tag]
	_, exists := users[auth]
	return exists
}

type nodeAuthenticator struct {
	tag    string
	users  *V2bX
	logger *zap.Logger
	events *serverLogger
}

func (a *nodeAuthenticator) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	a.users.mutex.RLock()
	defer a.users.mutex.RUnlock()
	expectedUID, active := a.users.usersMap[a.tag][auth]
	if !active {
		return false, ""
	}
	limit, err := limiter.GetLimiter(a.tag)
	if err != nil {
		a.logger.Error("Get limiter error", zap.String("tag", a.tag), zap.Error(err))
		return false, ""
	}
	taguuid := format.UserTag(a.tag, auth)
	identity, active := limit.UserLimitInfo.Load(taguuid)
	if !active || identity.(*limiter.UserLimitInfo).UID != expectedUID {
		return false, ""
	}
	if _, reject := limit.CheckLimit(taguuid, extractIPFromAddr(addr), false, false); reject {
		return false, ""
	}
	lease, reject := limit.AdmitDevice(taguuid, extractIPFromAddr(addr))
	if reject {
		return false, ""
	}
	decision := limit.CheckClientConnection(taguuid)
	if decision.Reject {
		lease.Close()
		if shouldLog, suppressed := limit.ShouldLogRejection(taguuid, "abuse:"+decision.Reason); shouldLog {
			a.logger.Warn("abuse guard rejected client connection",
				zap.String("tag", a.tag),
				hy2UserLogField(a.tag, auth),
				zap.String("addr", addr.String()),
				zap.String("reason", decision.Reason),
				zap.Int("count", decision.Count),
				zap.Int("suppressed", suppressed),
				zap.Time("blocked_until", decision.BlockedUntil))
		}
		return false, ""
	}
	id = newAuthID(auth)
	if a.events != nil {
		current, active := limit.UserLimitInfo.Load(taguuid)
		if !active || current != identity {
			lease.Close()
			return false, ""
		}
		a.events.devicesMu.Lock()
		if a.events.devices == nil {
			a.events.devices = make(map[string]hyDevice)
		}
		a.events.devices[id] = hyDevice{ip: extractIPFromAddr(addr), lease: lease, identity: identity.(*limiter.UserLimitInfo)}
		a.events.devicesMu.Unlock()
	} else {
		lease.Close()
	}
	return true, id
}

func (h *Hysteria2) AddUsers(p *vCore.AddUsersParams) (added int, err error) {
	h.Auth.mutex.Lock()
	defer h.Auth.mutex.Unlock()
	if h.Auth.usersMap[p.Tag] == nil {
		h.Auth.usersMap[p.Tag] = make(map[string]int)
	}
	for _, user := range p.Users {
		h.Auth.usersMap[p.Tag][user.Uuid] = user.Id
	}
	return len(p.Users), nil
}

func (h *Hysteria2) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	_, err := h.DelUsersWithTraffic(users, tag, info)
	return err
}

func (h *Hysteria2) DelUsersWithTraffic(users []panel.UserInfo, tag string, _ *panel.NodeInfo) ([]panel.UserTraffic, error) {
	node, nodeExists := h.node(tag)
	h.Auth.mutex.Lock()
	defer h.Auth.mutex.Unlock()
	var traffic []panel.UserTraffic
	for _, user := range users {
		uid := h.Auth.usersMap[tag][user.Uuid]
		delete(h.Auth.usersMap[tag], user.Uuid)
		if nodeExists {
			if v, ok := node.TrafficLogger.(*HookServer).Counter.Load(tag); ok {
				up, down := v.(*counter.TrafficCounter).Take(user.Uuid)
				if uid > 0 && up+down > 0 {
					traffic = append(traffic, panel.UserTraffic{UID: uid, Upload: up, Download: down})
				}
			}
		}
	}
	return traffic, nil
}

func (h *Hysteria2) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	trafficSlice := make([]panel.UserTraffic, 0)
	node, ok := h.node(tag)
	if !ok {
		return nil, nil
	}
	h.Auth.mutex.RLock()
	defer h.Auth.mutex.RUnlock()
	hook := node.TrafficLogger.(*HookServer)
	if v, ok := hook.Counter.Load(tag); ok {
		c := v.(*counter.TrafficCounter)
		c.Counters.Range(func(key, value interface{}) bool {
			uuid := key.(string)
			traffic := value.(*counter.TrafficStorage)
			up := traffic.UpCounter.Load()
			down := traffic.DownCounter.Load()
			if up+down > hook.ReportMinTrafficBytes {
				if reset {
					up, down = traffic.Read(true)
				}
				if h.Auth.usersMap[tag][uuid] == 0 {
					c.Delete(uuid)
					return true
				}
				trafficSlice = append(trafficSlice, panel.UserTraffic{
					UID:      h.Auth.usersMap[tag][uuid],
					Upload:   up,
					Download: down,
				})
			}
			return true
		})
		if len(trafficSlice) == 0 {
			return nil, nil
		}
		return trafficSlice, nil
	}
	return nil, nil
}

func (h *Hysteria2) DrainUserTraffic(tag string, users []panel.UserInfo) ([]panel.UserTraffic, error) {
	node, ok := h.node(tag)
	if !ok {
		return nil, nil
	}
	h.Auth.mutex.RLock()
	defer h.Auth.mutex.RUnlock()
	return h.drainNodeTraffic(tag, users, node), nil
}

func (h *Hysteria2) drainNodeTraffic(tag string, users []panel.UserInfo, node Hysteria2node) []panel.UserTraffic {
	hook := node.TrafficLogger.(*HookServer)
	v, ok := hook.Counter.Load(tag)
	if !ok {
		return nil
	}
	c := v.(*counter.TrafficCounter)
	var filter map[string]struct{}
	if len(users) > 0 {
		filter = make(map[string]struct{}, len(users))
		for i := range users {
			filter[users[i].Uuid] = struct{}{}
		}
	}
	trafficSlice := make([]panel.UserTraffic, 0)
	c.Counters.Range(func(key, value interface{}) bool {
		uuid := key.(string)
		if filter != nil {
			if _, match := filter[uuid]; !match {
				return true
			}
		}
		uid := h.Auth.usersMap[tag][uuid]
		if uid == 0 {
			return true
		}
		up, down := value.(*counter.TrafficStorage).Read(true)
		if up+down > 0 {
			trafficSlice = append(trafficSlice, panel.UserTraffic{
				UID:      uid,
				Upload:   up,
				Download: down,
			})
		}
		return true
	})
	if len(trafficSlice) == 0 {
		return nil
	}
	return trafficSlice
}
