package limiter

import (
	"container/list"
	"net/netip"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/accesslog"
)

type deviceKey struct{ user, ip string }
type deviceState struct {
	uid, refs int
	qualified bool
}

// The panel reports aggregate counts, which can still include a just-closed
// local connection. Remember one last IP per user briefly so normal reconnects
// do not fail until the next panel refresh. This never relaxes the local cap.
type recentDevice struct {
	key     deviceKey
	expires time.Time
}

type recentDevices struct {
	users map[string]*list.Element
	order list.List
}

func (r *recentDevices) remove(user string) {
	if element := r.users[user]; element != nil {
		delete(r.users, user)
		r.order.Remove(element)
	}
}

func (r *recentDevices) remember(key deviceKey, now time.Time) {
	for oldest := r.order.Front(); oldest != nil; oldest = r.order.Front() {
		if now.Before(oldest.Value.(recentDevice).expires) {
			break
		}
		r.remove(oldest.Value.(recentDevice).key.user)
	}
	r.remove(key.user)
	if r.users == nil {
		r.users = make(map[string]*list.Element)
	}
	if len(r.users) >= defaultMaxTrackedUsers {
		r.remove(r.order.Front().Value.(recentDevice).key.user)
	}
	r.users[key.user] = r.order.PushBack(recentDevice{key: key, expires: now.Add(time.Minute)})
}

func (r *recentDevices) contains(key deviceKey, now time.Time) bool {
	if element := r.users[key.user]; element != nil {
		device := element.Value.(recentDevice)
		if !now.Before(device.expires) {
			r.remove(key.user)
			return false
		}
		return device.key == key
	}
	return false
}

// DeviceLease represents one accepted connection/session. Multiple connections
// from one source IP share an entry; snapshots never consume that entry.
type DeviceLease struct {
	limiter *Limiter
	user    string
	key     deviceKey
	state   *deviceState
}

func (l *Limiter) AcquireDevice(user, source string) *DeviceLease {
	lease, _ := l.acquireDevice(user, source, false)
	return lease
}

// AdmitDevice checks the per-user device cap and reserves the source IP in one operation.
func (l *Limiter) AdmitDevice(user, source string) (*DeviceLease, bool) {
	return l.acquireDevice(user, source, true)
}

func (l *Limiter) acquireDevice(user, source string, enforce bool) (*DeviceLease, bool) {
	ip, err := netip.ParseAddr(source)
	if err != nil {
		return nil, enforce
	}
	l.userStateMu.RLock()
	defer l.userStateMu.RUnlock()
	v, ok := l.UserLimitInfo.Load(user)
	if !ok {
		return nil, true
	}
	info := v.(*UserLimitInfo)
	info.mu.Lock()
	defer info.mu.Unlock()
	key := deviceKey{user, ip.WithZone("").Unmap().String()}
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	if enforce && !l.canAdmitDevice(key, info, 0) {
		return nil, true
	}
	return &DeviceLease{limiter: l, user: user, key: key, state: l.addDevice(key, info.UID)}, false
}

func (l *Limiter) canAdmitDevice(key deviceKey, info *UserLimitInfo, replacing int) bool {
	if info.DeviceLimit <= 0 || l.devices[key] != nil {
		return true
	}
	localCount := l.deviceCounts[key.user] - replacing
	panelCount := l.AliveList[info.UID] - replacing
	if localCount < info.DeviceLimit && l.recentDevices.contains(key, time.Now()) {
		panelCount--
	}
	return max(localCount, panelCount) < info.DeviceLimit
}

func (l *Limiter) addDevice(key deviceKey, uid int) *deviceState {
	if l.devices == nil {
		l.devices = make(map[deviceKey]*deviceState)
		l.deviceCounts = make(map[string]int)
	}
	state := l.devices[key]
	if state == nil {
		state = &deviceState{uid: uid, qualified: l.OnlineMinTraffic <= 0}
		l.devices[key] = state
		l.deviceCounts[key.user]++
	}
	state.refs++
	return state
}

// Move transfers an existing lease to a new IP after an atomic device-limit check.
func (d *DeviceLease) Move(source string) bool {
	if d == nil {
		return false
	}
	ip, err := netip.ParseAddr(source)
	if err != nil {
		return false
	}
	l := d.limiter
	l.userStateMu.RLock()
	defer l.userStateMu.RUnlock()
	value, ok := l.UserLimitInfo.Load(d.user)
	if !ok {
		return false
	}
	info := value.(*UserLimitInfo)
	info.mu.Lock()
	defer info.mu.Unlock()

	key := deviceKey{d.user, ip.WithZone("").Unmap().String()}
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	if d.state == nil || l.devices[d.key] != d.state {
		return false
	}
	if d.key == key {
		return true
	}
	replacing := 0
	if d.state.refs == 1 {
		replacing = 1
	}
	if !l.canAdmitDevice(key, info, replacing) {
		return false
	}
	d.release(false)
	d.key = key
	d.state = l.addDevice(key, info.UID)
	return true
}

func (d *DeviceLease) Close() {
	if d == nil {
		return
	}
	d.limiter.onlineMu.Lock()
	defer d.limiter.onlineMu.Unlock()
	d.release(true)
}

func (d *DeviceLease) release(remember bool) {
	if d.state == nil {
		return
	}
	l := d.limiter
	// A stale lease cannot decrement a deleted and re-added user's device.
	if l.devices[d.key] == d.state {
		d.state.refs--
		if d.state.refs == 0 {
			if remember {
				l.recentDevices.remember(d.key, time.Now())
			}
			delete(l.devices, d.key)
			l.deviceCounts[d.user]--
			if l.deviceCounts[d.user] == 0 {
				delete(l.deviceCounts, d.user)
			}
		}
	}
	d.state = nil
}

func (l *Limiter) RecordAccess(user, source, network, target string) {
	l.RecordAccessDetail(user, source, network, target, accesslog.Details{})
}

func (l *Limiter) AddActiveConn(network string, delta int32) {
	if l == nil {
		return
	}
	switch network {
	case "tcp":
		l.activeTCP.Add(delta)
	case "udp":
		l.activeUDP.Add(delta)
	}
}

func (l *Limiter) ActiveConnCounts() (tcp, udp uint32) {
	if l == nil {
		return 0, 0
	}
	if v := l.activeTCP.Load(); v > 0 {
		tcp = uint32(v)
	}
	if v := l.activeUDP.Load(); v > 0 {
		udp = uint32(v)
	}
	return tcp, udp
}

func (l *Limiter) OnlineUserCount() uint32 {
	if l == nil {
		return 0
	}
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	if len(l.devices) == 0 {
		return 0
	}
	uids := make(map[int]struct{}, len(l.devices))
	for _, state := range l.devices {
		if state != nil && state.uid > 0 && state.refs > 0 {
			uids[state.uid] = struct{}{}
		}
	}
	return uint32(len(uids))
}

func (l *Limiter) RecordAccessDetail(user, source, network, target string, d accesslog.Details) {
	if !accesslog.Enabled() || l == nil || l.NodeID == 0 {
		return
	}
	v, ok := l.UserLimitInfo.Load(user)
	if !ok {
		return
	}
	if d.EntryTag == "" && l.EntryTag != "" {
		d.EntryTag = l.EntryTag
	}
	event, ok := accesslog.NewDetailedEvent(l.NodeID, v.(*UserLimitInfo).UID, source, network, target, d)
	if ok {
		accesslog.Record(event)
	}
}

func (l *Limiter) ActiveDeviceSnapshot() map[int][]string {
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	result := make(map[int][]string)
	for key, state := range l.devices {
		if state.refs > 0 && state.qualified {
			result[state.uid] = append(result[state.uid], key.ip)
		}
	}
	return result
}

func (l *Limiter) hasActiveDevice(user, ip string) bool {
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	state := l.devices[deviceKey{user, ip}]
	return state != nil && state.refs > 0
}

// Preserve the per-user probe traffic gate, latching qualification until the
// last connection closes so quiet accounting periods do not hide live IPs.
func (l *Limiter) QualifyOnlineDevices(traffic []panel.UserTraffic) {
	if l.OnlineMinTraffic <= 0 {
		return
	}
	qualified := make(map[int]struct{})
	for _, t := range traffic {
		if t.Upload+t.Download >= l.OnlineMinTraffic {
			qualified[t.UID] = struct{}{}
		}
	}
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	for _, state := range l.devices {
		if _, ok := qualified[state.uid]; ok {
			state.qualified = true
		}
	}
}
