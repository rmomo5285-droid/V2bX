package limiter

import (
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/accesslog"
)

const (
	defaultRecentDeviceTTL   = 90 * time.Second
	defaultDeviceSoftLRUIdle = 25 * time.Second
	defaultDeviceQualifyAge  = 10 * time.Second
)

var speedtestExemptDomains = map[string]struct{}{
	"ooklaserver.net":      {},
	"speed.cloudflare.com": {},
}

// IsDeviceLimitExemptTarget reports whether destination is a connectivity probe
// or speedtest endpoint that must not occupy a device slot or trigger device_limit.
func IsDeviceLimitExemptTarget(destination string) bool {
	host, _ := splitDestination(destination)
	if host == "" {
		return false
	}
	if accesslog.IsDefaultProbeDomain(host) {
		return true
	}
	return matchDomainSuffixMap(speedtestExemptDomains, host)
}

func normalizeDeviceSlotKey(addr netip.Addr) string {
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	if addr.Is6() {
		return netip.PrefixFrom(addr, 56).Masked().String()
	}
	return addr.String()
}

type deviceKey struct{ user, ip string }
type deviceState struct {
	uid, refs  int
	qualified  bool
	createdAt  time.Time
	lastActive atomic.Int64
}

// recentDevices remembers recently closed prefix slots per user for 90s so
// normal reconnects and CGNAT/Wi-Fi handoffs do not trip stale panel counts.
type recentDevices struct {
	users map[string]map[string]time.Time
	total int
}

func (r *recentDevices) remove(user string) {
	if m := r.users[user]; m != nil {
		r.total -= len(m)
		delete(r.users, user)
	}
}

func (r *recentDevices) pruneExpired(now time.Time) {
	for user, slots := range r.users {
		for slot, expires := range slots {
			if !now.Before(expires) {
				delete(slots, slot)
				r.total--
			}
		}
		if len(slots) == 0 {
			delete(r.users, user)
		}
	}
}

func (r *recentDevices) remember(key deviceKey, maxPerUser int, now time.Time) {
	if maxPerUser < 4 {
		maxPerUser = 4
	}
	if r.total >= defaultMaxTrackedUsers {
		r.pruneExpired(now)
		if r.total >= defaultMaxTrackedUsers {
			for u := range r.users {
				r.remove(u)
				break
			}
		}
	}
	if r.users == nil {
		r.users = make(map[string]map[string]time.Time)
	}
	slots := r.users[key.user]
	if slots == nil {
		slots = make(map[string]time.Time, 4)
		r.users[key.user] = slots
	}
	if _, exists := slots[key.ip]; !exists {
		if len(slots) >= maxPerUser {
			var oldestKey string
			var oldestTime time.Time
			for k, exp := range slots {
				if oldestKey == "" || exp.Before(oldestTime) {
					oldestKey, oldestTime = k, exp
				}
			}
			if oldestKey != "" {
				delete(slots, oldestKey)
				r.total--
			}
		}
		r.total++
	}
	slots[key.ip] = now.Add(defaultRecentDeviceTTL)
}

func (r *recentDevices) contains(key deviceKey, now time.Time) bool {
	slots := r.users[key.user]
	if slots == nil {
		return false
	}
	exp, ok := slots[key.ip]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(slots, key.ip)
		r.total--
		if len(slots) == 0 {
			delete(r.users, key.user)
		}
		return false
	}
	return true
}

// DeviceLease represents one accepted connection/session. Multiple connections
// from one source prefix share an entry; snapshots never consume that entry.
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

// AdmitDevice checks the per-user device cap (with /24 + /56 grouping, grace slot,
// and soft-LRU eviction of stale idle slots) and reserves the slot atomically.
func (l *Limiter) AdmitDevice(user, source string) (*DeviceLease, bool) {
	return l.acquireDevice(user, source, true)
}

// AdmitDeviceForTarget skips device admission for connectivity probe and speedtest targets.
func (l *Limiter) AdmitDeviceForTarget(user, source, destination string) (*DeviceLease, bool) {
	if IsDeviceLimitExemptTarget(destination) {
		return nil, false
	}
	return l.acquireDevice(user, source, true)
}

func (l *Limiter) effectiveDeviceCap(deviceLimit int) int {
	if deviceLimit <= 0 {
		return 0
	}
	if l.DeviceLimitGrace > 0 {
		return deviceLimit + l.DeviceLimitGrace
	}
	return deviceLimit
}

func (l *Limiter) acquireDevice(user, source string, enforce bool) (*DeviceLease, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(source))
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
	slot := normalizeDeviceSlotKey(ip)
	key := deviceKey{user, slot}
	now := time.Now()
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	if enforce && !l.canAdmitDevice(key, info, 0, now) {
		if !l.trySoftEvictLRU(key.user, info.DeviceLimit, now) || !l.canAdmitDevice(key, info, 0, now) {
			return nil, true
		}
	}
	return &DeviceLease{limiter: l, user: user, key: key, state: l.addDevice(key, info.UID, now)}, false
}

func (l *Limiter) trySoftEvictLRU(user string, deviceLimit int, now time.Time) bool {
	cutoff := now.Add(-defaultDeviceSoftLRUIdle).UnixNano()
	var victimKey deviceKey
	var victimTime int64
	found := false
	for k, st := range l.devices {
		if k.user != user || st == nil {
			continue
		}
		last := st.lastActive.Load()
		if last <= cutoff && (!found || last < victimTime) {
			victimKey = k
			victimTime = last
			found = true
		}
	}
	if !found {
		return false
	}
	l.recentDevices.remember(victimKey, deviceLimit, now)
	delete(l.devices, victimKey)
	l.deviceCounts[user]--
	if l.deviceCounts[user] == 0 {
		delete(l.deviceCounts, user)
	}
	return true
}

func (l *Limiter) canAdmitDevice(key deviceKey, info *UserLimitInfo, replacing int, now time.Time) bool {
	capLimit := l.effectiveDeviceCap(info.DeviceLimit)
	if capLimit <= 0 || l.devices[key] != nil {
		return true
	}
	localCount := l.deviceCounts[key.user] - replacing
	panelCount := l.AliveList[info.UID] - replacing
	if localCount < capLimit && l.recentDevices.contains(key, now) {
		panelCount--
	}
	return max(localCount, panelCount) < capLimit
}

func (l *Limiter) addDevice(key deviceKey, uid int, now time.Time) *deviceState {
	if l.devices == nil {
		l.devices = make(map[deviceKey]*deviceState)
		l.deviceCounts = make(map[string]int)
	}
	state := l.devices[key]
	if state == nil {
		state = &deviceState{
			uid:       uid,
			qualified: l.OnlineMinTraffic <= 0,
			createdAt: now,
		}
		l.devices[key] = state
		l.deviceCounts[key.user]++
	}
	state.lastActive.Store(now.UnixNano())
	state.refs++
	return state
}

// Move transfers an existing lease to a new source prefix after an atomic device-limit check.
func (d *DeviceLease) Move(source string) bool {
	if d == nil {
		return false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(source))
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

	key := deviceKey{d.user, normalizeDeviceSlotKey(ip)}
	now := time.Now()
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	if d.state == nil || l.devices[d.key] != d.state {
		return false
	}
	if d.key == key {
		d.state.lastActive.Store(now.UnixNano())
		return true
	}
	replacing := 0
	if d.state.refs == 1 {
		replacing = 1
	}
	if !l.canAdmitDevice(key, info, replacing, now) {
		if !l.trySoftEvictLRU(d.user, info.DeviceLimit, now) || !l.canAdmitDevice(key, info, replacing, now) {
			return false
		}
	}
	d.release(false, info.DeviceLimit, now)
	d.key = key
	d.state = l.addDevice(key, info.UID, now)
	return true
}

func (d *DeviceLease) Close() {
	if d == nil {
		return
	}
	l := d.limiter
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	d.release(true, 4, time.Now())
}

func (d *DeviceLease) release(remember bool, maxRecent int, now time.Time) {
	if d.state == nil {
		return
	}
	l := d.limiter
	// A stale lease cannot decrement a deleted and re-added user's device.
	if l.devices[d.key] == d.state {
		d.state.refs--
		d.state.lastActive.Store(now.UnixNano())
		if d.state.refs == 0 {
			if remember {
				l.recentDevices.remember(d.key, maxRecent, now)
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
	slot := ip
	if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
		slot = normalizeDeviceSlotKey(addr)
	}
	l.onlineMu.Lock()
	defer l.onlineMu.Unlock()
	state := l.devices[deviceKey{user, slot}]
	return state != nil && state.refs > 0
}

// Preserve the per-user probe traffic gate, latching qualification until the
// last connection closes so quiet accounting periods do not hide live prefixes.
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
	now := time.Now()
	for _, state := range l.devices {
		if _, ok := qualified[state.uid]; ok {
			state.qualified = true
			continue
		}
		if !state.qualified && state.refs > 0 && !state.createdAt.IsZero() && now.Sub(state.createdAt) >= defaultDeviceQualifyAge {
			state.qualified = true
		}
	}
}
