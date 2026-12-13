package sing

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/core"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
)

func (b *Sing) AddUsers(p *core.AddUsersParams) (added int, err error) {
	in, found := b.box.Inbound().Get(p.Tag)
	if !found {
		return 0, errors.New("the inbound not found")
	}
	b.users.mapLock.Lock()
	defer b.users.mapLock.Unlock()
	for i := range p.Users {
		b.users.uidMap[format.UserTag(p.Tag, p.Users[i].Uuid)] = p.Users[i].Id
	}
	switch p.NodeInfo.Type {
	case "vless":
		us := make([]option.VLESSUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.VLESSUser{
				Name: p.Users[i].Uuid,
				Flow: p.VAllss.Flow,
				UUID: p.Users[i].Uuid,
			}
		}
		err = in.(*vless.Inbound).AddUsers(us)
	case "vmess":
		us := make([]option.VMessUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.VMessUser{
				Name: p.Users[i].Uuid,
				UUID: p.Users[i].Uuid,
			}
		}
		err = in.(*vmess.Inbound).AddUsers(us)
	case "shadowsocks":
		us := make([]option.ShadowsocksUser, len(p.Users))
		for i := range p.Users {
			var password = p.Users[i].Uuid
			switch p.Shadowsocks.Cipher {
			case "2022-blake3-aes-128-gcm":
				if len(password) < 16 {
					return 0, errors.New("SS2022 password must contain at least 16 bytes")
				}
				password = base64.StdEncoding.EncodeToString([]byte(password[:16]))
			case "2022-blake3-aes-256-gcm":
				if len(password) < 32 {
					return 0, errors.New("SS2022 password must contain at least 32 bytes")
				}
				password = base64.StdEncoding.EncodeToString([]byte(password[:32]))
			}
			us[i] = option.ShadowsocksUser{
				Name:     p.Users[i].Uuid,
				Password: password,
			}
		}
		err = in.(*shadowsocks.MultiInbound).AddUsers(us)
	case "trojan":
		us := make([]option.TrojanUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.TrojanUser{
				Name:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
		}
		err = in.(*trojan.Inbound).AddUsers(us)
	case "tuic":
		us := make([]option.TUICUser, len(p.Users))
		id := make([]int, len(p.Users))
		for i := range p.Users {
			us[i] = option.TUICUser{
				Name:     p.Users[i].Uuid,
				UUID:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
			id[i] = p.Users[i].Id
		}
		err = in.(*tuic.Inbound).AddUsers(us, id)
	case "hysteria":
		us := make([]option.HysteriaUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.HysteriaUser{
				Name:       p.Users[i].Uuid,
				AuthString: p.Users[i].Uuid,
			}
		}
		err = in.(*hysteria.Inbound).AddUsers(us)
	case "hysteria2":
		us := make([]option.Hysteria2User, len(p.Users))
		id := make([]int, len(p.Users))
		for i := range p.Users {
			us[i] = option.Hysteria2User{
				Name:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
			id[i] = p.Users[i].Id
		}
		err = in.(*hysteria2.Inbound).AddUsers(us, id)
	case "anytls":
		us := make([]option.AnyTLSUser, len(p.Users))
		for i := range p.Users {
			us[i] = option.AnyTLSUser{
				Name:     p.Users[i].Uuid,
				Password: p.Users[i].Uuid,
			}
		}
		err = in.(*anytls.Inbound).AddUsers(us)
	}
	if err != nil {
		return 0, err
	}
	return len(p.Users), err
}

func (b *Sing) GetUserTraffic(tag, uuid string, reset bool) (up int64, down int64) {
	if v, ok := b.hookServer.counter.Load(tag); ok {
		c := v.(*counter.TrafficCounter)
		if v, ok := c.Counters.Load(uuid); ok {
			up, down = v.(*counter.TrafficStorage).Read(reset)
		}
		return
	}
	return 0, 0
}

func (b *Sing) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	trafficSlice := make([]panel.UserTraffic, 0)
	hook := b.hookServer
	b.users.mapLock.RLock()
	defer b.users.mapLock.RUnlock()
	if v, ok := hook.counter.Load(tag); ok {
		c := v.(*counter.TrafficCounter)
		c.Counters.Range(func(key, value interface{}) bool {
			uuid := key.(string)
			traffic := value.(*counter.TrafficStorage)
			up := traffic.UpCounter.Load()
			down := traffic.DownCounter.Load()
			if up+down > b.nodeReportMinTrafficBytes[tag] {
				if reset {
					up, down = traffic.Read(true)
				}
				if b.users.uidMap[format.UserTag(tag, uuid)] == 0 {
					c.Delete(uuid)
					return true
				}
				trafficSlice = append(trafficSlice, panel.UserTraffic{
					UID:      b.users.uidMap[format.UserTag(tag, uuid)],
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

func (b *Sing) DrainUserTraffic(tag string, users []panel.UserInfo) ([]panel.UserTraffic, error) {
	b.users.mapLock.RLock()
	defer b.users.mapLock.RUnlock()
	return b.drainUserTrafficLocked(tag, users)
}

func (b *Sing) drainUserTrafficLocked(tag string, users []panel.UserInfo) ([]panel.UserTraffic, error) {
	v, ok := b.hookServer.counter.Load(tag)
	if !ok {
		return nil, nil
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
		uid := b.users.uidMap[format.UserTag(tag, uuid)]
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
		return nil, nil
	}
	return trafficSlice, nil
}

type UserDeleter interface {
	DelUsers(uuid []string) error
}

func (b *Sing) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	_, err := b.DelUsersWithTraffic(users, tag, info)
	return err
}

func (b *Sing) DelUsersWithTraffic(users []panel.UserInfo, tag string, info *panel.NodeInfo) ([]panel.UserTraffic, error) {
	var del UserDeleter
	if i, found := b.box.Inbound().Get(tag); found {
		switch info.Type {
		case "vmess":
			del = i.(*vmess.Inbound)
		case "vless":
			del = i.(*vless.Inbound)
		case "shadowsocks":
			del = i.(*shadowsocks.MultiInbound)
		case "trojan":
			del = i.(*trojan.Inbound)
		case "tuic":
			del = i.(*tuic.Inbound)
		case "hysteria":
			del = i.(*hysteria.Inbound)
		case "hysteria2":
			del = i.(*hysteria2.Inbound)
		case "anytls":
			del = i.(*anytls.Inbound)
		}
	} else {
		return nil, errors.New("the inbound not found")
	}
	if del == nil {
		return nil, fmt.Errorf("node type %q does not support user removal", info.Type)
	}
	uuids := make([]string, len(users))
	for i, user := range users {
		uuids[i] = user.Uuid
	}
	b.users.mapLock.Lock()
	defer b.users.mapLock.Unlock()
	if err := del.DelUsers(uuids); err != nil {
		return nil, err
	}
	var traffic []panel.UserTraffic
	for _, user := range users {
		key := format.UserTag(tag, user.Uuid)
		b.hookServer.closeUserFlows(key)
		if v, ok := b.hookServer.counter.Load(tag); ok {
			up, down := v.(*counter.TrafficCounter).Take(user.Uuid)
			if uid := b.users.uidMap[key]; uid > 0 && up+down > 0 {
				traffic = append(traffic, panel.UserTraffic{UID: uid, Upload: up, Download: down})
			}
		}
		delete(b.users.uidMap, key)
	}
	return traffic, nil
}
