package xray

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/anytls"
	"github.com/xtls/xray-core/proxy/tuic"
)

func (c *Xray) GetUserManager(tag string) (proxy.UserManager, error) {
	handler, err := c.ihm.GetHandler(context.Background(), tag)
	if err != nil {
		return nil, fmt.Errorf("no such inbound tag: %s", err)
	}
	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler %s is not implement proxy.GetInbound", tag)
	}
	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("handler %s is not implement proxy.UserManager", tag)
	}
	return userManager, nil
}

func (c *Xray) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	_, err := c.DelUsersWithTraffic(users, tag, info)
	return err
}

func (c *Xray) DelUsersWithTraffic(users []panel.UserInfo, tag string, _ *panel.NodeInfo) ([]panel.UserTraffic, error) {
	userManager, err := c.GetUserManager(tag)
	if err != nil {
		return nil, fmt.Errorf("get user manager error: %s", err)
	}
	c.users.mapLock.Lock()
	defer c.users.mapLock.Unlock()
	var traffic []panel.UserTraffic
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var retireErr error
	for _, user := range users {
		key := format.UserTag(tag, user.Uuid)
		if err := userManager.RemoveUser(context.Background(), key); err != nil {
			return traffic, errors.Join(retireErr, err)
		}
		if err := c.dispatcher.RetireUser(ctx, key); err != nil {
			retireErr = errors.Join(retireErr, fmt.Errorf("wait for Xray user traffic: %w", err))
			continue
		}
		if v, ok := c.dispatcher.Counter.Load(tag); ok {
			up, down := v.(*counter.TrafficCounter).Take(key)
			if uid := c.users.uidMap[key]; uid > 0 && up+down > 0 {
				traffic = append(traffic, panel.UserTraffic{UID: uid, Upload: up, Download: down})
			}
		}
		delete(c.users.uidMap, key)
	}
	return traffic, retireErr
}

func (x *Xray) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	trafficSlice := make([]panel.UserTraffic, 0)
	x.users.mapLock.RLock()
	defer x.users.mapLock.RUnlock()
	if v, ok := x.dispatcher.Counter.Load(tag); ok {
		c := v.(*counter.TrafficCounter)
		c.Counters.Range(func(key, value interface{}) bool {
			email := key.(string)
			traffic := value.(*counter.TrafficStorage)
			up := traffic.UpCounter.Load()
			down := traffic.DownCounter.Load()
			if up+down > x.nodeReportMinTrafficBytes[tag] {
				if reset {
					up, down = traffic.Read(true)
				}
				if x.users.uidMap[email] == 0 {
					c.Delete(email)
					return true
				}
				trafficSlice = append(trafficSlice, panel.UserTraffic{
					UID:      x.users.uidMap[email],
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

func (x *Xray) DrainUserTraffic(tag string, users []panel.UserInfo) ([]panel.UserTraffic, error) {
	x.users.mapLock.RLock()
	defer x.users.mapLock.RUnlock()
	v, ok := x.dispatcher.Counter.Load(tag)
	if !ok {
		return nil, nil
	}
	c := v.(*counter.TrafficCounter)
	var filter map[string]struct{}
	if len(users) > 0 {
		filter = make(map[string]struct{}, len(users))
		for i := range users {
			filter[format.UserTag(tag, users[i].Uuid)] = struct{}{}
		}
	}
	trafficSlice := make([]panel.UserTraffic, 0)
	c.Counters.Range(func(key, value interface{}) bool {
		email := key.(string)
		if filter != nil {
			if _, match := filter[email]; !match {
				return true
			}
		}
		uid := x.users.uidMap[email]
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

func (c *Xray) AddUsers(p *vCore.AddUsersParams) (added int, err error) {
	if p.NodeInfo.Type == "shadowsocks" && p.Shadowsocks.ServerKey != "" {
		keyLength := 32
		if p.Shadowsocks.Cipher == "2022-blake3-aes-128-gcm" {
			keyLength = 16
		}
		for _, user := range p.Users {
			if len(user.Uuid) < keyLength {
				return 0, fmt.Errorf("SS2022 password must contain at least %d bytes", keyLength)
			}
		}
	}
	c.users.mapLock.Lock()
	defer c.users.mapLock.Unlock()
	for i := range p.Users {
		c.users.uidMap[format.UserTag(p.Tag, p.Users[i].Uuid)] = p.Users[i].Id
	}
	var users []*protocol.User
	switch p.NodeInfo.Type {
	case "vmess":
		users = buildVmessUsers(p.Tag, p.Users)
	case "vless":
		users = buildVlessUsers(p.Tag, p.Users, p.VAllss.Flow)
	case "trojan":
		users = buildTrojanUsers(p.Tag, p.Users)
	case "shadowsocks":
		users = buildSSUsers(p.Tag,
			p.Users,
			p.Shadowsocks.Cipher,
			p.Shadowsocks.ServerKey)
	case "anytls":
		users = buildAnyTLSUsers(p.Tag, p.Users)
	case "tuic":
		users = buildTuicUsers(p.Tag, p.Users)
	default:
		return 0, fmt.Errorf("unsupported node type: %s", p.NodeInfo.Type)
	}
	man, err := c.GetUserManager(p.Tag)
	if err != nil {
		return 0, fmt.Errorf("get user manager error: %s", err)
	}
	for _, u := range users {
		mUser, err := u.ToMemoryUser()
		if err != nil {
			return 0, err
		}
		err = man.AddUser(context.Background(), mUser)
		if err != nil {
			return 0, err
		}
		if err := c.dispatcher.ActivateUser(mUser); err != nil {
			return 0, fmt.Errorf("activate Xray user: %w", err)
		}
	}
	return len(users), nil
}

func buildAnyTLSUsers(tag string, userInfo []panel.UserInfo) []*protocol.User {
	users := make([]*protocol.User, len(userInfo))
	for i := range userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: format.UserTag(tag, userInfo[i].Uuid),
			Account: serial.ToTypedMessage(&anytls.Account{
				Password: userInfo[i].Uuid,
			}),
		}
	}
	return users
}

func buildTuicUsers(tag string, userInfo []panel.UserInfo) []*protocol.User {
	users := make([]*protocol.User, len(userInfo))
	for i := range userInfo {
		users[i] = &protocol.User{
			Level: 0,
			Email: format.UserTag(tag, userInfo[i].Uuid),
			Account: serial.ToTypedMessage(&tuic.Account{
				Uuid:     userInfo[i].Uuid,
				Password: userInfo[i].Uuid,
			}),
		}
	}
	return users
}
