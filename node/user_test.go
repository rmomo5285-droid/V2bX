package node

import (
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
)

func TestCompareUserListDetectsEveryEnforcementField(t *testing.T) {
	base := panel.UserInfo{Id: 1, Uuid: "user-a", SpeedLimit: 10, DeviceLimit: 2}
	identityTests := []struct {
		name string
		user panel.UserInfo
	}{
		{name: "id", user: panel.UserInfo{Id: 2, Uuid: "user-a", SpeedLimit: 10, DeviceLimit: 2}},
		{name: "uuid", user: panel.UserInfo{Id: 1, Uuid: "user-b", SpeedLimit: 10, DeviceLimit: 2}},
	}
	for _, test := range identityTests {
		t.Run(test.name, func(t *testing.T) {
			deleted, added, modified := compareUserList([]panel.UserInfo{base}, []panel.UserInfo{test.user})
			if len(deleted) != 1 || deleted[0] != base || len(added) != 1 || added[0] != test.user || len(modified) != 0 {
				t.Fatalf("unexpected diff: deleted=%#v added=%#v modified=%#v", deleted, added, modified)
			}
		})
	}
	limitTests := []struct {
		name string
		user panel.UserInfo
	}{
		{name: "speed", user: panel.UserInfo{Id: 1, Uuid: "user-a", SpeedLimit: 20, DeviceLimit: 2}},
		{name: "device", user: panel.UserInfo{Id: 1, Uuid: "user-a", SpeedLimit: 10, DeviceLimit: 3}},
	}
	for _, test := range limitTests {
		t.Run(test.name, func(t *testing.T) {
			deleted, added, modified := compareUserList([]panel.UserInfo{base}, []panel.UserInfo{test.user})
			if len(deleted) != 0 || len(added) != 0 || len(modified) != 1 || modified[0] != test.user {
				t.Fatalf("unexpected diff: deleted=%#v added=%#v modified=%#v", deleted, added, modified)
			}
		})
	}
}

func TestCompareUserListDoesNotBuildAmbiguousStringKeys(t *testing.T) {
	old := []panel.UserInfo{{Id: 1, Uuid: "user1", SpeedLimit: 23}}
	newUsers := []panel.UserInfo{{Id: 1, Uuid: "user12", SpeedLimit: 3}}
	deleted, added, modified := compareUserList(old, newUsers)
	if len(deleted) != 1 || len(added) != 1 || len(modified) != 0 {
		t.Fatalf("ambiguous users were treated as equal: deleted=%#v added=%#v modified=%#v", deleted, added, modified)
	}
}
