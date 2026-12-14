package limiter

import (
	"fmt"
	"sync"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
)

func onlineFixture(t *testing.T) *Limiter {
	t.Helper()
	Init()
	l := AddLimiter("online", &conf.LimitConfig{}, []panel.UserInfo{{Id: 7, Uuid: "u"}, {Id: 8, Uuid: "v"}}, nil)
	t.Cleanup(func() { DeleteLimiter("online") })
	return l
}

func TestActiveDevicesSurviveRepeatedReportWindows(t *testing.T) {
	l := onlineFixture(t)
	a := l.AcquireDevice("online|u", "198.51.100.1")
	b := l.AcquireDevice("online|u", "198.51.100.1")
	c := l.AcquireDevice("online|u", "2001:db8::1")
	for i := 0; i < 12; i++ {
		l.GetOnlineDevice()
		if len(l.ActiveDeviceSnapshot()[7]) != 2 {
			t.Fatal("live devices disappeared between reports")
		}
	}
	a.Close()
	a.Close()
	if len(l.ActiveDeviceSnapshot()[7]) != 2 {
		t.Fatal("one of two same-IP connections removed the IP")
	}
	b.Close()
	if len(l.ActiveDeviceSnapshot()[7]) != 1 {
		t.Fatal("last reference not released")
	}
	c.Close()
	if len(l.ActiveDeviceSnapshot()) != 0 || len(l.devices) != 0 {
		t.Fatal("closed entries retained")
	}
}

func TestOnlineThresholdLatchesUntilDisconnect(t *testing.T) {
	l := onlineFixture(t)
	l.OnlineMinTraffic = 1000
	d := l.AcquireDevice("online|u", "198.51.100.1")
	l.QualifyOnlineDevices([]panel.UserTraffic{{UID: 7, Upload: 50}})
	if len(l.ActiveDeviceSnapshot()) != 0 {
		t.Fatal("probe qualified")
	}
	l.QualifyOnlineDevices([]panel.UserTraffic{{UID: 7, Download: 2000}})
	l.QualifyOnlineDevices(nil)
	if len(l.ActiveDeviceSnapshot()[7]) != 1 {
		t.Fatal("quiet cycle removed qualified device")
	}
	d.Close()
	e := l.AcquireDevice("online|u", "198.51.100.1")
	defer e.Close()
	if len(l.ActiveDeviceSnapshot()) != 0 {
		t.Fatal("new connection inherited qualification")
	}
}

func TestKnownLiveIPCanOpenConnectionAfterReportWindow(t *testing.T) {
	l := onlineFixture(t)
	v, _ := l.UserLimitInfo.Load("online|u")
	v.(*UserLimitInfo).DeviceLimit = 1
	d := l.AcquireDevice("online|u", "198.51.100.1")
	defer d.Close()
	for i := 0; i < 3; i++ {
		l.GetOnlineDevice()
		if _, rejected := l.CheckLimit("online|u", "198.51.100.1", true, true); rejected {
			t.Fatal("existing live IP rejected after report window")
		}
	}
}

func TestDeletedUserAndStaleCloseCannotCorruptReplacement(t *testing.T) {
	l := onlineFixture(t)
	old := l.AcquireDevice("online|u", "198.51.100.1")
	l.UpdateUser("online", nil, []panel.UserInfo{{Id: 7, Uuid: "u"}})
	l.UpdateUser("online", []panel.UserInfo{{Id: 7, Uuid: "u"}}, nil)
	current := l.AcquireDevice("online|u", "198.51.100.1")
	old.Close()
	if len(l.ActiveDeviceSnapshot()[7]) != 1 {
		t.Fatal("stale close removed replacement")
	}
	current.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				d := l.AcquireDevice("online|u", "198.51.100.1")
				l.ActiveDeviceSnapshot()
				d.Close()
			}
		}()
	}
	wg.Wait()
	if len(l.devices) != 0 {
		t.Fatal("concurrent close retained state")
	}
}

func TestAdmitDeviceCombinesLocalAndPanelLimits(t *testing.T) {
	l := onlineFixture(t)
	l.UpdateUser("online", []panel.UserInfo{{Id: 7, Uuid: "u", DeviceLimit: 1}, {Id: 8, Uuid: "v", DeviceLimit: 1}}, nil)
	l.SetAliveList(map[int]int{8: 1})
	first, reject := l.AdmitDevice("online|u", "198.51.100.1")
	if reject || first == nil {
		t.Fatal("first device was rejected")
	}
	defer first.Close()

	same, reject := l.AdmitDevice("online|u", "::ffff:198.51.100.1")
	if reject || same == nil {
		t.Fatal("known device in mapped form was rejected")
	}
	defer same.Close()
	if lease, reject := l.AdmitDevice("online|u", "198.51.100.2"); !reject || lease != nil {
		t.Fatal("new device admitted above live local capacity")
	}
	if lease, reject := l.AdmitDevice("online|v", "198.51.100.1"); !reject || lease != nil {
		t.Fatal("new device admitted above panel capacity")
	}
	first.Close()
	if !same.Move("198.51.100.2") {
		t.Fatal("sole live lease could not move to a new IP")
	}
	if ips := l.ActiveDeviceSnapshot()[7]; len(ips) != 1 || ips[0] != "198.51.100.2" {
		t.Fatalf("device snapshot after migration: %v", ips)
	}
	same.Close()
	third, reject := l.AdmitDevice("online|u", "198.51.100.3")
	if reject || third == nil {
		t.Fatal("closed device retained capacity")
	}
	third.Close()
}

func TestAdmitDeviceReservesSingleSlotConcurrently(t *testing.T) {
	l := onlineFixture(t)
	l.UpdateUser("online", []panel.UserInfo{{Id: 7, Uuid: "u", DeviceLimit: 1}}, nil)
	const peers = 10
	start := make(chan struct{})
	reservations := make(chan *DeviceLease, peers)
	var wg sync.WaitGroup
	for n := 1; n <= peers; n++ {
		wg.Go(func() {
			<-start
			lease, reject := l.AdmitDevice("online|u", fmt.Sprintf("198.51.100.%d", n))
			if !reject && lease != nil {
				reservations <- lease
			}
		})
	}
	close(start)
	wg.Wait()
	close(reservations)
	accepted := 0
	for lease := range reservations {
		accepted++
		lease.Close()
	}
	if accepted != 1 {
		t.Fatalf("admitted %d distinct devices to a single slot", accepted)
	}
}

func TestAdmitDeviceReconnectsWhilePanelStillCountsClosedConnection(t *testing.T) {
	l := onlineFixture(t)
	l.UpdateUser("online", []panel.UserInfo{{Id: 7, Uuid: "u", DeviceLimit: 1}}, nil)
	first, reject := l.AdmitDevice("online|u", "198.51.100.1")
	if reject {
		t.Fatal("first connection rejected")
	}
	l.SetAliveList(map[int]int{7: 1})
	first.Close()
	reconnected, reject := l.AdmitDevice("online|u", "::ffff:198.51.100.1")
	if reject || reconnected == nil {
		t.Fatal("stale panel count rejected same-device reconnect")
	}
	if other, reject := l.AdmitDevice("online|u", "198.51.100.2"); !reject || other != nil {
		t.Fatal("reconnect grace relaxed local device cap")
	}
	reconnected.Close()
	if other, reject := l.AdmitDevice("online|u", "198.51.100.2"); !reject || other != nil {
		t.Fatal("reconnect grace admitted an unknown IP")
	}
	l.UpdateUser("online", nil, []panel.UserInfo{{Id: 7, Uuid: "u"}})
	l.UpdateUser("online", []panel.UserInfo{{Id: 7, Uuid: "u", DeviceLimit: 1}}, nil)
	l.SetAliveList(map[int]int{7: 1})
	if stale, reject := l.AdmitDevice("online|u", "198.51.100.1"); !reject || stale != nil {
		t.Fatal("deleted identity retained reconnect grace")
	}
}
