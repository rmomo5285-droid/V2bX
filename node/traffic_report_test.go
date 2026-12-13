package node

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/InazumaV/V2bX/limiter"
)

type trafficReportCore struct {
	reloadTestCore
	batches [][]panel.UserTraffic
	readErr error
}

func (c *trafficReportCore) GetUserTrafficSlice(_ string, reset bool) ([]panel.UserTraffic, error) {
	if !reset {
		return nil, errors.New("report did not reset counters")
	}
	if len(c.batches) == 0 {
		return nil, c.readErr
	}
	batch := c.batches[0]
	c.batches = c.batches[1:]
	return batch, c.readErr
}

func TestTrafficReportRetainsFailedBatchesAndMergesNewCounters(t *testing.T) {
	var reports []map[int][]int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/UniProxy/push" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		var body map[int][]int64
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		reports = append(reports, body)
		if len(reports) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte(`{"data":true}`))
	}))
	defer s.Close()
	api, err := panel.New(&conf.ApiConfig{APIHost: s.URL, NodeID: 1, NodeType: "hysteria2", Timeout: 1})
	if err != nil {
		t.Fatal(err)
	}
	core := &trafficReportCore{batches: [][]panel.UserTraffic{
		{{UID: 7, Upload: 100, Download: 200}},
		{{UID: 7, Upload: 30, Download: 40}, {UID: 8, Upload: 5, Download: 9}},
	}}
	c := &Controller{server: core, apiClient: api, limiter: &limiter.Limiter{}, tag: "retry"}
	if err := c.reportUserTrafficTask(); err != nil {
		t.Fatal(err)
	}
	if len(c.pendingTraffic) != 1 {
		t.Fatal("failed batch lost")
	}
	if err := c.reportUserTrafficTask(); err != nil {
		t.Fatal(err)
	}
	if len(c.pendingTraffic) != 2 {
		t.Fatal("new counters not retained")
	}
	// A core read failure must not prevent retrying an already drained batch.
	core.readErr = errors.New("temporary core read failure")
	if err := c.reportUserTrafficTask(); err != nil {
		t.Fatal(err)
	}
	if len(c.pendingTraffic) != 0 {
		t.Fatal("acknowledged batch was not cleared")
	}
	if err := c.reportUserTrafficTask(); err != nil {
		t.Fatal(err)
	}
	want := []map[int][]int64{
		{7: {100, 200}},
		{7: {130, 240}, 8: {5, 9}},
		{7: {130, 240}, 8: {5, 9}},
	}
	if !reflect.DeepEqual(reports, want) {
		t.Fatalf("reports = %#v, want %#v", reports, want)
	}
}

type drainableTestCore struct {
	trafficReportCore
	drained []panel.UserTraffic
}

func (c *drainableTestCore) DrainUserTraffic(_ string, _ []panel.UserInfo) ([]panel.UserTraffic, error) {
	out := c.drained
	c.drained = nil
	return out, nil
}

func TestControllerCloseFlushesResidualSubThresholdTraffic(t *testing.T) {
	var pushed []map[int][]int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[int][]int64
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		pushed = append(pushed, body)
		w.Write([]byte(`{"data":true}`))
	}))
	defer s.Close()
	api, err := panel.New(&conf.ApiConfig{APIHost: s.URL, NodeID: 1, NodeType: "vless", Timeout: 2})
	if err != nil {
		t.Fatal(err)
	}
	limiter.Init()
	core := &drainableTestCore{drained: []panel.UserTraffic{{UID: 42, Upload: 512, Download: 1024}}}
	c := &Controller{server: core, apiClient: api, limiter: &limiter.Limiter{}, tag: "close-flush", nodeAdded: true}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	want := []map[int][]int64{{42: {512, 1024}}}
	if !reflect.DeepEqual(pushed, want) {
		t.Fatalf("close did not flush residual traffic: got %#v, want %#v", pushed, want)
	}
}

func TestUnacknowledgedShutdownTrafficIsSavedAndReplayedAfterRestart(t *testing.T) {
	var failPush atomic.Bool
	failPush.Store(true)
	var pushed []map[int][]int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failPush.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var body map[int][]int64
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		pushed = append(pushed, body)
		w.Write([]byte(`{"data":true}`))
	}))
	defer s.Close()

	stateDir := t.TempDir()
	api1, err := panel.New(&conf.ApiConfig{APIHost: s.URL, NodeID: 1, NodeType: "vless", Timeout: 1})
	if err != nil {
		t.Fatal(err)
	}
	limiter.Init()
	core1 := &drainableTestCore{drained: []panel.UserTraffic{{UID: 99, Upload: 2048, Download: 4096}}}
	c1 := &Controller{
		server:          core1,
		apiClient:       api1,
		limiter:         &limiter.Limiter{},
		tag:             "node-vless-1",
		trafficStateDir: stateDir,
		nodeAdded:       true,
	}
	if err := c1.Close(); err == nil {
		t.Fatal("expected Close error when shutdown traffic push fails")
	}

	// Foreign node's pending file in shared directory must not be consumed.
	foreignPath := filepath.Join(stateDir, "pending-foreign.json")
	if err := os.WriteFile(foreignPath, []byte(`{"NodeTag":"other-node","Traffic":[{"UID":1,"Upload":10,"Download":20}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	api2, err := panel.New(&conf.ApiConfig{APIHost: s.URL, NodeID: 1, NodeType: "vless", Timeout: 1})
	if err != nil {
		t.Fatal(err)
	}
	core2 := &trafficReportCore{batches: [][]panel.UserTraffic{
		{{UID: 99, Upload: 100, Download: 200}},
	}}
	c2 := &Controller{
		server:          core2,
		apiClient:       api2,
		limiter:         &limiter.Limiter{},
		tag:             "node-vless-1",
		trafficStateDir: stateDir,
	}

	// First tick while Xboard is still down keeps pending file on disk.
	if err := c2.reportUserTrafficTask(); err != nil {
		t.Fatal(err)
	}
	// Xboard recovers: next tick replays saved shutdown file AND pushes new live traffic.
	failPush.Store(false)
	if err := c2.reportUserTrafficTask(); err != nil {
		t.Fatal(err)
	}

	want := []map[int][]int64{
		{99: {2048, 4096}},
		{99: {100, 200}},
	}
	if !reflect.DeepEqual(pushed, want) {
		t.Fatalf("replayed + live reports = %#v, want %#v", pushed, want)
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "pending-foreign.json" {
		t.Fatalf("expected only foreign node pending file to remain, got %v", entries)
	}
}
