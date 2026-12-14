package telemetry

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
)

func TestTelemetryReporterDeliversNDJSONAndRejectsSharedEndpoint(t *testing.T) {
	if _, err := (accesslog.Config{
		Enabled:           true,
		Backend:           "ingest",
		Endpoint:          "https://logs.example.com/ingest",
		Username:          "writer",
		Password:          "secret",
		TelemetryEndpoint: "https://logs.example.com/ingest",
	}).ForTelemetry(); err == nil {
		t.Fatal("expected telemetry to reject reusing connection log ingest endpoint")
	}
	derived, err := (accesslog.Config{
		Enabled:  true,
		Backend:  "ingest",
		Endpoint: "https://logs.example.com/ingest",
		Username: "writer",
		Password: "secret",
	}).ForTelemetry()
	if err != nil || !derived.Enabled || derived.Endpoint != "https://logs.example.com/ingest-telemetry" {
		t.Fatalf("expected auto-derived ingest-telemetry endpoint, got %+v err=%v", derived, err)
	}

	var mu sync.Mutex
	var received []Event
	done := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "V2bX/telemetry" {
			t.Errorf("unexpected User-Agent: %s", r.Header.Get("User-Agent"))
		}
		scanner := bufio.NewScanner(r.Body)
		for scanner.Scan() {
			var ev Event
			if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
				t.Errorf("decode telemetry line: %v", err)
				continue
			}
			mu.Lock()
			received = append(received, ev)
			mu.Unlock()
		}
		done <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := accesslog.Config{
		Enabled:          true,
		Backend:          "clickhouse_http",
		Endpoint:         srv.URL,
		Database:         "default",
		Table:            "access_log",
		Username:         "writer",
		Password:         "secret",
		FlushInterval:    "100ms",
		RequestTimeout:   "2s",
		TelemetryEnabled: true,
		TelemetryTable:   "node_telemetry",
	}
	if err := Configure(cfg, "v0.1.3-security.9"); err != nil {
		t.Fatalf("Configure telemetry: %v", err)
	}
	t.Cleanup(Shutdown)

	if !Record(Event{
		EventID:       "inst1:1:42",
		EventType:     "usage",
		NodeID:        7,
		NodeType:      "hysteria2",
		CoreType:      "hy2",
		InstanceID:    "inst1",
		Sequence:      1,
		UserID:        42,
		UploadBytes:   1234,
		DownloadBytes: 5678,
		Version:       Version(),
	}) {
		t.Fatal("Record returned false")
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for telemetry delivery")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || received[0].UserID != 42 || received[0].UploadBytes != 1234 || received[0].DownloadBytes != 5678 || received[0].Version != "v0.1.3-security.9" {
		t.Fatalf("unexpected telemetry event: %+v", received)
	}
}
