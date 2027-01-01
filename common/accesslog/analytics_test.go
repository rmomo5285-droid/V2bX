package accesslog

import (
	"testing"
	"time"
)

func TestPrepareAcceptsPanelRecommendedBatchLimits(t *testing.T) {
	cfg := Config{
		Enabled:       true,
		Backend:       "ingest",
		Endpoint:      "https://analytics.example.com/ingest",
		Username:      "node",
		Password:      "secret",
		QueueCapacity: 20000,
		QueueMaxBytes: 16777216,
		BatchSize:     1000,
		BatchMaxBytes: 1048576,
		FlushInterval: "30s",
		EntryTag:      "sh-iepl-01",
	}
	got, err := cfg.Prepare()
	if err != nil {
		t.Fatalf("expected panel recommended config to pass Prepare: %v", err)
	}
	if got.BatchSize != 1000 || got.QueueCapacity != 20000 || got.FlushInterval != "30s" {
		t.Fatalf("unexpected prepared config: %+v", got)
	}
}

func TestNewDetailedEventPopulatesNewAnalyticsFieldsAndFallbackEntryTag(t *testing.T) {
	prev := defaultEntryTag.Load()
	defaultEntryTag.Store("global-entry")
	defer func() {
		if prev == nil {
			defaultEntryTag.Store("")
		} else {
			defaultEntryTag.Store(prev)
		}
	}()

	e, ok := NewDetailedEvent(12, 34, "198.51.100.10", "tcp", "example.com:443", Details{
		StartTime:      time.Now().Add(-50 * time.Millisecond),
		Action:         "allow",
		CoreType:       "xray",
		DialMs:         18,
		CloseReason:    "Client_Reset",
		TrafficTracked: true,
	})
	if !ok {
		t.Fatal("expected event to be created")
	}
	if e.DialMs != 18 || e.CloseReason != "client_reset" || e.EntryTag != "global-entry" {
		t.Fatalf("unexpected analytics fields: dial_ms=%d close_reason=%q entry_tag=%q", e.DialMs, e.CloseReason, e.EntryTag)
	}

	e2, ok := NewDetailedEvent(12, 34, "198.51.100.10", "tcp", "example.com:443", Details{
		Action:      "allow",
		CoreType:    "hy2",
		EntryTag:    "node-override",
		CloseReason: "normal_eof",
	})
	if !ok || e2.EntryTag != "node-override" {
		t.Fatalf("expected per-node EntryTag override, got ok=%v tag=%q", ok, e2.EntryTag)
	}
}
