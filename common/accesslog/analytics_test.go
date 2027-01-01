package accesslog

import (
	"encoding/json"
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
	if got.BatchSize != 1000 || got.QueueCapacity != 20000 || got.FlushInterval != "30s" || got.ProbeMaxBytes != 65536 {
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

func TestStartedAtOmittedByDefaultWhileDurationPreserved(t *testing.T) {
	prev := defaultIncludeStartedAt.Load()
	defer defaultIncludeStartedAt.Store(prev)

	defaultIncludeStartedAt.Store(false)
	e, ok := NewDetailedEvent(1, 2, "198.51.100.1", "tcp", "example.com:443", Details{
		StartTime: time.Now().Add(-120 * time.Millisecond),
		Action:    "allow",
	})
	if !ok {
		t.Fatal("expected event")
	}
	if e.StartedAt != "" {
		t.Fatalf("expected StartedAt omitted by default, got %q", e.StartedAt)
	}
	if e.DurationMs == 0 {
		t.Fatal("expected DurationMs to remain computed from StartTime")
	}
	b, _ := json.Marshal(e)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if _, exists := m["started_at"]; exists {
		t.Fatalf("expected JSON to omit started_at, got %s", string(b))
	}

	defaultIncludeStartedAt.Store(true)
	e2, ok := NewDetailedEvent(1, 2, "198.51.100.1", "tcp", "example.com:443", Details{
		StartTime: time.Now().Add(-120 * time.Millisecond),
		Action:    "allow",
	})
	if !ok || e2.StartedAt == "" {
		t.Fatalf("expected StartedAt when IncludeStartedAt=true, got ok=%v started_at=%q", ok, e2.StartedAt)
	}
}

func TestProbeLogFilteringSafetyConditions(t *testing.T) {
	cfg := Config{
		Enabled:       true,
		Backend:       "ingest",
		Endpoint:      "https://analytics.example.com/ingest",
		Username:      "u",
		Password:      "p",
		QueueCapacity: 64,
		QueueMaxBytes: 1 << 20,
		BatchSize:     32,
		BatchMaxBytes: 64 << 10,
		FlushInterval: "30s",
	}
	cfg, err := cfg.Prepare()
	if err != nil {
		t.Fatal(err)
	}
	r := &Reporter{
		cfg:          cfg,
		probeDomains: buildProbeDomainSet(cfg),
		queue:        make(chan Event, 64),
	}

	for _, host := range defaultProbeDomains {
		ev := Event{Host: host, DestPort: 443, Action: "allow", UploadBytes: 512, DownloadBytes: 1024, DurationMs: 250}
		if r.Try(ev) {
			t.Fatalf("expected probe domain %s to be filtered", host)
		}
	}
	snap := r.Snapshot()
	if snap.Filtered != uint64(len(defaultProbeDomains)) || snap.Dropped != 0 || snap.Accepted != 0 {
		t.Fatalf("unexpected stats after probe drop: %+v", snap)
	}

	// Must NOT filter any of these safety cases.
	keepCases := []Event{
		{Host: "www.gstatic.com", DestPort: 443, Action: "reject", UploadBytes: 0, DownloadBytes: 0, DurationMs: 10},
		{Host: "www.gstatic.com", DestPort: 443, Action: "error", UploadBytes: 0, DownloadBytes: 0, DurationMs: 10},
		{Host: "www.gstatic.com", DestPort: 8443, Action: "allow", UploadBytes: 100, DownloadBytes: 100, DurationMs: 50},
		{Host: "www.gstatic.com", DestPort: 443, Action: "allow", UploadBytes: 40000, DownloadBytes: 25537, DurationMs: 100}, // 65537 > 64KiB
		{Host: "www.gstatic.com", DestPort: 443, Action: "allow", UploadBytes: 100, DownloadBytes: 100, DurationMs: 30001},     // > 30s
		{Host: "api.openai.com", DestPort: 443, Action: "allow", UploadBytes: 100, DownloadBytes: 100, DurationMs: 100},
	}
	for i, ev := range keepCases {
		if !r.Try(ev) {
			t.Fatalf("case %d (%+v) should NOT have been filtered", i, ev)
		}
	}

	// ExtraProbeDomains append & ProbeDomains override & KeepProbeLogs
	cfgExtra := cfg
	cfgExtra.ExtraProbeDomains = []string{"probe.custom.example."}
	rExtra := &Reporter{cfg: cfgExtra, probeDomains: buildProbeDomainSet(cfgExtra), queue: make(chan Event, 8)}
	if rExtra.Try(Event{Host: "probe.custom.example", DestPort: 80, Action: "allow", DurationMs: 50}) {
		t.Fatal("expected ExtraProbeDomains host to be filtered")
	}

	cfgKeep := cfg
	cfgKeep.KeepProbeLogs = true
	rKeep := &Reporter{cfg: cfgKeep, probeDomains: buildProbeDomainSet(cfgKeep), queue: make(chan Event, 8)}
	if !rKeep.Try(Event{Host: "www.gstatic.com", DestPort: 443, Action: "allow", DurationMs: 50}) {
		t.Fatal("expected KeepProbeLogs=true to retain probe log")
	}
}
