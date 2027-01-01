package telemetry

import (
	"encoding/json"
	"testing"
)

func TestEventIDOmittedWhenEmpty(t *testing.T) {
	ev := Event{
		EventType:     "usage",
		InstanceID:    "abc123",
		Sequence:      42,
		UserID:        7,
		UploadBytes:   100,
		DownloadBytes: 200,
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, exists := m["event_id"]; exists {
		t.Fatalf("expected event_id to be omitted when empty, got %s", string(b))
	}
	if m["instance_id"] != "abc123" || m["sequence"] != float64(42) || m["user_id"] != float64(7) {
		t.Fatalf("expected identity columns preserved, got %s", string(b))
	}
}
