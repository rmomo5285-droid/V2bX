package sysmon

import "testing"

func TestSnapshotReturnsBasicProcessMetrics(t *testing.T) {
	m1 := Snapshot()
	if m1.Goroutines == 0 {
		t.Fatalf("expected Goroutines > 0, got %+v", m1)
	}
	m2 := Snapshot()
	if m2.Goroutines == 0 {
		t.Fatalf("expected Goroutines > 0 on second snapshot, got %+v", m2)
	}
	if m2.ProcCPUPct < 0 {
		t.Fatalf("expected non-negative ProcCPUPct, got %+v", m2)
	}
}
