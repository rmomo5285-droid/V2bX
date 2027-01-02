package sysmon

import (
	"runtime"
	"testing"
)

func TestSnapshotReturnsBasicProcessMetrics(t *testing.T) {
	m1 := Snapshot()
	if m1.Goroutines == 0 {
		t.Fatalf("expected Goroutines > 0, got %+v", m1)
	}
	maxPct := float32(runtime.NumCPU() * 100)
	for i := 0; i < 5; i++ {
		m2 := Snapshot()
		if m2.Goroutines == 0 {
			t.Fatalf("expected Goroutines > 0 on snapshot %d, got %+v", i, m2)
		}
		if m2.ProcCPUPct < 0 || m2.ProcCPUPct > maxPct {
			t.Fatalf("ProcCPUPct out of bounds [0, %.0f]: %+v", maxPct, m2)
		}
	}
}
