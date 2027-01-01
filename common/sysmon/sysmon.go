// Package sysmon provides lightweight, dependency-free process runtime metrics
// for control-plane heartbeat telemetry.
package sysmon

// Metrics holds a point-in-time snapshot of the current process.
type Metrics struct {
	ProcCPUPct float32
	ProcMemMB  uint32
	Goroutines uint32
}

// Snapshot returns current process CPU percentage (since the previous call),
// memory usage in MiB, and active goroutine count.
func Snapshot() Metrics {
	return snapshot()
}
