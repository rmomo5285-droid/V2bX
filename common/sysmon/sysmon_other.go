//go:build !linux

package sysmon

import "runtime"

func snapshot() Metrics {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	memMB := (ms.HeapInuse + ms.StackInuse) / (1024 * 1024)
	return Metrics{
		ProcMemMB:  uint32(memMB),
		Goroutines: uint32(runtime.NumGoroutine()),
	}
}
