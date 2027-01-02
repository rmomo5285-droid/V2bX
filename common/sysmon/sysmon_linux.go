//go:build linux

package sysmon

import (
	"bytes"
	"math"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const (
	linuxClkTck       = 100.0
	cpuSampleMinDelta = 5 * time.Second
)

var (
	cpuMu      sync.Mutex
	prevTicks  uint64
	prevSample time.Time
	lastCPUPct float32
)

func snapshot() Metrics {
	m := Metrics{
		Goroutines: uint32(runtime.NumGoroutine()),
		ProcMemMB:  readRSSMiB(),
		ProcCPUPct: readCPUPct(),
	}
	return m
}

func readRSSMiB() uint32 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := bytes.Fields(data)
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(string(fields[1]), 10, 64)
	if err != nil {
		return 0
	}
	rssBytes := pages * uint64(os.Getpagesize())
	return uint32(rssBytes / (1024 * 1024))
}

func readCPUPct() float32 {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	endComm := bytes.LastIndexByte(data, ')')
	if endComm < 0 || endComm+2 >= len(data) {
		return 0
	}
	fields := bytes.Fields(data[endComm+2:])
	// After comm ')': field 0=state, ..., 11=utime, 12=stime
	if len(fields) <= 12 {
		return 0
	}
	utime, err1 := strconv.ParseUint(string(fields[11]), 10, 64)
	stime, err2 := strconv.ParseUint(string(fields[12]), 10, 64)
	if err1 != nil || err2 != nil {
		return 0
	}
	total := utime + stime
	now := time.Now()

	cpuMu.Lock()
	defer cpuMu.Unlock()
	if prevSample.IsZero() {
		prevTicks = total
		prevSample = now
		return 0
	}
	elapsed := now.Sub(prevSample)
	if elapsed < cpuSampleMinDelta {
		return lastCPUPct
	}
	deltaTicks := int64(total - prevTicks)
	prevTicks = total
	prevSample = now
	if elapsed <= 0 || deltaTicks < 0 {
		return lastCPUPct
	}
	pct := (float64(deltaTicks) / linuxClkTck) / elapsed.Seconds() * 100.0
	if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 {
		return lastCPUPct
	}
	if maxPct := float64(runtime.NumCPU()) * 100.0; maxPct > 0 && pct > maxPct {
		pct = maxPct
	}
	lastCPUPct = float32(math.Round(pct*10) / 10)
	return lastCPUPct
}
