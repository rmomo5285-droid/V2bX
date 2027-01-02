//go:build linux

package cmd

import "os"

func detectEffectiveMemoryBytes() int64 {
	var cgroupLimit int64
	if raw, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		cgroupLimit = parseCgroupLimitBytes(string(raw))
	}
	if cgroupLimit == 0 {
		if raw, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
			cgroupLimit = parseCgroupLimitBytes(string(raw))
		}
	}
	var memTotal int64
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		memTotal = parseMemInfoTotalBytes(string(raw))
	}
	if cgroupLimit > 0 && memTotal > 0 {
		if cgroupLimit < memTotal {
			return cgroupLimit
		}
		return memTotal
	}
	if cgroupLimit > 0 {
		return cgroupLimit
	}
	return memTotal
}
