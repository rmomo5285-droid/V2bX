package cmd

import (
	"runtime/debug"
	"testing"
)

func TestComputeAutoMemoryLimit(t *testing.T) {
	cases := []struct {
		total int64
		want  int64
	}{
		{0, 0},
		{-1, 0},
		{256 * mib, 256 * mib * 55 / 100},
		{512 * mib, 512 * mib * 55 / 100},
		{961 * mib, 961 * mib * 55 / 100},
		{1536 * mib, 1536 * mib * 55 / 100},
		{2048 * mib, 2048 * mib * 65 / 100},
		{4096 * mib, 4096 * mib * 65 / 100},
	}
	for _, tc := range cases {
		if got := computeAutoMemoryLimit(tc.total); got != tc.want {
			t.Fatalf("computeAutoMemoryLimit(%d MiB) = %d, want %d", tc.total>>20, got, tc.want)
		}
	}
}

func TestParseCgroupAndMemInfoLimits(t *testing.T) {
	if got := parseCgroupLimitBytes("max\n"); got != 0 {
		t.Fatalf("parseCgroupLimitBytes(max) = %d, want 0", got)
	}
	if got := parseCgroupLimitBytes("9223372036854771712\n"); got != 0 {
		t.Fatalf("parseCgroupLimitBytes(huge) = %d, want 0", got)
	}
	if got := parseCgroupLimitBytes("1073741824\n"); got != 1073741824 {
		t.Fatalf("parseCgroupLimitBytes(1GiB) = %d", got)
	}
	if got := parseMemInfoTotalBytes("MemTotal:        984064 kB\nMemFree: 123 kB\n"); got != 984064*1024 {
		t.Fatalf("parseMemInfoTotalBytes = %d, want %d", got, 984064*1024)
	}
}

func TestConfigureAutoMemoryLimitRespectsEnvOverride(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(prev)
	t.Setenv("GOMEMLIMIT", "400MiB")
	configureAutoMemoryLimit()
	if cur := debug.SetMemoryLimit(-1); cur != prev {
		t.Fatalf("configureAutoMemoryLimit modified limit despite GOMEMLIMIT env: %d != %d", cur, prev)
	}
}
