package cmd

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
)

const (
	mib                 = int64(1 << 20)
	smallHostThreshold  = 1536 * mib
	tinyHostThreshold   = 384 * mib
	autoMemLimitFloor   = 256 * mib
	maxValidCgroupLimit = int64(1 << 60)
)

func computeAutoMemoryLimit(totalBytes int64) int64 {
	if totalBytes <= 0 {
		return 0
	}
	var limit int64
	if totalBytes <= smallHostThreshold {
		limit = totalBytes * 55 / 100
	} else {
		limit = totalBytes * 65 / 100
	}
	if totalBytes < tinyHostThreshold {
		capTiny := totalBytes * 60 / 100
		if limit > capTiny {
			limit = capTiny
		}
		return limit
	}
	if limit < autoMemLimitFloor {
		return autoMemLimitFloor
	}
	return limit
}

func parseCgroupLimitBytes(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v >= maxValidCgroupLimit {
		return 0
	}
	return v
}

func parseMemInfoTotalBytes(raw string) int64 {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kib, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kib <= 0 {
			return 0
		}
		return kib * 1024
	}
	return 0
}

func configureAutoMemoryLimit() {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return
	}
	total := detectEffectiveMemoryBytes()
	limit := computeAutoMemoryLimit(total)
	if limit <= 0 {
		return
	}
	debug.SetMemoryLimit(limit)
	log.WithFields(log.Fields{
		"total_mib": total >> 20,
		"limit_mib": limit >> 20,
	}).Info("Applied automatic GOMEMLIMIT")
}
