//go:build linux

package cmd

import (
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"

	log "github.com/sirupsen/logrus"
)

func startDiagSignalHandler() func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				dumpGoroutineSummary()
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

func dumpGoroutineSummary() {
	buf := make([]byte, 64*1024)
	var n int
	for len(buf) <= 4<<20 {
		n = runtime.Stack(buf, true)
		if n < len(buf) {
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	counts := make(map[string]int)
	blocks := strings.Split(string(buf[:n]), "\n\n")
	for _, block := range blocks {
		lines := strings.Split(block, "\n")
		if len(lines) < 2 {
			continue
		}
		sig := lines[1]
		if len(lines) >= 4 {
			sig = lines[1] + " <- " + lines[3]
		}
		counts[sig]++
	}
	type entry struct {
		sig   string
		count int
	}
	entries := make([]entry, 0, len(counts))
	for sig, c := range counts {
		entries = append(entries, entry{sig: sig, count: c})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].count > entries[j].count })
	limit := min(len(entries), 15)
	var sb strings.Builder
	for i := 0; i < limit; i++ {
		if i > 0 {
			sb.WriteString(" | ")
		}
		sb.WriteString(entries[i].sig)
		sb.WriteString(" x")
		sb.WriteString(itoaSimple(entries[i].count))
	}
	log.WithFields(log.Fields{
		"goroutines": runtime.NumGoroutine(),
		"groups":     len(entries),
		"top":        sb.String(),
	}).Warn("SIGUSR1 goroutine stack summary")
}

func itoaSimple(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
