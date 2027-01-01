package node

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/common/sysmon"
	"github.com/InazumaV/V2bX/common/telemetry"
)

// This state is independent of trafficReportMu. A stuck Xboard request must not
// suppress the heartbeat or block another control-plane telemetry operation.
type nodeTelemetry struct {
	mu                             sync.Mutex
	instance                       string
	sequence                       uint64
	previous                       time.Time
	pendingUsers                   uint32
	pendingUpload, pendingDownload uint64
	savedFiles                     uint32
	savedScanError                 uint8
}

func (c *Controller) telemetryBaseLocked() telemetry.Event {
	if c.telemetry.instance == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			panic("cannot create telemetry identity")
		}
		c.telemetry.instance = hex.EncodeToString(id[:])
		c.telemetry.previous = time.Now().UTC()
	}
	e := telemetry.Event{NodeID: c.apiClient.NodeId, NodeType: c.apiClient.NodeType, InstanceID: c.telemetry.instance, Sequence: c.telemetry.sequence, Version: telemetry.Version()}
	if c.Options != nil {
		e.CoreType = c.Core
	}
	if e.CoreType == "" && c.server != nil {
		e.CoreType = c.server.Type()
	}
	return e
}

// Caller has already read/reset a counter exactly once. Telemetry failure must
// never change the pending accounting batch or trigger another counter reset.
func (c *Controller) recordCollectedTraffic(traffic []panel.UserTraffic) {
	if !telemetry.Enabled() || c.apiClient == nil {
		return
	}
	c.telemetry.mu.Lock()
	defer c.telemetry.mu.Unlock()
	e := c.telemetryBaseLocked()
	now := time.Now().UTC()
	positive := false
	for _, t := range traffic {
		if t.Upload > 0 || t.Download > 0 {
			positive = true
			break
		}
	}
	if positive {
		c.telemetry.sequence++
		e.Sequence = c.telemetry.sequence
		e.EventType = "usage"
		e.PeriodStart = telemetry.Timestamp(c.telemetry.previous)
		e.PeriodEnd = telemetry.Timestamp(now)
		for _, t := range traffic {
			if t.UID <= 0 || t.Upload < 0 || t.Download < 0 || t.Upload+t.Download == 0 {
				continue
			}
			e.EventID = fmt.Sprintf("%s:%d:%d", e.InstanceID, e.Sequence, t.UID)
			e.UserID = t.UID
			e.UploadBytes = uint64(t.Upload)
			e.DownloadBytes = uint64(t.Download)
			telemetry.Record(e)
		}
	}
	c.telemetry.previous = now
	c.updateTelemetryPendingLocked()
}

func (c *Controller) updateTelemetryPendingLocked() {
	c.telemetry.pendingUsers = uint32(len(c.pendingTraffic))
	c.telemetry.pendingUpload = 0
	c.telemetry.pendingDownload = 0
	for _, t := range c.pendingTraffic {
		if t.Upload > 0 {
			c.telemetry.pendingUpload += uint64(t.Upload)
		}
		if t.Download > 0 {
			c.telemetry.pendingDownload += uint64(t.Download)
		}
	}
}

func (c *Controller) recordXboardResult(err error, instance string, sequence uint64) {
	if !telemetry.Enabled() || c.apiClient == nil {
		return
	}
	c.telemetry.mu.Lock()
	defer c.telemetry.mu.Unlock()
	e := c.telemetryBaseLocked()
	if instance != "" {
		e.InstanceID = instance
		e.Sequence = sequence
	}
	if e.Sequence == 0 {
		return
	} // Legacy recovery files have no usage identity.
	e.EventType = "xboard"
	e.EventID = fmt.Sprintf("%s:ack:%d:%d", e.InstanceID, e.Sequence, time.Now().UnixNano())
	e.XboardStatus = "unconfirmed"
	if err == nil {
		e.XboardStatus = "confirmed"
	}
	telemetry.Record(e)
	c.updateTelemetryPendingLocked()
}

func (c *Controller) setTelemetrySavedFiles(count uint32, scanErr uint8) {
	c.telemetry.mu.Lock()
	c.telemetry.savedFiles = count
	c.telemetry.savedScanError = scanErr
	c.telemetry.mu.Unlock()
}

func (c *Controller) telemetrySavedFilesCount() uint32 {
	c.telemetry.mu.Lock()
	defer c.telemetry.mu.Unlock()
	return c.telemetry.savedFiles
}

func (c *Controller) telemetryHeartbeat() error {
	if !telemetry.Enabled() || c.apiClient == nil {
		return nil
	}
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	if c.closed {
		return nil
	}
	c.telemetry.mu.Lock()
	e := c.telemetryBaseLocked()
	e.PendingUsers = c.telemetry.pendingUsers
	e.PendingUpload = c.telemetry.pendingUpload
	e.PendingDownload = c.telemetry.pendingDownload
	e.SavedFiles = c.telemetry.savedFiles
	e.SavedScanError = c.telemetry.savedScanError
	c.telemetry.mu.Unlock()
	e.EventType = "heartbeat"
	e.EventID = fmt.Sprintf("%s:health:%d", e.InstanceID, time.Now().UnixNano())
	stats := accesslog.Snapshot()
	if stats.Enabled {
		e.LogEnabled = 1
	}
	e.QueueDepth = uint32(stats.QueueDepth)
	e.QueueBytes = uint64(stats.QueuedBytes)
	e.Accepted = stats.Accepted
	e.Sent = stats.Sent
	e.Dropped = stats.Dropped
	e.Failed = stats.Failed
	e.Uncertain = stats.Uncertain
	e.LastSuccess = telemetry.Timestamp(stats.LastSuccess)
	ts := telemetry.Snapshot()
	e.TelemetryQueueDepth = uint32(ts.QueueDepth)
	e.TelemetryDropped = ts.Dropped
	e.TelemetryFailed = ts.Failed
	e.TelemetryUncertain = ts.Uncertain
	if c.limiter != nil {
		e.OnlineUsers = c.limiter.OnlineUserCount()
		e.ActiveTCP, e.ActiveUDP = c.limiter.ActiveConnCounts()
	}
	pm := sysmon.Snapshot()
	e.ProcCPUPct = pm.ProcCPUPct
	e.ProcMemMB = pm.ProcMemMB
	e.Goroutines = pm.Goroutines
	telemetry.Record(e)
	return nil
}
