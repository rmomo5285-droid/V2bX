package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	vCore "github.com/InazumaV/V2bX/core"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) reportUserTrafficTask() error {
	// Task replacement can leave an old callback finishing its HTTP request.
	// Serialize counter resets, pending batches and acknowledgements.
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	if c.closed {
		return nil
	}
	c.trafficReportMu.Lock()
	defer c.trafficReportMu.Unlock()
	c.replayUnacknowledgedTraffic()
	c.collectUserTraffic()
	if len(c.pendingTraffic) > 0 {
		if c.pushBackoff.shouldSkip() {
			log.WithField("tag", c.tag).Debug("Skip traffic report due to API backoff")
			return nil
		}
		batch := make([]panel.UserTraffic, 0, len(c.pendingTraffic))
		for _, traffic := range c.pendingTraffic {
			batch = append(batch, traffic)
		}
		err := c.apiClient.ReportUserTraffic(batch)
		if err != nil {
			c.pushBackoff.onFailure()
			log.WithError(err).WithField("tag", c.tag).Info("Report user traffic failed")
		} else {
			c.pushBackoff.onSuccess()
			c.pendingTraffic = nil
			log.WithField("tag", c.tag).Infof("Report %d users traffic", len(batch))
		}
		c.recordXboardResult(err, "", 0)
	}
	return nil
}

// Caller holds stateMu and, for shared readers, trafficReportMu. Capture before
// user removal or inbound replacement so counters are retained in the retry batch.
func (c *Controller) collectUserTraffic() {
	userTraffic, readErr := c.server.GetUserTrafficSlice(c.tag, true)
	if readErr != nil {
		log.WithError(readErr).WithField("tag", c.tag).Warn("Read user traffic failed")
	}
	c.mergePendingTraffic(userTraffic)
}

// drainUserTraffic captures sub-threshold counters before users or nodes are
// removed so ReportMinTraffic never drops residual bytes at lifecycle edges.
func (c *Controller) drainUserTraffic(users []panel.UserInfo) {
	if drainer, ok := c.server.(vCore.TrafficDrainer); ok {
		userTraffic, readErr := drainer.DrainUserTraffic(c.tag, users)
		if readErr != nil {
			log.WithError(readErr).WithField("tag", c.tag).Warn("Drain user traffic failed")
		}
		c.mergePendingTraffic(userTraffic)
		return
	}
	if len(users) == 0 {
		c.collectUserTraffic()
	}
}

func (c *Controller) mergePendingTraffic(userTraffic []panel.UserTraffic) {
	if c.limiter != nil {
		c.limiter.QualifyOnlineDevices(userTraffic)
	}
	for _, traffic := range userTraffic {
		if c.pendingTraffic == nil {
			c.pendingTraffic = make(map[int]panel.UserTraffic)
		}
		pending := c.pendingTraffic[traffic.UID]
		pending.UID = traffic.UID
		pending.Upload += traffic.Upload
		pending.Download += traffic.Download
		c.pendingTraffic[traffic.UID] = pending
	}
	c.recordCollectedTraffic(userTraffic)
}

// retireNode stops data-plane traffic before collecting counters when supported.
func (c *Controller) retireNode() error {
	c.trafficReportMu.Lock()
	defer c.trafficReportMu.Unlock()
	if retirer, ok := c.server.(vCore.NodeTrafficRetirer); ok {
		traffic, err := retirer.DelNodeWithTraffic(c.tag)
		c.mergePendingTraffic(traffic)
		return err
	}
	if c.apiClient != nil {
		c.drainUserTraffic(nil)
	}
	return c.server.DelNode(c.tag)
}

func (c *Controller) flushTrafficBeforeShutdown() error {
	c.trafficReportMu.Lock()
	defer c.trafficReportMu.Unlock()
	if c.apiClient == nil || len(c.pendingTraffic) == 0 {
		return nil
	}
	batch := make([]panel.UserTraffic, 0, len(c.pendingTraffic))
	for _, traffic := range c.pendingTraffic {
		batch = append(batch, traffic)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	reportResult := c.apiClient.ReportUserTrafficWithContext(ctx, batch)
	if reportResult != nil {
		c.recordXboardResult(reportResult, "", 0)
		err := reportResult
		reportErr := fmt.Errorf("final traffic report for %s has no acknowledgement: %w", c.tag, err)
		if c.trafficStateDir == "" {
			return reportErr
		}
		path, saveErr := c.saveUnacknowledgedTraffic(batch)
		if saveErr != nil {
			return errors.Join(reportErr, fmt.Errorf("save traffic batch: %w", saveErr))
		}
		log.WithField("path", path).Warn("Saved unacknowledged traffic for reconciliation")
		return reportErr
	}
	c.pendingTraffic = nil
	c.recordXboardResult(nil, "", 0)
	log.WithField("tag", c.tag).Infof("Flushed %d users traffic before close", len(batch))
	return nil
}

type savedTrafficRecord struct {
	TelemetryInstance string              `json:"TelemetryInstance,omitempty"`
	TelemetrySequence uint64              `json:"TelemetrySequence,omitempty"`
	NodeTag           string              `json:"NodeTag"`
	APIHost           string              `json:"APIHost,omitempty"`
	NodeID            int                 `json:"NodeID,omitempty"`
	NodeType          string              `json:"NodeType,omitempty"`
	CreatedAt         time.Time           `json:"CreatedAt"`
	Traffic           []panel.UserTraffic `json:"Traffic"`
}

func (c *Controller) replaySavedTrafficOnStart() {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	if c.closed {
		return
	}
	c.trafficReportMu.Lock()
	defer c.trafficReportMu.Unlock()
	c.replayUnacknowledgedTraffic()
}

func (c *Controller) matchesSavedTraffic(rec savedTrafficRecord) bool {
	if rec.NodeTag != "" {
		return rec.NodeTag == c.tag
	}
	if c.apiClient != nil && rec.APIHost != "" {
		return rec.APIHost == c.apiClient.APIHost &&
			rec.NodeID == c.apiClient.NodeId &&
			rec.NodeType == c.apiClient.NodeType
	}
	return false
}

// replayUnacknowledgedTraffic replays pending-*.json files written during a
// prior shutdown when Xboard could not be reached. Once verified empty, it skips
// filesystem syscalls on subsequent periodic ticks.
func (c *Controller) replayUnacknowledgedTraffic() {
	if c.trafficStateDir == "" || c.apiClient == nil {
		return
	}
	if c.savedTrafficChecked && !c.hasSavedTraffic {
		return
	}
	entries, err := os.ReadDir(c.trafficStateDir)
	if err != nil {
		if os.IsNotExist(err) {
			c.savedTrafficChecked = true
			c.hasSavedTraffic = false
			c.setTelemetrySavedFiles(0, 0)
			return
		}
		c.setTelemetrySavedFiles(c.telemetrySavedFilesCount(), 1)
		log.WithError(err).WithField("tag", c.tag).Warn("Read unacknowledged traffic dir failed")
		return
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, "pending-") && strings.HasSuffix(name, ".json") {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var remainingCount uint32
	stoppedEarly := false
	for _, name := range names {
		path := filepath.Join(c.trafficStateDir, name)
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			if !os.IsNotExist(readErr) {
				remainingCount++
			}
			continue
		}
		var rec savedTrafficRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			corruptPath := path + ".corrupt"
			_ = os.Rename(path, corruptPath)
			log.WithError(err).WithField("path", corruptPath).Warn("Quarantined corrupt unacknowledged traffic file")
			continue
		}
		if !c.matchesSavedTraffic(rec) {
			continue
		}
		if len(rec.Traffic) == 0 {
			_ = os.Remove(path)
			continue
		}
		if stoppedEarly {
			remainingCount++
			continue
		}
		replayResult := c.apiClient.ReportUserTraffic(rec.Traffic)
		if rec.TelemetryInstance != "" {
			c.recordXboardResult(replayResult, rec.TelemetryInstance, rec.TelemetrySequence)
		}
		if err := replayResult; err != nil {
			remainingCount++
			stoppedEarly = true
			log.WithError(err).WithFields(log.Fields{
				"tag":  c.tag,
				"path": path,
			}).Info("Replay unacknowledged traffic failed; will retry")
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			log.WithError(err).WithField("path", path).Warn("Remove replayed traffic file failed")
			remainingCount++
			stoppedEarly = true
			continue
		}
		log.WithFields(log.Fields{
			"tag":   c.tag,
			"users": len(rec.Traffic),
			"file":  name,
		}).Info("Replayed unacknowledged traffic batch")
	}
	c.savedTrafficChecked = true
	c.hasSavedTraffic = remainingCount > 0
	c.setTelemetrySavedFiles(remainingCount, 0)
}

// Online heartbeats are independent of the accounting push interval.
func (c *Controller) saveUnacknowledgedTraffic(batch []panel.UserTraffic) (string, error) {
	if err := os.MkdirAll(c.trafficStateDir, 0700); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(c.trafficStateDir, ".pending-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	data := savedTrafficRecord{
		NodeTag:   c.tag,
		CreatedAt: time.Now().UTC(),
		Traffic:   batch,
	}
	c.telemetry.mu.Lock()
	data.TelemetryInstance = c.telemetry.instance
	data.TelemetrySequence = c.telemetry.sequence
	c.telemetry.mu.Unlock()
	if c.apiClient != nil {
		data.APIHost = c.apiClient.APIHost
		data.NodeID = c.apiClient.NodeId
		data.NodeType = c.apiClient.NodeType
	}
	writeErr := json.NewEncoder(file).Encode(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return "", err
	}
	path := filepath.Join(c.trafficStateDir, filepath.Base(tmp)[1:len(filepath.Base(tmp))-4]+".json")
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	c.savedTrafficChecked = true
	c.hasSavedTraffic = true
	c.telemetry.mu.Lock()
	c.telemetry.savedFiles++
	c.telemetry.mu.Unlock()
	return path, nil
}

func (c *Controller) reportOnlineUsersTask() error {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	if c.closed {
		return nil
	}
	c.onlineReportMu.Lock()
	defer c.onlineReportMu.Unlock()
	userTraffic, err := c.server.GetUserTrafficSlice(c.tag, false)
	if err != nil {
		log.WithError(err).Warn("Read online traffic snapshot failed")
	}

	c.limiter.QualifyOnlineDevices(userTraffic)
	// Retain the legacy window only for the existing device-limit checks.
	// It no longer determines which live IPs are sent to Xboard.
	_, _ = c.limiter.GetOnlineDevice()
	data := c.limiter.ActiveDeviceSnapshot()

	// Include departed UIDs explicitly, retaining the successful baseline
	// across transient failures. HTTP alive replaces each included list.
	for uid := range c.reportedOnline {
		if _, ok := data[uid]; !ok {
			data[uid] = []string{}
		}
	}
	if len(data) == 0 {
		return nil
	}
	if err = c.apiClient.ReportNodeOnlineUsers(&data); err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Info("Report online users failed")
	} else {
		c.reportedOnline = make(map[int]struct{})
		for uid, ips := range data {
			if len(ips) > 0 {
				c.reportedOnline[uid] = struct{}{}
			}
		}
		log.WithField("tag", c.tag).Infof("Report %d active users", len(c.reportedOnline))
		log.WithField("tag", c.tag).Debugf("Online users: %+v", data)
	}
	return nil
}

func compareUserList(old, new []panel.UserInfo) (deleted, added, modified []panel.UserInfo) {
	type identityKey struct {
		id   int
		uuid string
	}
	oldMap := make(map[identityKey]panel.UserInfo, len(old))
	for _, user := range old {
		oldMap[identityKey{id: user.Id, uuid: user.Uuid}] = user
	}

	for _, user := range new {
		key := identityKey{id: user.Id, uuid: user.Uuid}
		prev, exists := oldMap[key]
		if !exists {
			added = append(added, user)
			continue
		}
		if prev.SpeedLimit != user.SpeedLimit || prev.DeviceLimit != user.DeviceLimit {
			modified = append(modified, user)
		}
		delete(oldMap, key)
	}

	for _, prev := range oldMap {
		deleted = append(deleted, prev)
	}

	return deleted, added, modified
}
