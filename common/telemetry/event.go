// Package telemetry reports control-plane usage deltas and node health. It never
// reads or resets a core counter and never blocks an Xboard report on delivery.
package telemetry

import "time"

type Event struct {
	EventID             string  `json:"event_id,omitempty"`
	EventType           string  `json:"event_type"`
	Time                string  `json:"time"`
	NodeID              int     `json:"node_id"`
	NodeType            string  `json:"node_type"`
	CoreType            string  `json:"core_type"`
	InstanceID          string  `json:"instance_id"`
	Sequence            uint64  `json:"sequence"`
	UserID              int     `json:"user_id"`
	UploadBytes         uint64  `json:"upload_bytes"`
	DownloadBytes       uint64  `json:"download_bytes"`
	PeriodStart         string  `json:"period_start"`
	PeriodEnd           string  `json:"period_end"`
	XboardStatus        string  `json:"xboard_status"`
	Version             string  `json:"version"`
	LogEnabled          uint8   `json:"log_enabled"`
	QueueDepth          uint32  `json:"queue_depth"`
	QueueBytes          uint64  `json:"queue_bytes"`
	Accepted            uint64  `json:"accepted"`
	Sent                uint64  `json:"sent"`
	Dropped             uint64  `json:"dropped"`
	Failed              uint64  `json:"failed"`
	Uncertain           uint64  `json:"uncertain"`
	LastSuccess         string  `json:"last_success"`
	TelemetryQueueDepth uint32  `json:"telemetry_queue_depth"`
	TelemetryDropped    uint64  `json:"telemetry_dropped"`
	TelemetryFailed     uint64  `json:"telemetry_failed"`
	TelemetryUncertain  uint64  `json:"telemetry_uncertain"`
	PendingUsers        uint32  `json:"pending_users"`
	PendingUpload       uint64  `json:"pending_upload"`
	PendingDownload     uint64  `json:"pending_download"`
	SavedFiles          uint32  `json:"saved_files"`
	SavedScanError      uint8   `json:"saved_scan_error"`
	OnlineUsers         uint32  `json:"online_users,omitempty"`
	ActiveTCP           uint32  `json:"active_tcp,omitempty"`
	ActiveUDP           uint32  `json:"active_udp,omitempty"`
	ProcCPUPct          float32 `json:"proc_cpu_pct,omitempty"`
	ProcMemMB           uint32  `json:"proc_mem_mb,omitempty"`
	Goroutines          uint32  `json:"goroutines,omitempty"`
}

func Timestamp(t time.Time) string {
	if t.IsZero() {
		t = time.Unix(0, 0)
	}
	return t.UTC().Format("2006-01-02 15:04:05.000")
}

func (e *Event) normalize() {
	if e.Time == "" {
		e.Time = Timestamp(time.Now())
	}
	if e.PeriodStart == "" {
		e.PeriodStart = Timestamp(time.Time{})
	}
	if e.PeriodEnd == "" {
		e.PeriodEnd = Timestamp(time.Time{})
	}
	if e.LastSuccess == "" {
		e.LastSuccess = Timestamp(time.Time{})
	}
}
