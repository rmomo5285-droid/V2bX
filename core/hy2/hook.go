package hy2

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

var _ server.TrafficLogger = (*HookServer)(nil)

type HookServer struct {
	auth                  *V2bX
	Tag                   string
	logger                *zap.Logger
	Counter               sync.Map
	ReportMinTrafficBytes int64
	StreamUsers           *hy2StreamUsers
	EventLogger           *serverLogger
	OutboundTag           string
}

func (h *HookServer) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	if h.StreamUsers != nil && stats != nil {
		sourceIP := ""
		if h.EventLogger != nil {
			sourceIP = h.EventLogger.deviceIP(stats.AuthID)
		}
		uid := 0
		nodeID := 0
		if l, err := limiter.GetLimiter(h.Tag); err == nil {
			l.AddActiveConn("tcp", 1)
			nodeID = l.NodeID
			if v, ok := l.UserLimitInfo.Load(format.UserTag(h.Tag, authUser(stats.AuthID))); ok {
				uid = v.(*limiter.UserLimitInfo).UID
			}
		}
		h.StreamUsers.Store(stream, stats, sourceIP, uid, nodeID)
	}
}

func (h *HookServer) UntraceStream(stream server.HyStream) {
	if h.StreamUsers == nil {
		return
	}
	entry, ok := h.StreamUsers.Take(stream)
	if !ok || entry == nil || entry.stats == nil {
		return
	}
	var entryTag string
	if l, err := limiter.GetLimiter(h.Tag); err == nil {
		l.AddActiveConn("tcp", -1)
		entryTag = l.EntryTag
	}
	stats := entry.stats
	rawTarget := stats.ReqAddr.Load()
	hookedTarget := stats.HookedReqAddr.Load()
	target := rawTarget
	var origIP string
	if hookedTarget != "" && hookedTarget != rawTarget {
		target = hookedTarget
		if rawHost, _, err := net.SplitHostPort(rawTarget); err == nil && net.ParseIP(strings.Trim(rawHost, "[]")) != nil {
			origIP = strings.Trim(rawHost, "[]")
		}
	}
	if target == "" {
		return
	}
	if !accesslog.Enabled() {
		return
	}
	sourceIP := entry.sourceIP
	if sourceIP == "" && h.EventLogger != nil {
		sourceIP = h.EventLogger.deviceIP(stats.AuthID)
	}
	if sourceIP == "" {
		return
	}

	entry.mu.Lock()
	sniffProto := entry.sniffProto
	rejectReason := entry.rejectReason
	entry.mu.Unlock()

	action := "allow"
	if rejectReason != "" && !strings.HasPrefix(rejectReason, "shadow:") {
		action = "reject"
	} else if stats.State.Load() != server.StreamStateEstablished {
		// The upstream logger reports outbound policy failures without a stream ID.
		return
	}

	// Tx is client upload in the upstream copy loop and includes the bytes
	// successfully replayed by the request hook's fast-open path.
	nodeID := entry.nodeID
	if nodeID == 0 {
		limit, err := limiter.GetLimiter(h.Tag)
		if err != nil {
			return
		}
		nodeID = limit.NodeID
	}
	var dialMs uint16
	if d := stats.DialMs.Load(); d > 65535 {
		dialMs = 65535
	} else {
		dialMs = uint16(d)
	}
	tx := stats.Tx.Load()
	rx := stats.Rx.Load()
	if action == "allow" {
		if limit, err := limiter.GetLimiter(h.Tag); err == nil {
			if dec := limit.RecordOutboundResult(format.UserTag(h.Tag, entry.user), "tcp", target, origIP, rx, time.Since(stats.InitialTime), rejectReason); dec.Shadow && rejectReason == "" {
				rejectReason = "shadow:abuse:" + dec.Reason
			}
		}
	}
	event, ok := accesslog.NewDetailedEvent(nodeID, entry.uid, sourceIP, "tcp", target, accesslog.Details{
		StartTime:      stats.InitialTime,
		OrigDestIP:     origIP,
		Action:         action,
		RejectReason:   rejectReason,
		SniffProtocol:  sniffProto,
		OutboundTag:    h.OutboundTag,
		CoreType:       "hy2",
		UploadBytes:    tx,
		DownloadBytes:  rx,
		DialMs:         dialMs,
		CloseReason:    stats.CloseReason.Load(),
		EntryTag:       entryTag,
		TrafficTracked: action == "allow",
	})
	if ok {
		accesslog.Record(event)
	}
}

func (h *HookServer) LogTraffic(id string, tx, rx uint64) (ok bool) {
	authID := id
	id = authUser(id)
	var authenticatedUID int
	if h.auth != nil {
		h.auth.mutex.RLock()
		defer h.auth.mutex.RUnlock()
		var active bool
		authenticatedUID, active = h.auth.usersMap[h.Tag][id]
		if !active {
			return false
		}
	}

	limiterinfo, err := limiter.GetLimiter(h.Tag)
	if err != nil {
		h.logger.Error("Get limiter error", zap.String("tag", h.Tag), zap.Error(err))
		return false
	}

	identity, active := limiterinfo.UserLimitInfo.Load(format.UserTag(h.Tag, id))
	if !active {
		return false
	}
	if h.auth != nil && identity.(*limiter.UserLimitInfo).UID != authenticatedUID {
		return false
	}
	if h.EventLogger != nil && !h.EventLogger.ownsIdentity(authID, identity.(*limiter.UserLimitInfo)) {
		return false
	}

	storage := counter.LoadOrCreate(&h.Counter, h.Tag).GetCounter(id)
	storage.UpCounter.Add(int64(tx))
	storage.DownCounter.Add(int64(rx))
	return true
}

func (s *HookServer) LogOnlineState(id string, online bool) {
}
