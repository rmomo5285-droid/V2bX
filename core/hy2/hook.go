package hy2

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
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
	sessions              sync.Map // fallback cache when EventLogger is nil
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
	var sess *hySession
	if h.EventLogger != nil {
		sess = h.EventLogger.loadSession(authID)
	} else if v, loaded := h.sessions.Load(authID); loaded {
		sess = v.(*hySession)
	}
	if sess != nil && (h.auth == nil || sess.authAlive.Load() != nil) {
		if !sess.isValid(h.auth != nil) {
			if h.EventLogger == nil {
				h.sessions.Delete(authID)
			}
			return false
		}
		st := sess.storage.Load()
		if st == nil {
			st = counter.LoadOrCreate(&h.Counter, h.Tag).GetCounter(sess.user)
			sess.storage.Store(st)
		}
		st.UpCounter.Add(int64(tx))
		st.DownCounter.Add(int64(rx))
		return true
	}

	user := authUser(authID)
	var authenticatedUID int
	var authAlive *atomic.Bool
	if h.auth != nil {
		var active bool
		authenticatedUID, authAlive, active = h.auth.lookupUser(h.Tag, user)
		if !active {
			return false
		}
	}

	limiterinfo, err := limiter.GetLimiter(h.Tag)
	if err != nil {
		h.logger.Error("Get limiter error", zap.String("tag", h.Tag), zap.Error(err))
		return false
	}

	tagUUID := format.UserTag(h.Tag, user)
	identity, active := limiterinfo.UserLimitInfo.Load(tagUUID)
	if !active {
		return false
	}
	ident := identity.(*limiter.UserLimitInfo)
	if h.auth != nil && ident.UID != authenticatedUID {
		return false
	}
	if h.EventLogger != nil {
		if !h.EventLogger.ownsIdentity(authID, ident) {
			return false
		}
		if sess != nil && authAlive != nil {
			sess.authAlive.Store(authAlive)
		}
	}

	storage := counter.LoadOrCreate(&h.Counter, h.Tag).GetCounter(user)
	if sess != nil {
		sess.storage.Store(storage)
	} else if h.EventLogger == nil {
		cached := &hySession{
			authID:   authID,
			user:     user,
			tagUUID:  tagUUID,
			uid:      ident.UID,
			limiter:  limiterinfo,
			identity: ident,
		}
		if authAlive != nil {
			cached.authAlive.Store(authAlive)
		}
		cached.storage.Store(storage)
		h.sessions.Store(authID, cached)
	}
	storage.UpCounter.Add(int64(tx))
	storage.DownCounter.Add(int64(rx))
	return true
}

func (s *HookServer) LogOnlineState(id string, online bool) {
}
