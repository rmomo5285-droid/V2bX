package hy2

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	maxTrackedHy2UDPSessions = 32768
	maxTrackedHy2UDPTargets  = 256
)

type hyUDPSessionKey struct {
	authID    string
	sessionID uint32
}

type hyUDPSession struct {
	user         string
	uid          int
	nodeID       int
	outboundTag  string
	entryTag     string
	sourceIP     string
	target       string
	start        time.Time
	rejectReason string
	targets      map[string]struct{}
}

type serverLogger struct {
	devicesMu   sync.Mutex
	devices     map[string]hyDevice
	sessions    sync.Map // map[string]*hySession
	sessionsMu  sync.Mutex
	udpSessions map[hyUDPSessionKey]hyUDPSession
	streamUsers *hy2StreamUsers
	auth        *V2bX
	Tag         string
	OutboundTag string
	logger      *zap.Logger
}

var logLevelMap = map[string]zapcore.Level{
	"debug": zapcore.DebugLevel,
	"info":  zapcore.InfoLevel,
	"warn":  zapcore.WarnLevel,
	"error": zapcore.ErrorLevel,
}

var logFormatMap = map[string]zapcore.EncoderConfig{
	"console": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.CapitalColorLevelEncoder,
		EncodeTime:     zapcore.RFC3339TimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
	"json": {
		TimeKey:        "time",
		LevelKey:       "level",
		NameKey:        "logger",
		MessageKey:     "msg",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     zapcore.EpochMillisTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	},
}

func (l *serverLogger) deviceIP(authID string) string {
	if sess := l.loadSession(authID); sess != nil {
		if ip := sess.ip.Load(); ip != nil {
			return ip.str
		}
	}
	l.devicesMu.Lock()
	defer l.devicesMu.Unlock()
	if dev, ok := l.devices[authID]; ok {
		return dev.ip
	}
	return ""
}

func (l *serverLogger) Connect(addr net.Addr, uuid string, tx uint64) {
	authID := uuid
	uuid = authUser(uuid)
	limiterinfo, err := limiter.GetLimiter(l.Tag)
	if err != nil {
		l.logger.Debug("Ignoring callback for removed node", zap.String("tag", l.Tag))
		return
	}
	if !l.trackDevice(authID, uuid, addr, limiterinfo, true) {
		l.logRejection(limiterinfo, uuid, "device_limit", "device admission rejected client", zap.String("addr", addr.String()))
	}
	l.logger.Info("client connected", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.Uint64("tx", tx))
}

func (l *serverLogger) Disconnect(addr net.Addr, uuid string, err error) {
	authID := uuid
	uuid = authUser(uuid)
	l.devicesMu.Lock()
	if device, ok := l.devices[authID]; ok {
		device.lease.Close()
		if device.session != nil {
			device.session.revoked.Store(true)
		}
		delete(l.devices, authID)
	}
	l.devicesMu.Unlock()
	if v, ok := l.sessions.LoadAndDelete(authID); ok {
		v.(*hySession).revoked.Store(true)
	}
	l.flushAuthUDPSessions(authID)
	l.logger.Info("client disconnected", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.Error(err))
}

func (l *serverLogger) TCPRequest(addr net.Addr, uuid, reqAddr string) {
	authID := uuid
	uuid = authUser(uuid)
	sess := l.loadSession(authID)
	var limiterinfo *limiter.Limiter
	if sess != nil && sess.isValid(false) {
		limiterinfo = sess.limiter
		if a, ok := addrToNetip(addr); ok {
			if cur := sess.ip.Load(); cur == nil || cur.addr != a {
				l.trackDevice(authID, uuid, addr, limiterinfo, false)
			}
		} else {
			l.trackDevice(authID, uuid, addr, limiterinfo, false)
		}
	} else {
		var err error
		limiterinfo, err = limiter.GetLimiter(l.Tag)
		if err != nil {
			l.logger.Debug("Ignoring callback for removed node", zap.String("tag", l.Tag))
			return
		}
		l.trackDevice(authID, uuid, addr, limiterinfo, false)
	}
	l.logger.Debug("TCP request", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.String("reqAddr", reqAddr))
	// When TraceStream is active on a live Hysteria2 server, UntraceStream emits
	// the complete TCP event with Tx/Rx bytes and duration on stream close.
	// Direct EventLogger unit tests without TraceStream fall back to immediate emit.
	if l.streamUsers == nil {
		action := "allow"
		reason := ""
		limiterinfo.RecordAccessDetail(format.UserTag(l.Tag, uuid), extractIPFromAddr(addr), "tcp", reqAddr, accesslog.Details{
			Action:         action,
			RejectReason:   reason,
			CoreType:       "hy2",
			TrafficTracked: false,
		})
	}
}

func (l *serverLogger) TCPError(addr net.Addr, uuid, reqAddr string, err error) {
	uuid = authUser(uuid)
	if reason := detailedPolicyRejectionReason("tcp", reqAddr, err); reason != "" {
		if limiterinfo, getErr := limiter.GetLimiter(l.Tag); getErr == nil {
			limiterinfo.RecordAccessDetail(format.UserTag(l.Tag, uuid), extractIPFromAddr(addr), "tcp", reqAddr, accesslog.Details{
				Action: "reject", RejectReason: reason, OrigDestIP: rejectedDestinationIP(err), CoreType: "hy2", TrafficTracked: true,
			})
			l.logRejection(limiterinfo, uuid, reason, "policy rejected TCP request",
				zap.String("target", reqAddr), zap.String("reason", err.Error()))
		}
		return
	}
	if errors.Is(err, errOutboundDialFailed) {
		if limiterinfo, getErr := limiter.GetLimiter(l.Tag); getErr == nil {
			dialReason := outboundDialErrorReason(err)
			limiterinfo.RecordAccessDetail(format.UserTag(l.Tag, uuid), extractIPFromAddr(addr), "tcp", reqAddr, accesslog.Details{
				Action: "error", RejectReason: dialReason, CloseReason: dialReason, OutboundTag: l.OutboundTag, CoreType: "hy2", TrafficTracked: true,
			})
		}
		l.logger.Debug("TCP dial error", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.String("reqAddr", reqAddr), zap.Error(err))
		return
	}
	if err == nil {
		l.logger.Debug("TCP closed", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.String("reqAddr", reqAddr))
	} else {
		l.logger.Debug("TCP error", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.String("reqAddr", reqAddr), zap.Error(err))
	}
}

func (l *serverLogger) UDPRequest(addr net.Addr, uuid string, sessionId uint32, reqAddr string) {
	authID := uuid
	uuid = authUser(uuid)
	sessCache := l.loadSession(authID)
	var limiterinfo *limiter.Limiter
	var sourceIP string
	var uid int
	if sessCache != nil && sessCache.isValid(false) {
		limiterinfo = sessCache.limiter
		uid = sessCache.uid
		if a, ok := addrToNetip(addr); ok {
			if cur := sessCache.ip.Load(); cur != nil && cur.addr == a {
				sourceIP = cur.str
			} else {
				l.trackDevice(authID, uuid, addr, limiterinfo, false)
				sourceIP = extractIPFromAddr(addr)
			}
		} else {
			l.trackDevice(authID, uuid, addr, limiterinfo, false)
			sourceIP = extractIPFromAddr(addr)
		}
	} else {
		var err error
		limiterinfo, err = limiter.GetLimiter(l.Tag)
		if err != nil {
			l.logger.Debug("Ignoring callback for removed node", zap.String("tag", l.Tag))
			return
		}
		l.trackDevice(authID, uuid, addr, limiterinfo, false)
		sourceIP = extractIPFromAddr(addr)
		if v, ok := limiterinfo.UserLimitInfo.Load(format.UserTag(l.Tag, uuid)); ok {
			uid = v.(*limiter.UserLimitInfo).UID
		}
	}
	l.logger.Debug("UDP request", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.Uint32("sessionId", sessionId), zap.String("reqAddr", reqAddr))

	sess := hyUDPSession{
		user:        uuid,
		uid:         uid,
		nodeID:      limiterinfo.NodeID,
		outboundTag: l.OutboundTag,
		entryTag:    limiterinfo.EntryTag,
		sourceIP:    sourceIP,
		target:      reqAddr,
		start:       time.Now(),
	}
	if reqAddr != "" {
		sess.targets = map[string]struct{}{reqAddr: {}}
	}
	stored := false
	l.sessionsMu.Lock()
	if l.udpSessions == nil {
		l.udpSessions = make(map[hyUDPSessionKey]hyUDPSession)
	}
	if len(l.udpSessions) < maxTrackedHy2UDPSessions {
		l.udpSessions[hyUDPSessionKey{authID: authID, sessionID: sessionId}] = sess
		stored = true
	}
	l.sessionsMu.Unlock()
	if stored {
		limiterinfo.AddActiveConn("udp", 1)
	} else {
		l.emitUDPSession(limiterinfo, sess, 0, 0, false, nil)
	}
}

func (l *serverLogger) recordUDPTarget(authID string, sessionID uint32, reqAddr string) {
	if reqAddr == "" {
		return
	}
	l.sessionsMu.Lock()
	defer l.sessionsMu.Unlock()
	if l.udpSessions == nil {
		return
	}
	key := hyUDPSessionKey{authID: authID, sessionID: sessionID}
	sess, ok := l.udpSessions[key]
	if !ok {
		return
	}
	if sess.targets == nil {
		sess.targets = make(map[string]struct{}, 4)
	}
	if len(sess.targets) < maxTrackedHy2UDPTargets {
		sess.targets[reqAddr] = struct{}{}
		l.udpSessions[key] = sess
	}
}

func (l *serverLogger) UDPError(addr net.Addr, uuid string, sessionId uint32, err error) {
	l.emitUDPError(addr, uuid, sessionId, 0, 0, false, err)
}

func (l *serverLogger) UDPErrorWithStats(addr net.Addr, uuid string, sessionId uint32, tx, rx uint64, err error) {
	l.emitUDPError(addr, uuid, sessionId, tx, rx, true, err)
}

func (l *serverLogger) emitUDPError(addr net.Addr, uuid string, sessionId uint32, tx, rx uint64, tracked bool, err error) {
	authID := uuid
	uuid = authUser(uuid)
	var sess hyUDPSession
	var hasSess bool
	l.sessionsMu.Lock()
	if l.udpSessions != nil {
		key := hyUDPSessionKey{authID: authID, sessionID: sessionId}
		sess, hasSess = l.udpSessions[key]
		if hasSess {
			delete(l.udpSessions, key)
		}
	}
	l.sessionsMu.Unlock()

	limiterinfo, getErr := limiter.GetLimiter(l.Tag)
	if hasSess && getErr == nil {
		limiterinfo.AddActiveConn("udp", -1)
	}

	reason := detailedPolicyRejectionReason("udp", sess.target, err)
	if hasSess {
		l.emitUDPSession(limiterinfo, sess, tx, rx, tracked, err)
	}
	if reason != "" {
		if getErr == nil {
			l.logRejection(limiterinfo, uuid, policyRejectionReason(err), "policy rejected UDP request",
				zap.Uint32("sessionId", sessionId), zap.String("reason", err.Error()))
		}
		return
	}
	if err == nil {
		l.logger.Debug("UDP closed", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.Uint32("sessionId", sessionId))
	} else {
		l.logger.Debug("UDP error", zap.String("addr", addr.String()), hy2UserLogField(l.Tag, uuid), zap.Uint32("sessionId", sessionId), zap.Error(err))
	}
}

func (l *serverLogger) flushAuthUDPSessions(authID string) {
	if authID == "" {
		return
	}
	var pending []hyUDPSession
	l.sessionsMu.Lock()
	for key, sess := range l.udpSessions {
		if key.authID == authID {
			pending = append(pending, sess)
			delete(l.udpSessions, key)
		}
	}
	l.sessionsMu.Unlock()
	if len(pending) == 0 {
		return
	}
	limiterinfo, _ := limiter.GetLimiter(l.Tag)
	if limiterinfo != nil {
		limiterinfo.AddActiveConn("udp", -int32(len(pending)))
	}
	for _, sess := range pending {
		l.emitUDPSession(limiterinfo, sess, 0, 0, false, nil)
	}
}

func classifyHy2UDPCloseReason(err error, rejectReason string) string {
	if rejectReason != "" {
		return "policy_kick"
	}
	if err == nil {
		return "idle_timeout"
	}
	if strings.Contains(err.Error(), "udp client disconnected") {
		return "client_reset"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "read_timeout"
	}
	return "upstream_reset"
}

func (l *serverLogger) emitUDPSession(limiterinfo *limiter.Limiter, sess hyUDPSession, tx, rx uint64, tracked bool, err error) {
	reason := sess.rejectReason
	if reason == "" {
		reason = detailedPolicyRejectionReason("udp", sess.target, err)
	}
	action := "allow"
	if reason != "" {
		action = "reject"
	}
	var udpTargets uint16
	if len(sess.targets) > 0 {
		udpTargets = uint16(len(sess.targets))
	} else if action == "allow" && sess.target != "" {
		udpTargets = 1
	}
	origIP := rejectedDestinationIP(err)
	if action == "allow" && limiterinfo != nil {
		if dec := limiterinfo.RecordOutboundResult(format.UserTag(l.Tag, sess.user), "udp", sess.target, origIP, rx, time.Since(sess.start), reason); dec.Shadow && reason == "" {
			reason = "shadow:abuse:" + dec.Reason
		}
	}
	details := accesslog.Details{
		StartTime:      sess.start,
		Action:         action,
		RejectReason:   reason,
		OrigDestIP:     origIP,
		OutboundTag:    sess.outboundTag,
		CoreType:       "hy2",
		UploadBytes:    tx,
		DownloadBytes:  rx,
		CloseReason:    classifyHy2UDPCloseReason(err, reason),
		EntryTag:       sess.entryTag,
		TrafficTracked: tracked,
		UDPTargets:     udpTargets,
	}
	if !accesslog.Enabled() {
		return
	}
	if sess.nodeID > 0 && sess.uid > 0 {
		if event, ok := accesslog.NewDetailedEvent(sess.nodeID, sess.uid, sess.sourceIP, "udp", sess.target, details); ok {
			accesslog.Record(event)
		}
		return
	}
	if limiterinfo != nil {
		limiterinfo.RecordAccessDetail(format.UserTag(l.Tag, sess.user), sess.sourceIP, "udp", sess.target, details)
	}
}

func (l *serverLogger) logRejection(limiterinfo *limiter.Limiter, uuid, reason, message string, fields ...zap.Field) {
	taguuid := format.UserTag(l.Tag, uuid)
	shouldLog, suppressed := limiterinfo.ShouldLogRejection(taguuid, reason)
	if !shouldLog {
		return
	}
	base := []zap.Field{
		zap.String("tag", l.Tag),
		hy2UserLogField(l.Tag, uuid),
		zap.Int("suppressed", suppressed),
	}
	l.logger.Warn(message, append(base, fields...)...)
}

func policyRejectionReason(err error) string {
	switch {
	case errors.Is(err, errSafetyRuleRejected):
		return "safety"
	case errors.Is(err, errPanelRuleRejected):
		return "panel_rule"
	case errors.Is(err, errAbuseGuardRejected):
		return "abuse"
	default:
		return ""
	}
}

func detailedPolicyRejectionReason(network, target string, err error) string {
	var rejection *policyRejectError
	if errors.As(err, &rejection) {
		return rejection.reason
	}
	switch {
	case errors.Is(err, errSafetyRuleRejected):
		var safety *limiter.DestinationSafetyError
		if errors.As(err, &safety) {
			return "safety:" + safety.Reason
		}
		if target != "" {
			if sub, reject := limiter.CheckSafetyDestination(network, target); reject {
				return "safety:" + sub
			}
		}
		return "safety:private_or_special_ip"
	case errors.Is(err, errPanelRuleRejected):
		if err != nil && strings.Contains(err.Error(), "protocol bittorrent") {
			return "panel_protocol:bittorrent"
		}
		return "panel_domain"
	case errors.Is(err, errAbuseGuardRejected):
		return "abuse"
	default:
		return ""
	}
}

// Only literal addresses from structured errors become dest_ip. Hostname-only
// rejections never trigger a fresh DNS query just to enrich a log entry.
func rejectedDestinationIP(err error) string {
	var safety *limiter.DestinationSafetyError
	if !errors.As(err, &safety) {
		return ""
	}
	if ip := net.ParseIP(strings.Trim(destinationHost(safety.Target), "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

func outboundDialErrorReason(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns_error"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "dial_timeout"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection_refused"
	}
	return "dial_error"
}

func initLogger(logLevel string, logFormat string, output string) (*zap.Logger, error) {
	level, ok := logLevelMap[strings.ToLower(logLevel)]
	if !ok {
		return nil, fmt.Errorf("unsupported log level: %s", logLevel)
	}
	enc, ok := logFormatMap[strings.ToLower(logFormat)]
	if !ok {
		return nil, fmt.Errorf("unsupported log format: %s", logFormat)
	}
	outputPaths := []string{"stderr"}
	if output != "" {
		outputPaths = []string{output}
	}
	c := zap.Config{
		Level:             zap.NewAtomicLevelAt(level),
		DisableCaller:     true,
		DisableStacktrace: true,
		Encoding:          strings.ToLower(logFormat),
		EncoderConfig:     enc,
		OutputPaths:       outputPaths,
		ErrorOutputPaths:  outputPaths,
	}
	logger, err := c.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize logger: %s", err)
	}
	return logger, nil
}

func extractIPFromAddr(addr net.Addr) string {
	switch v := addr.(type) {
	case *net.TCPAddr:
		return v.IP.String()
	case *net.UDPAddr:
		return v.IP.String()
	case *net.IPAddr:
		return v.IP.String()
	default:
		return ""
	}
}
