package hy2

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/sniff"
	"go.uber.org/zap"
)

var errAbuseGuardRejected = errors.New("destination rejected by abuse guard")

// Keep the QUIC/TLS parser's input strictly bounded per sniff operation. This
// also limits memory amplification in third-party sniffers on malformed UDP.
const maxUDPSniffBytes = 64 * 1024

type hy2StreamEntry struct {
	user         string
	uid          int
	nodeID       int
	sourceIP     string
	stats        *server.StreamStats
	mu           sync.Mutex
	sniffProto   string
	rejectReason string
}

type hy2StreamUsers struct {
	users sync.Map // map[server.HyStream]*hy2StreamEntry
}

func (t *hy2StreamUsers) Store(stream server.HyStream, stats *server.StreamStats, sourceIP string, uid, nodeID int) {
	entry := &hy2StreamEntry{
		user:     authUser(stats.AuthID),
		uid:      uid,
		nodeID:   nodeID,
		sourceIP: sourceIP,
		stats:    stats,
	}
	t.users.Store(stream, entry)
}

func (t *hy2StreamUsers) StoreUserOnly(stream server.HyStream, user string) {
	t.users.Store(stream, &hy2StreamEntry{user: user})
}

func (t *hy2StreamUsers) Load(stream server.HyStream) (string, bool) {
	value, ok := t.users.Load(stream)
	if !ok {
		return "", false
	}
	return value.(*hy2StreamEntry).user, true
}

func (t *hy2StreamUsers) LoadEntry(stream server.HyStream) (*hy2StreamEntry, bool) {
	value, ok := t.users.Load(stream)
	if !ok {
		return nil, false
	}
	return value.(*hy2StreamEntry), true
}

func (t *hy2StreamUsers) Take(stream server.HyStream) (*hy2StreamEntry, bool) {
	value, ok := t.users.LoadAndDelete(stream)
	if !ok {
		return nil, false
	}
	return value.(*hy2StreamEntry), true
}

func (t *hy2StreamUsers) Delete(stream server.HyStream) {
	_, _ = t.Take(stream)
}

type policyRequestHook struct {
	tag       string
	delegate  server.RequestHook
	autoSniff server.RequestHook
	streams   *hy2StreamUsers
	logger    *zap.Logger
	events    *serverLogger
	auth      *V2bX
}

func newPolicyRequestHook(tag string, delegate server.RequestHook, streams *hy2StreamUsers, logger *zap.Logger) *policyRequestHook {
	return &policyRequestHook{
		tag:      tag,
		delegate: delegate,
		autoSniff: &sniff.Sniffer{
			Timeout: 2 * time.Second,
		},
		streams: streams,
		logger:  logger,
	}
}

func (h *policyRequestHook) Check(isUDP bool, reqAddr string) bool {
	if h.delegate != nil && h.delegate.Check(isUDP, reqAddr) {
		return true
	}
	limit, err := limiter.GetLimiter(h.tag)
	if err != nil {
		return true
	}
	// Always run the TCP hook so device and account policies can reject this
	// stream synchronously, even when sniffing and abuse detection are disabled.
	return !isUDP || limit.AbuseGuardEnabled() || len(limit.ProtocolRulesSnapshot()) > 0 ||
		limit.HasPortRules() || limit.HasIPRules() ||
		limit.HasDomainRules() && h.autoSniff.Check(isUDP, reqAddr)
}

func (h *policyRequestHook) TCP(stream server.HyStream, reqAddr *string) ([]byte, error) {
	limit, err := limiter.GetLimiter(h.tag)
	if err != nil {
		return nil, fmt.Errorf("get limiter for %s: %w", h.tag, err)
	}

	putback, err := h.runTCPDelegate(stream, reqAddr, limit)
	if err != nil {
		return putback, err
	}
	var entry *hy2StreamEntry
	user := ""
	hasUser := false
	if h.streams != nil {
		if loaded, ok := h.streams.LoadEntry(stream); ok {
			entry = loaded
			user = loaded.user
			hasUser = user != ""
		}
	}
	if hasUser && entry != nil && entry.sourceIP != "" && !limiter.IsDeviceLimitExemptTarget(*reqAddr) {
		if _, reject := limit.CheckLimit(format.UserTag(h.tag, user), entry.sourceIP, true, false); reject {
			entry.mu.Lock()
			entry.rejectReason = "device_limit"
			entry.mu.Unlock()
			return putback, fmt.Errorf("%w: device_limit", errAbuseGuardRejected)
		}
	}
	sniffProto := detectHy2PayloadProtocol("tcp", putback)
	if entry != nil && sniffProto != "" {
		entry.mu.Lock()
		entry.sniffProto = sniffProto
		entry.mu.Unlock()
	}
	if safety, reject := limiter.CheckSafetyDestination("tcp", *reqAddr); reject {
		if entry != nil {
			entry.mu.Lock()
			entry.rejectReason = "safety:" + safety
			entry.mu.Unlock()
		}
		return putback, safetyRuleRejection(safety, *reqAddr)
	}
	if limit.CheckProxyLoop(*reqAddr) {
		if entry != nil {
			entry.mu.Lock()
			entry.rejectReason = "safety:proxy_loop"
			entry.mu.Unlock()
		}
		return putback, safetyRuleRejection("proxy_loop", *reqAddr)
	}
	if reason, ruleErr := h.enforcePanelRules(limit, user, "tcp", *reqAddr, putback); ruleErr != nil {
		if entry != nil {
			entry.mu.Lock()
			entry.rejectReason = reason
			entry.mu.Unlock()
		}
		return putback, ruleErr
	}
	if limit.AbuseGuardEnabled() {
		if !hasUser {
			if entry != nil {
				entry.mu.Lock()
				entry.rejectReason = "abuse:missing_owner"
				entry.mu.Unlock()
			}
			return putback, fmt.Errorf("%w: missing authenticated stream owner", errAbuseGuardRejected)
		}
		decision := limit.CheckOutboundNetwork(format.UserTag(h.tag, user), "tcp", *reqAddr)
		if decision.Reject {
			if entry != nil {
				entry.mu.Lock()
				entry.rejectReason = "abuse:" + decision.Reason
				entry.mu.Unlock()
			}
			taguuid := format.UserTag(h.tag, user)
			if shouldLog, suppressed := limit.ShouldLogRejection(taguuid, "abuse:"+decision.Reason); shouldLog {
				h.logger.Warn("abuse guard rejected TCP request",
					zap.String("tag", h.tag),
					hy2UserLogField(h.tag, user),
					zap.String("target", *reqAddr),
					zap.String("reason", decision.Reason),
					zap.Int("count", decision.Count),
					zap.Int("suppressed", suppressed),
					zap.Time("blocked_until", decision.BlockedUntil))
			}
			return putback, fmt.Errorf("%w: %s", errAbuseGuardRejected, decision.Reason)
		} else if decision.Shadow && decision.Reason != "" && entry != nil {
			entry.mu.Lock()
			entry.rejectReason = "shadow:abuse:" + decision.Reason
			entry.mu.Unlock()
		}
	}
	return putback, nil
}

func (h *policyRequestHook) UDP(packets [][]byte, reqAddr *string) (bool, error) {
	total := 0
	for _, packet := range packets {
		if len(packet) > maxUDPSniffBytes-total {
			return true, fmt.Errorf("UDP sniff input exceeds %d bytes", maxUDPSniffBytes)
		}
		total += len(packet)
	}
	limit, err := limiter.GetLimiter(h.tag)
	if err != nil {
		return true, fmt.Errorf("get limiter for %s: %w", h.tag, err)
	}
	done := true
	if h.delegate != nil && h.delegate.Check(true, *reqAddr) {
		if done, err = h.delegate.UDP(packets, reqAddr); err != nil {
			return true, err
		}
	} else if limit.HasDomainRules() && h.autoSniff.Check(true, *reqAddr) {
		if done, err = h.autoSniff.UDP(packets, reqAddr); err != nil {
			return true, err
		}
	}
	// Check every held datagram; protocol rules must not miss later packets.
	for _, data := range packets {
		if _, err := h.enforcePanelRules(limit, "", "udp", *reqAddr, data); err != nil {
			return true, err
		}
	}
	return done, nil
}

func (h *policyRequestHook) runTCPDelegate(stream server.HyStream, reqAddr *string, limit *limiter.Limiter) ([]byte, error) {
	if h.delegate != nil && h.delegate.Check(false, *reqAddr) {
		return h.delegate.TCP(stream, reqAddr)
	}
	if limit.HasDomainRules() && h.autoSniff.Check(false, *reqAddr) {
		return h.autoSniff.TCP(stream, reqAddr)
	}
	if limit.HasProtocolRule("bittorrent") {
		return readTCPPrefix(stream, 3, 2*time.Second)
	}
	return nil, nil
}

func (h *policyRequestHook) enforcePanelRules(limit *limiter.Limiter, user, network, reqAddr string, firstPayload []byte) (string, error) {
	if port, reject := limit.CheckPortTarget(network, reqAddr); reject {
		if user != "" {
			taguuid := format.UserTag(h.tag, user)
			if shouldLog, suppressed := limit.ShouldLogRejection(taguuid, "panel_port"); shouldLog {
				h.logger.Warn("panel port rule rejected request",
					zap.String("tag", h.tag),
					hy2UserLogField(h.tag, user),
					zap.String("network", network),
					zap.Uint16("port", port),
					zap.Int("suppressed", suppressed))
			}
		}
		return "panel_port", fmt.Errorf("%w: %s/%d", errPanelRuleRejected, network, port)
	}
	target := destinationHost(reqAddr)
	if limit.CheckIPRule(target) {
		if user != "" {
			taguuid := format.UserTag(h.tag, user)
			if shouldLog, suppressed := limit.ShouldLogRejection(taguuid, "panel_ip"); shouldLog {
				h.logger.Warn("panel ip rule rejected request",
					zap.String("tag", h.tag),
					hy2UserLogField(h.tag, user),
					zap.String("network", network),
					zap.String("target", target),
					zap.Int("suppressed", suppressed))
			}
		}
		return "panel_ip", fmt.Errorf("%w: %s", errPanelRuleRejected, target)
	}
	if limit.CheckDomainRule(target) {
		if user != "" {
			taguuid := format.UserTag(h.tag, user)
			if shouldLog, suppressed := limit.ShouldLogRejection(taguuid, "panel_domain"); shouldLog {
				h.logger.Warn("panel rule rejected request",
					zap.String("tag", h.tag),
					hy2UserLogField(h.tag, user),
					zap.String("network", network),
					zap.String("target", target),
					zap.Int("suppressed", suppressed))
			}
		}
		return "panel_domain", fmt.Errorf("%w: %s", errPanelRuleRejected, target)
	}
	if limit.HasProtocolRule("bittorrent") && looksLikeBitTorrent(network, firstPayload) {
		if user != "" {
			taguuid := format.UserTag(h.tag, user)
			if shouldLog, suppressed := limit.ShouldLogRejection(taguuid, "panel_protocol:bittorrent"); shouldLog {
				h.logger.Warn("panel protocol rule rejected request",
					zap.String("tag", h.tag),
					hy2UserLogField(h.tag, user),
					zap.String("network", network),
					zap.String("protocol", "bittorrent"),
					zap.Int("suppressed", suppressed))
			}
		}
		return "panel_protocol:bittorrent", fmt.Errorf("%w: protocol bittorrent", errPanelRuleRejected)
	}
	return "", nil
}

func readTCPPrefix(stream server.HyStream, size int, timeout time.Duration) ([]byte, error) {
	if err := stream.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	defer stream.SetReadDeadline(time.Time{})
	buffer := make([]byte, size)
	n, err := io.ReadFull(stream, buffer)
	if err != nil {
		return buffer[:n], nil
	}
	return buffer, nil
}

func detectHy2PayloadProtocol(network string, payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	if looksLikeBitTorrent(network, payload) {
		return "bittorrent"
	}
	if network == "tcp" {
		if len(payload) >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
			return "tls"
		}
		for _, method := range [][]byte{
			[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
			[]byte("DELETE "), []byte("OPTIONS "), []byte("CONNECT "), []byte("PATCH "),
		} {
			if bytes.HasPrefix(payload, method) {
				return "http"
			}
		}
	} else if network == "udp" {
		if len(payload) >= 5 && (payload[0]&0xc0) == 0xc0 {
			return "quic"
		}
	}
	return ""
}

func looksLikeBitTorrent(network string, payload []byte) bool {
	if network == "tcp" {
		return len(payload) >= 3 && payload[0] == 19 && payload[1] == 'B' && payload[2] == 'i'
	}
	if len(payload) >= 8 && bytes.Equal(payload[:8], []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}) {
		return true
	}
	return len(payload) > 10 && payload[0] == 'd' &&
		(bytes.Contains(payload, []byte("1:y1:q")) || bytes.Contains(payload, []byte("9:get_peers")) ||
			bytes.Contains(payload, []byte("13:announce_peer")))
}

func destinationHost(reqAddr string) string {
	host, _, err := net.SplitHostPort(reqAddr)
	if err != nil {
		return reqAddr
	}
	return host
}
