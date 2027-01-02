package hy2

import (
	"fmt"
	"net"

	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

var _ server.AuthenticatedRequestHook = (*policyRequestHook)(nil)

type policyRejectError struct {
	cause  error
	reason string
}

func (e *policyRejectError) Error() string { return fmt.Sprintf("%v: %s", e.cause, e.reason) }
func (e *policyRejectError) Unwrap() error { return e.cause }

func (h *policyRequestHook) CheckTCPClientAddress(stream server.HyStream, authID string, addr net.Addr, reqAddr string) error {
	err := h.CheckClientAddress(authID, addr)
	if h.streams != nil {
		if entry, ok := h.streams.LoadEntry(stream); ok {
			entry.mu.Lock()
			entry.sourceIP = extractIPFromAddr(addr)
			if err != nil {
				entry.rejectReason = "device_limit"
			}
			entry.mu.Unlock()
		}
	}
	return err
}

func (h *policyRequestHook) CheckClientAddress(authID string, addr net.Addr) error {
	limit, err := limiter.GetLimiter(h.tag)
	if err != nil {
		return err
	}
	if h.auth != nil {
		h.auth.mutex.RLock()
		defer h.auth.mutex.RUnlock()
		uid, active := h.auth.usersMap[h.tag][authUser(authID)]
		identity, exists := limit.UserLimitInfo.Load(format.UserTag(h.tag, authUser(authID)))
		if !active || !exists || identity.(*limiter.UserLimitInfo).UID != uid {
			return fmt.Errorf("%w: inactive_user", errAbuseGuardRejected)
		}
	}
	if h.events != nil && !h.events.trackDevice(authID, authUser(authID), addr, limit, false) {
		return fmt.Errorf("%w: device_limit", errAbuseGuardRejected)
	}
	return nil
}

// Numeric panel IDs remain useful in diagnostics without exposing credentials.
func hy2UserLogField(tag, user string) zap.Field {
	if limit, err := limiter.GetLimiter(tag); err == nil {
		if value, ok := limit.UserLimitInfo.Load(format.UserTag(tag, authUser(user))); ok {
			return zap.Int("uid", value.(*limiter.UserLimitInfo).UID)
		}
	}
	return zap.Int("uid", 0)
}

func (h *policyRequestHook) authenticatedUDPPolicy(authID, reqAddr string, payload []byte, association bool) error {
	limit, err := limiter.GetLimiter(h.tag)
	if err != nil {
		return fmt.Errorf("get UDP limiter: %w", err)
	}
	user := authUser(authID)
	taguuid := format.UserTag(h.tag, user)
	if _, active := limit.UserLimitInfo.Load(taguuid); !active {
		return fmt.Errorf("%w: inactive user", errAbuseGuardRejected)
	}
	sourceIP := ""
	if h.events != nil {
		sourceIP = h.events.deviceIP(authID)
	}
	var reason string
	if safety, reject := limiter.CheckSafetyDestination("udp", reqAddr); reject {
		reason, err = "safety:"+safety, safetyRuleRejection(safety, reqAddr)
	} else if limit.CheckProxyLoop(reqAddr) {
		reason, err = "safety:proxy_loop", safetyRuleRejection("proxy_loop", reqAddr)
	} else {
		reason, err = h.enforcePanelRules(limit, user, "udp", reqAddr, payload)
	}
	if err == nil {
		var decision limiter.AbuseDecision
		if association {
			decision = limit.CheckOutboundNetwork(taguuid, "udp", reqAddr)
		} else {
			decision = limit.CheckUDPDatagram(taguuid, reqAddr)
		}
		if decision.Reject {
			reason = "abuse:" + decision.Reason
			err = fmt.Errorf("%w: %s", errAbuseGuardRejected, decision.Reason)
		}
	}
	if err != nil {
		// Association failures are emitted once by UDPError after the server
		// closes the failed association. Later datagram drops have no such event.
		if !association {
			limit.RecordAccessDetail(taguuid, sourceIP, "udp", reqAddr, accesslog.Details{
				Action: "reject", RejectReason: reason, CoreType: "hy2",
			})
			if h.events != nil {
				h.events.logRejection(limit, user, reason, "policy rejected UDP datagram", zap.String("target", reqAddr))
			}
		}
		return &policyRejectError{cause: err, reason: reason}
	}
	return err
}

func (h *policyRequestHook) CheckUDPAssociation(authID string, _ uint32, reqAddr string) error {
	return h.authenticatedUDPPolicy(authID, reqAddr, nil, true)
}

func (h *policyRequestHook) CheckUDPPacket(authID string, _ uint32, reqAddr string, payload []byte) error {
	return h.authenticatedUDPPolicy(authID, reqAddr, payload, false)
}

func (h *policyRequestHook) RecordUDPTarget(authID string, sessionID uint32, reqAddr string) {
	if h.events != nil {
		h.events.recordUDPTarget(authID, sessionID, reqAddr)
	}
}
