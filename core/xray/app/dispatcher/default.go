package dispatcher

//go:generate go run github.com/xtls/xray-core/common/errors/errorgen

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/common/rate"
	"github.com/InazumaV/V2bX/limiter"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

var errSniffingTimeout = errors.New("timeout on sniffing")

type cachedReader struct {
	sync.Mutex
	reader buf.TimeoutReader
	cache  buf.MultiBuffer
}

func (r *cachedReader) Cache(b *buf.Buffer, deadline time.Duration) error {
	mb, err := r.reader.ReadMultiBufferTimeout(deadline)
	if err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	r.Lock()
	if !mb.IsEmpty() {
		r.cache, _ = buf.MergeMulti(r.cache, mb)
	}
	b.Clear()
	rawBytes := b.Extend(min(r.cache.Len(), b.Cap()))
	n := r.cache.Copy(rawBytes)
	b.Resize(0, int32(n))
	r.Unlock()
	return nil
}

func (r *cachedReader) readInternal() buf.MultiBuffer {
	r.Lock()
	defer r.Unlock()

	if r.cache != nil && !r.cache.IsEmpty() {
		mb := r.cache
		r.cache = nil
		return mb
	}

	return nil
}

func (r *cachedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBuffer()
}

func (r *cachedReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb := r.readInternal()
	if mb != nil {
		return mb, nil
	}

	return r.reader.ReadMultiBufferTimeout(timeout)
}

func (r *cachedReader) Interrupt() {
	r.Lock()
	if r.cache != nil {
		r.cache = buf.ReleaseMulti(r.cache)
	}
	r.Unlock()
	common.Interrupt(r.reader)
}

// DefaultDispatcher is a default implementation of Dispatcher.
type DefaultDispatcher struct {
	ohm          outbound.Manager
	router       routing.Router
	policy       policy.Manager
	stats        stats.Manager
	fdns         dns.FakeDNSEngine
	Counter      sync.Map
	LinkManagers sync.Map // map[string]*LinkManager
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		d := new(DefaultDispatcher)
		if err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, dc dns.Client) error {
			core.OptionalFeatures(ctx, func(fdns dns.FakeDNSEngine) {
				d.fdns = fdns
			})
			return d.Init(config.(*Config), om, router, pm, sm)
		}); err != nil {
			return nil, err
		}
		return d, nil
	}))
}

// Init initializes DefaultDispatcher.
func (d *DefaultDispatcher) Init(config *Config, om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager) error {
	d.ohm = om
	d.router = router
	d.policy = pm
	d.stats = sm
	return nil
}

// Type implements common.HasType.
func (*DefaultDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

// Start implements common.Runnable.
func (*DefaultDispatcher) Start() error {
	return nil
}

// Close implements common.Closable.
func (*DefaultDispatcher) Close() error { return nil }

type xrayConnStatsKey struct{}

type xrayConnStats struct {
	up          atomic.Int64
	down        atomic.Int64
	closeReason atomic.Pointer[string]
	start       time.Time
	flow        *trackedLink
	linkDone    chan struct{}
}

func formatXrayDestinationTarget(destination net.Destination) string {
	var destStr string
	if destination.Address.Family().IsDomain() {
		destStr = destination.Address.Domain()
	} else {
		destStr = destination.Address.IP().String()
	}
	if strings.Contains(destStr, ":") {
		return fmt.Sprintf("[%s]:%d", destStr, destination.Port)
	}
	return fmt.Sprintf("%s:%d", destStr, destination.Port)
}

func xrayNetworkName(n net.Network) string {
	if n == net.Network_UDP {
		return "udp"
	}
	return "tcp"
}

func isBlockedOutbound(outTag string, selected proxy.Outbound) bool {
	tag := strings.ToLower(strings.TrimSpace(outTag))
	if tag == "block" || tag == "reject" ||
		strings.HasPrefix(tag, "block-") || strings.HasPrefix(tag, "block_") ||
		strings.HasPrefix(tag, "reject-") || strings.HasPrefix(tag, "reject_") {
		return true
	}
	if selected == nil {
		return false
	}
	return strings.Contains(strings.ToLower(fmt.Sprintf("%T", selected)), "blackhole")
}

func selectedProxy(h outbound.Handler) proxy.Outbound {
	handler, ok := h.(interface{ GetOutbound() proxy.Outbound })
	if !ok {
		return nil
	}
	return handler.GetOutbound()
}

func (d *DefaultDispatcher) getLink(ctx context.Context, destination net.Destination) (*transport.Link, *transport.Link, *limiter.Limiter, *xrayConnStats, error) {
	network := destination.Network
	opt := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opt...)
	downlinkReader, downlinkWriter := pipe.New(opt...)

	inboundLink := &transport.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	outboundLink := &transport.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	cs := &xrayConnStats{start: time.Now()}
	var limit *limiter.Limiter
	var err error
	if user != nil && len(user.Email) > 0 {
		limit, err = limiter.GetLimiter(sessionInbound.Tag)
		if err != nil {
			errors.LogInfo(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			common.Close(outboundLink.Writer)
			common.Close(inboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			common.Interrupt(inboundLink.Reader)
			return nil, nil, nil, nil, errors.New("get limiter ", sessionInbound.Tag, " error: ", err)
		}
		// Speed Limit and Device Limit
		sourceIP := sessionInbound.Source.Address.IP().String()
		w, reject := limit.CheckLimit(user.Email,
			sourceIP,
			network == net.Network_TCP,
			false)
		if reject {
			limit.RecordAccessDetail(user.Email, sourceIP, xrayNetworkName(network), formatXrayDestinationTarget(destination), accesslog.Details{
				StartTime:      cs.start,
				Action:         "reject",
				RejectReason:   "device_limit",
				CoreType:       "xray",
				TrafficTracked: true,
			})
			if shouldLog, suppressed := limit.ShouldLogRejection(user.Email, "connection_or_device_limit"); shouldLog {
				errors.LogInfo(ctx, "Rejected user ", limit.UserLabel(user.Email),
					" source ", sourceIP,
					": reason=connection_or_device_limit suppressed=", suppressed)
			}
			common.Close(outboundLink.Writer)
			common.Close(inboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			common.Interrupt(inboundLink.Reader)
			return nil, nil, nil, nil, errors.New("Limited user by conn or ip")
		}
		cs.flow = d.trackUserLink(ctx, user, outboundLink)
		if cs.flow == nil {
			common.Interrupt(outboundLink.Writer)
			common.Interrupt(outboundLink.Reader)
			return nil, nil, nil, nil, errors.New("user is no longer active")
		}
		if w != nil {
			sessionInbound.CanSpliceCopy = 3
			inboundLink.Writer = rate.NewRateLimitWriter(inboundLink.Writer, w)
			outboundLink.Writer = rate.NewRateLimitWriter(outboundLink.Writer, w)
		}
		t := counter.LoadOrCreate(&d.Counter, sessionInbound.Tag)

		ts := t.GetCounter(user.Email)
		upcounter := &counter.XrayTrafficCounter{V: &ts.UpCounter, Conn: &cs.up}
		downcounter := &counter.XrayTrafficCounter{V: &ts.DownCounter, Conn: &cs.down}
		inboundLink.Writer = &dispatcher.SizeStatWriter{
			Counter: upcounter,
			Writer:  inboundLink.Writer,
		}
		outboundLink.Writer = &dispatcher.SizeStatWriter{
			Counter: downcounter,
			Writer:  outboundLink.Writer,
		}
	}

	return inboundLink, outboundLink, limit, cs, nil
}

func (d *DefaultDispatcher) shouldOverride(ctx context.Context, result SniffResult, request session.SniffingRequest, destination net.Destination) bool {
	domain := result.Domain()
	if domain == "" {
		return false
	}
	if request.ExcludeForDomain != nil && request.ExcludeForDomain.MatchAny(strings.ToLower(domain)) {
		return false
	}
	if request.ExcludeForIP != nil && destination.Address.Family().IsIP() && request.ExcludeForIP.Match(destination.Address.IP()) {
		return false
	}
	protocolString := result.Protocol()
	if resComp, ok := result.(SnifferResultComposite); ok {
		protocolString = resComp.ProtocolForDomainResult()
	}
	for _, p := range request.OverrideDestinationForProtocol {
		if strings.HasPrefix(protocolString, p) || strings.HasPrefix(p, protocolString) {
			return true
		}
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && protocolString != "bittorrent" && p == "fakedns" &&
			destination.Address.Family().IsIP() && fkr0.IsIPInIPPool(destination.Address) {
			errors.LogInfo(ctx, "Using sniffer ", protocolString, " since the fake DNS missed")
			return true
		}
		if resultSubset, ok := result.(SnifferIsProtoSubsetOf); ok {
			if resultSubset.IsProtoSubsetOf(p) {
				return true
			}
		}
	}

	return false
}

// Dispatch implements routing.Dispatcher.
func (d *DefaultDispatcher) Dispatch(ctx context.Context, destination net.Destination) (*transport.Link, error) {
	if !destination.IsValid() {
		panic("Dispatcher: Invalid destination.")
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	sniffingRequest := content.SniffingRequest
	inbound, outbound, l, cs, err := d.getLink(ctx, destination)
	if err != nil {
		return nil, err
	}
	if cs.flow != nil {
		ctx = cs.flow.ctx
	}
	ctx = context.WithValue(ctx, xrayConnStatsKey{}, cs)
	go func() {
		if cs.flow != nil {
			defer cs.flow.finishAfter(cs)
		}
		if !sniffingRequest.Enabled {
			d.routedDispatch(ctx, outbound, destination, l, "")
			return
		}
		cReader := &cachedReader{
			reader: outbound.Reader.(*pipe.Reader),
		}
		outbound.Reader = cReader
		result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
		if err == nil {
			content.Protocol = result.Protocol()
		}
		if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
			domain := result.Domain()
			errors.LogInfo(ctx, "sniffed domain: ", domain)
			destination.Address = net.ParseAddress(domain)
			protocol := result.Protocol()
			if resComp, ok := result.(SnifferResultComposite); ok {
				protocol = resComp.ProtocolForDomainResult()
			}
			isFakeIP := false
			if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && ob.Target.Address.Family().IsIP() && fkr0.IsIPInIPPool(ob.Target.Address) {
				isFakeIP = true
			}
			if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
				ob.RouteTarget = destination
			} else {
				ob.Target = destination
			}
		}
		d.routedDispatch(ctx, outbound, destination, l, content.Protocol)
	}()
	return inbound, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *DefaultDispatcher) DispatchLink(ctx context.Context, destination net.Destination, outbound *transport.Link) error {
	if !destination.IsValid() {
		return errors.New("Dispatcher: Invalid destination.")
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]
	ob.OriginalTarget = destination
	ob.Target = destination
	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}

	sessionInbound := session.InboundFromContext(ctx)
	var user *protocol.MemoryUser
	if sessionInbound != nil {
		user = sessionInbound.User
	}

	cs := &xrayConnStats{start: time.Now()}
	ctx = context.WithValue(ctx, xrayConnStatsKey{}, cs)
	var limit *limiter.Limiter
	var err error
	if user != nil && len(user.Email) > 0 {
		limit, err = limiter.GetLimiter(sessionInbound.Tag)
		if err != nil {
			errors.LogInfo(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			common.Close(outbound.Writer)
			common.Interrupt(outbound.Reader)
			return errors.New("get limiter ", sessionInbound.Tag, " error: ", err)
		}
		// Speed Limit and Device Limit
		sourceIP := sessionInbound.Source.Address.IP().String()
		w, reject := limit.CheckLimit(user.Email,
			sourceIP,
			destination.Network == net.Network_TCP,
			false)
		if reject {
			limit.RecordAccessDetail(user.Email, sourceIP, xrayNetworkName(destination.Network), formatXrayDestinationTarget(destination), accesslog.Details{
				StartTime:      cs.start,
				Action:         "reject",
				RejectReason:   "device_limit",
				CoreType:       "xray",
				TrafficTracked: true,
			})
			if shouldLog, suppressed := limit.ShouldLogRejection(user.Email, "connection_or_device_limit"); shouldLog {
				errors.LogInfo(ctx, "Rejected user ", limit.UserLabel(user.Email),
					" source ", sourceIP,
					": reason=connection_or_device_limit suppressed=", suppressed)
			}
			common.Close(outbound.Writer)
			common.Interrupt(outbound.Reader)
			return errors.New("Limited user by conn or ip")
		}
		cs.flow = d.trackUserLink(ctx, user, outbound)
		if cs.flow == nil {
			common.Interrupt(outbound.Writer)
			common.Interrupt(outbound.Reader)
			return errors.New("user is no longer active")
		}
		ctx = context.WithValue(cs.flow.ctx, xrayConnStatsKey{}, cs)
		defer cs.flow.finishAfter(cs)
		if w != nil {
			sessionInbound.CanSpliceCopy = 3
			outbound.Writer = rate.NewRateLimitWriter(outbound.Writer, w)
		}
		t := counter.LoadOrCreate(&d.Counter, sessionInbound.Tag)

		ts := t.GetCounter(user.Email)
		downcounter := &counter.XrayTrafficCounter{V: &ts.DownCounter, Conn: &cs.down}
		timeoutReader, ok := outbound.Reader.(buf.TimeoutReader)
		if !ok {
			timeoutReader = &buf.TimeoutWrapperReader{Reader: outbound.Reader}
		}
		outbound.Reader = &CounterReader{
			Reader:      timeoutReader,
			Counter:     &ts.UpCounter,
			Conn:        &cs.up,
			CloseReason: &cs.closeReason,
		}
		outbound.Writer = &dispatcher.SizeStatWriter{
			Counter: downcounter,
			Writer:  outbound.Writer,
		}
	}

	sniffingRequest := content.SniffingRequest
	if !sniffingRequest.Enabled {
		d.routedDispatch(ctx, outbound, destination, limit, "")
	} else {
		cReader := &cachedReader{
			reader: outbound.Reader.(buf.TimeoutReader),
		}
		outbound.Reader = cReader
		result, err := sniffer(ctx, cReader, sniffingRequest.MetadataOnly, destination.Network)
		if err == nil {
			content.Protocol = result.Protocol()
		}
		if err == nil && d.shouldOverride(ctx, result, sniffingRequest, destination) {
			domain := result.Domain()
			errors.LogInfo(ctx, "sniffed domain: ", domain)
			destination.Address = net.ParseAddress(domain)
			protocol := result.Protocol()
			if resComp, ok := result.(SnifferResultComposite); ok {
				protocol = resComp.ProtocolForDomainResult()
			}
			isFakeIP := false
			if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.Target.Address) {
				isFakeIP = true
			}
			if sniffingRequest.RouteOnly && protocol != "fakedns" && protocol != "fakedns+others" && !isFakeIP {
				ob.RouteTarget = destination
			} else {
				ob.Target = destination
			}
		}
		d.routedDispatch(ctx, outbound, destination, limit, content.Protocol)
	}

	return nil
}

func sniffer(ctx context.Context, cReader *cachedReader, metadataOnly bool, network net.Network) (SniffResult, error) {
	payload := buf.NewWithSize(32767)
	defer payload.Release()

	sniffer := NewSniffer(ctx)

	metaresult, metadataErr := sniffer.SniffMetadata(ctx)

	if metadataOnly {
		return metaresult, metadataErr
	}

	contentResult, contentErr := func() (SniffResult, error) {
		cacheDeadline := 200 * time.Millisecond
		totalAttempt := 0
		for {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
				cachingStartingTimeStamp := time.Now()
				err := cReader.Cache(payload, cacheDeadline)
				if err != nil {
					return nil, err
				}
				cachingTimeElapsed := time.Since(cachingStartingTimeStamp)
				cacheDeadline -= cachingTimeElapsed

				if !payload.IsEmpty() {
					result, err := sniffer.Sniff(ctx, payload.Bytes(), network)
					switch err {
					case common.ErrNoClue: // No Clue: protocol not matches, and sniffer cannot determine whether there will be a match or not
						totalAttempt++
					case protocol.ErrProtoNeedMoreData: // Protocol Need More Data: protocol matches, but need more data to complete sniffing
						// in this case, do not add totalAttempt(allow to read until timeout)
					default:
						return result, err
					}
				} else {
					totalAttempt++
				}
				if totalAttempt >= 2 || cacheDeadline <= 0 {
					return nil, errSniffingTimeout
				}
			}
		}
	}()
	if contentErr != nil && metadataErr == nil {
		return metaresult, nil
	}
	if contentErr == nil && metadataErr == nil {
		return CompositeResult(metaresult, contentResult), nil
	}
	return contentResult, contentErr
}

func (d *DefaultDispatcher) routedDispatch(ctx context.Context, link *transport.Link, destination net.Destination, l *limiter.Limiter, protocol string) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	cs, _ := ctx.Value(xrayConnStatsKey{}).(*xrayConnStats)
	if cs == nil {
		cs = &xrayConnStats{start: time.Now()}
		if statWriter, ok := link.Writer.(*dispatcher.SizeStatWriter); ok {
			if xtc, ok := statWriter.Counter.(*counter.XrayTrafficCounter); ok && xtc.Conn == nil {
				xtc.Conn = &cs.down
			}
		}
	}

	var origDestIP string
	if ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address.Family().IsIP() {
		isFakeIP := false
		if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(ob.OriginalTarget.Address) {
			isFakeIP = true
		}
		if !isFakeIP {
			origDestIP = ob.OriginalTarget.Address.IP().String()
		}
	}

	network := xrayNetworkName(destination.Network)
	destinationKey := formatXrayDestinationTarget(destination)

	sessionInbound := session.InboundFromContext(ctx)
	hasAuthUser := sessionInbound != nil && sessionInbound.User != nil
	if hasAuthUser {
		if l == nil {
			var err error
			l, err = limiter.GetLimiter(sessionInbound.Tag)
			if err != nil {
				errors.LogError(ctx, "get limiter ", sessionInbound.Tag, " error: ", err)
			}
		}
		if l != nil {
			sourceIP := sessionInbound.Source.Address.IP().String()
			userEmail := sessionInbound.User.Email
			recordReject := func(reason string) {
				l.RecordAccessDetail(userEmail, sourceIP, network, destinationKey, accesslog.Details{
					StartTime:      cs.start,
					OrigDestIP:     origDestIP,
					Action:         "reject",
					RejectReason:   reason,
					SniffProtocol:  protocol,
					CoreType:       "xray",
					TrafficTracked: true,
				})
			}
			var destStr string
			if destination.Address.Family().IsDomain() {
				destStr = destination.Address.Domain()
			} else {
				destStr = destination.Address.IP().String()
			}
			if reason, reject := limiter.CheckSafetyDestination(destination.Network.String(), destinationKey); reject {
				recordReject("safety:" + reason)
				if shouldLog, suppressed := l.ShouldLogRejection(userEmail, "safety:"+reason); shouldLog {
					errors.LogError(ctx, fmt.Sprintf(
						"Node safety rule rejected user %s target %s: reason=%s suppressed=%d",
						l.UserLabel(userEmail),
						destinationKey,
						reason,
						suppressed))
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if l.CheckProxyLoop(destinationKey) {
				recordReject("safety:proxy_loop")
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if origDestIP != "" {
				origKey := fmt.Sprintf("%s:%d", origDestIP, destination.Port)
				if strings.Contains(origDestIP, ":") {
					origKey = fmt.Sprintf("[%s]:%d", origDestIP, destination.Port)
				}
				if reason, reject := limiter.CheckSafetyDestination(destination.Network.String(), origKey); reject {
					recordReject("safety:" + reason)
					common.Close(link.Writer)
					common.Interrupt(link.Reader)
					return
				}
			}
			if l.CheckPortRule(network, uint16(destination.Port)) {
				recordReject("panel_port")
				if shouldLog, suppressed := l.ShouldLogRejection(userEmail, "panel_port"); shouldLog {
					errors.LogError(ctx, fmt.Sprintf(
						"Panel port rule rejected user %s target %s: reason=panel_port suppressed=%d",
						l.UserLabel(userEmail),
						destinationKey,
						suppressed))
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if l.CheckIPRule(destStr) || (origDestIP != "" && l.CheckIPRule(origDestIP)) {
				recordReject("panel_ip")
				if shouldLog, suppressed := l.ShouldLogRejection(userEmail, "panel_ip"); shouldLog {
					errors.LogError(ctx, fmt.Sprintf(
						"Panel IP rule rejected user %s target %s: reason=panel_ip suppressed=%d",
						l.UserLabel(userEmail),
						destinationKey,
						suppressed))
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if l.CheckDomainRule(destStr) {
				recordReject("panel_domain")
				if shouldLog, suppressed := l.ShouldLogRejection(userEmail, "panel_domain"); shouldLog {
					errors.LogError(ctx, fmt.Sprintf(
						"Panel rule rejected user %s target %s: reason=panel_domain suppressed=%d",
						l.UserLabel(userEmail),
						destStr,
						suppressed))
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if len(protocol) != 0 {
				if l.CheckProtocolRule(protocol) {
					recordReject("panel_protocol:" + protocol)
					if shouldLog, suppressed := l.ShouldLogRejection(userEmail, "panel_protocol:"+protocol); shouldLog {
						errors.LogError(ctx, fmt.Sprintf(
							"Panel protocol rule rejected user %s target %s: reason=panel_protocol suppressed=%d",
							l.UserLabel(userEmail),
							protocol,
							suppressed))
					}
					common.Close(link.Writer)
					common.Interrupt(link.Reader)
					return
				}
			}
		}
	}

	var handler outbound.Handler

	routingLink := routing_session.AsRoutingContext(ctx)
	inTag := routingLink.GetInboundTag()
	isPickRoute := 0
	if forcedOutboundTag := session.GetForcedOutboundTagFromContext(ctx); forcedOutboundTag != "" {
		ctx = session.SetForcedOutboundTagToContext(ctx, "")
		if h := d.ohm.GetHandler(forcedOutboundTag); h != nil {
			isPickRoute = 1
			errors.LogInfo(ctx, "taking platform initialized detour [", forcedOutboundTag, "] for [", destination, "]")
			handler = h
		} else {
			errors.LogError(ctx, "non existing tag for platform initialized detour: ", forcedOutboundTag)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
	} else if d.router != nil {
		if route, err := d.router.PickRoute(routingLink); err == nil {
			outTag := route.GetOutboundTag()
			if h := d.ohm.GetHandler(outTag); h != nil {
				isPickRoute = 2
				if route.GetRuleTag() == "" {
					errors.LogInfo(ctx, "taking detour [", outTag, "] for [", destination, "]")
				} else {
					errors.LogInfo(ctx, "Hit route rule: [", route.GetRuleTag(), "] so taking detour [", outTag, "] for [", destination, "]")
				}
				handler = h
			} else {
				errors.LogWarning(ctx, "non existing outTag: ", outTag)
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return // DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g., VLESS Reverse Proxy
			}
		} else {
			errors.LogInfo(ctx, "default route for ", destination)
		}
	}

	if handler == nil {
		handler = d.ohm.GetDefaultHandler()
	}

	if handler == nil {
		errors.LogInfo(ctx, "default outbound handler not exist")
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}

	outTag := handler.Tag()
	ob.Tag = outTag

	if hasAuthUser && l != nil {
		sourceIP := sessionInbound.Source.Address.IP().String()
		userEmail := sessionInbound.User.Email
		selected := selectedProxy(handler)
		if isBlockedOutbound(outTag, selected) {
			l.RecordAccessDetail(userEmail, sourceIP, network, destinationKey, accesslog.Details{
				StartTime:      cs.start,
				OrigDestIP:     origDestIP,
				Action:         "reject",
				RejectReason:   "route_block",
				SniffProtocol:  protocol,
				OutboundTag:    outTag,
				CoreType:       "xray",
				TrafficTracked: true,
			})
		} else {
			device, reject := l.AdmitDeviceForTarget(userEmail, sourceIP, destinationKey)
			if reject {
				l.RecordAccessDetail(userEmail, sourceIP, network, destinationKey, accesslog.Details{
					StartTime: cs.start, OrigDestIP: origDestIP, Action: "reject", RejectReason: "device_limit",
					SniffProtocol: protocol, CoreType: "xray", OutboundTag: outTag,
				})
				if logEvent, suppressed := l.ShouldLogRejection(userEmail, "device_limit"); logEvent {
					errors.LogInfo(ctx, "Rejected user ", l.UserLabel(userEmail), " source ", sourceIP,
						": reason=device_limit suppressed=", suppressed)
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if decision := l.CheckOutboundNetwork(userEmail, network, destinationKey); decision.Reject {
				device.Close()
				l.RecordAccessDetail(userEmail, sourceIP, network, destinationKey, accesslog.Details{
					StartTime:      cs.start,
					OrigDestIP:     origDestIP,
					Action:         "reject",
					RejectReason:   "abuse:" + decision.Reason,
					SniffProtocol:  protocol,
					OutboundTag:    outTag,
					CoreType:       "xray",
					TrafficTracked: true,
				})
				if shouldLog, suppressed := l.ShouldLogRejection(userEmail, "abuse:"+decision.Reason); shouldLog {
					errors.LogError(ctx, "Abuse guard rejected user ", l.UserLabel(userEmail),
						" target ", destinationKey, ": reason=", decision.Reason, " count=", decision.Count,
						" blocked_until=", decision.BlockedUntil.UTC().Format(time.RFC3339), " suppressed=", suppressed)
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			} else if decision.Shadow && decision.Reason != "" {
				l.RecordAccessDetail(userEmail, sourceIP, network, destinationKey, accesslog.Details{
					StartTime:      cs.start,
					OrigDestIP:     origDestIP,
					Action:         "allow",
					RejectReason:   "shadow:abuse:" + decision.Reason,
					SniffProtocol:  protocol,
					OutboundTag:    outTag,
					CoreType:       "xray",
					TrafficTracked: true,
				})
			}
			if network == "udp" {
				fallback := ob.Target
				if !fallback.IsValid() {
					fallback = destination
				}
				link.Reader = &udpPolicyReader{
					Reader:    link.Reader,
					ctx:       ctx,
					limiter:   l,
					fallback:  fallback,
					userEmail: userEmail,
					sourceIP:  sourceIP,
					outTag:    outTag,
				}
			}
			cs.linkDone = make(chan struct{})
			targetIP, action, reason := origDestIP, "allow", ""
			var dialMs uint16
			var dial *directDialResult
			if _, direct := selected.(*freedom.Handler); direct {
				dial = &directDialResult{outbound: ob, limiter: l}
				ctx = context.WithValue(ctx, directDialKey{}, dial)
			}
			l.AddActiveConn(network, 1)
			closed := make(chan struct{})
			trackLink(ctx, link, device, func() {
				l.AddActiveConn(network, -1)
				close(closed)
			})
			report := func() {
				defer close(cs.linkDone)
				if dial != nil {
					targetIP, action, reason, dialMs = dial.details(origDestIP)
				}
				closeReason := "normal_eof"
				if reason != "" {
					closeReason = reason
				} else if cs.flow != nil && cs.flow.kicked.Load() {
					closeReason = "policy_kick"
				} else if r := cs.closeReason.Load(); r != nil && *r != "" {
					closeReason = *r
				} else if cs.flow != nil && cs.flow.ctx.Err() != nil && network == "udp" {
					closeReason = "idle_timeout"
				}
				downBytes := uint64(max(0, cs.down.Load()))
				upBytes := uint64(max(0, cs.up.Load()))
				dur := time.Since(cs.start)
				if dec := l.RecordOutboundResult(userEmail, network, destinationKey, targetIP, downBytes, dur, reason); dec.Shadow && reason == "" {
					reason = "shadow:abuse:" + dec.Reason
				}
				l.RecordAccessDetail(userEmail, sourceIP, network, destinationKey, accesslog.Details{
					StartTime:      cs.start,
					OrigDestIP:     targetIP,
					Action:         action,
					RejectReason:   reason,
					SniffProtocol:  protocol,
					OutboundTag:    outTag,
					CoreType:       "xray",
					UploadBytes:    upBytes,
					DownloadBytes:  downBytes,
					DialMs:         dialMs,
					CloseReason:    closeReason,
					TrafficTracked: true,
				})
			}
			// A raw TCP splice commits its counter before Dispatch returns.
			// Mux can return early, in which case retain both close hooks.
			defer func() {
				select {
				case <-closed:
					report()
				default:
					go func() {
						<-closed
						report()
					}()
				}
			}()
		}
	}

	if accessMessage := log.AccessMessageFromContext(ctx); accessMessage != nil {
		if tag := outTag; tag != "" {
			if inTag == "" {
				accessMessage.Detour = tag
			} else if isPickRoute == 1 {
				accessMessage.Detour = inTag + " ==> " + tag
			} else if isPickRoute == 2 {
				accessMessage.Detour = inTag + " -> " + tag
			} else {
				accessMessage.Detour = inTag + " >> " + tag
			}
		}
		log.Record(accessMessage)
	}

	handler.Dispatch(ctx, link)
}
