package accesslog

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

type Event struct {
	StartedAt      string `json:"started_at,omitempty"`
	Time           string `json:"time"`
	Network        string `json:"network"`
	NodeID         int    `json:"node_id"`
	UserID         int    `json:"user_id"`
	UserIP         string `json:"user_ip"`
	Host           string `json:"host"`
	DestIP         string `json:"dest_ip"`
	DestPort       uint16 `json:"dest_port"`
	Action         string `json:"action"`
	RejectReason   string `json:"reject_reason"`
	SniffProtocol  string `json:"sniff_protocol"`
	OutboundTag    string `json:"outbound_tag"`
	CoreType       string `json:"core_type"`
	UploadBytes    uint64 `json:"upload_bytes"`
	DownloadBytes  uint64 `json:"download_bytes"`
	DurationMs     uint32 `json:"duration_ms"`
	DialMs         uint16 `json:"dial_ms,omitempty"`
	CloseReason    string `json:"close_reason,omitempty"`
	EntryTag       string `json:"entry_tag,omitempty"`
	TrafficTracked uint8  `json:"traffic_tracked"`
	UDPTargets     uint16 `json:"udp_targets"`
}

// Details supplies optional connection lifecycle, policy, and routing fields.
type Details struct {
	StartTime      time.Time
	OrigDestIP     string
	Action         string
	RejectReason   string
	SniffProtocol  string
	OutboundTag    string
	CoreType       string
	UploadBytes    uint64
	DownloadBytes  uint64
	DurationMs     uint32
	DialMs         uint16
	CloseReason    string
	EntryTag       string
	TrafficTracked bool
	UDPTargets     uint16
}

func sanitizeToken(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, ch := range s {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.' || ch == ':' || ch == '/' || ch == '+' {
			b.WriteRune(ch)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func NewEvent(nodeID, uid int, source, network, target string) (Event, bool) {
	return NewDetailedEvent(nodeID, uid, source, network, target, Details{})
}

func NewDetailedEvent(nodeID, uid int, source, network, target string, d Details) (Event, bool) {
	if uid <= 0 || nodeID <= 0 || int64(nodeID) > 2147483647 || network != "tcp" && network != "udp" || len(target) > 320 {
		return Event{}, false
	}
	ip, err := netip.ParseAddr(source)
	if err != nil {
		return Event{}, false
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return Event{}, false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return Event{}, false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 {
		return Event{}, false
	}
	destIP := ""
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
		destIP = host
	} else {
		for _, ch := range host {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.' || ch == '_') {
				return Event{}, false
			}
		}
		if d.OrigDestIP != "" {
			if origAddr, origErr := netip.ParseAddr(strings.Trim(d.OrigDestIP, "[]")); origErr == nil {
				destIP = origAddr.Unmap().String()
			}
		}
	}
	ts := time.Now().UTC()
	durationMs := d.DurationMs
	var startedAt string
	if !d.StartTime.IsZero() {
		if defaultIncludeStartedAt.Load() {
			startedAt = d.StartTime.UTC().Format("2006-01-02 15:04:05")
		}
		if durationMs == 0 {
			if elapsed := time.Since(d.StartTime).Milliseconds(); elapsed > 0 {
				if elapsed > 4294967295 {
					durationMs = 4294967295
				} else {
					durationMs = uint32(elapsed)
				}
			}
		}
	}
	action := strings.ToLower(strings.TrimSpace(d.Action))
	switch action {
	case "allow", "reject", "error":
	default:
		action = "unknown"
	}
	var tracked uint8
	if d.TrafficTracked {
		tracked = 1
	}
	entryTag := sanitizeToken(d.EntryTag, 32)
	if entryTag == "" {
		if v, ok := defaultEntryTag.Load().(string); ok {
			entryTag = v
		}
	}
	return Event{
		StartedAt:      startedAt,
		Time:           ts.Format("2006-01-02 15:04:05"),
		Network:        network,
		NodeID:         nodeID,
		UserID:         uid,
		UserIP:         ip.Unmap().String(),
		Host:           strings.Clone(host),
		DestIP:         destIP,
		DestPort:       uint16(port),
		Action:         action,
		RejectReason:   sanitizeToken(strings.ToLower(d.RejectReason), 64),
		SniffProtocol:  sanitizeToken(strings.ToLower(d.SniffProtocol), 32),
		OutboundTag:    sanitizeToken(d.OutboundTag, 64),
		CoreType:       sanitizeToken(strings.ToLower(d.CoreType), 16),
		UploadBytes:    d.UploadBytes,
		DownloadBytes:  d.DownloadBytes,
		DurationMs:     durationMs,
		DialMs:         d.DialMs,
		CloseReason:    sanitizeToken(strings.ToLower(d.CloseReason), 32),
		EntryTag:       entryTag,
		TrafficTracked: tracked,
		UDPTargets:     d.UDPTargets,
	}, true
}

type Stats struct {
	Enabled     bool      `json:"enabled"`
	UpdatedAt   time.Time `json:"updated_at"`
	QueueDepth  int       `json:"queue_depth"`
	QueuedBytes int       `json:"queued_bytes"`
	Accepted    uint64    `json:"accepted"`
	Sent        uint64    `json:"sent"`
	Dropped     uint64    `json:"dropped"`
	Filtered    uint64    `json:"filtered,omitempty"`
	Failed      uint64    `json:"failed"`
	Uncertain   uint64    `json:"uncertain"`
	LastSuccess time.Time `json:"last_success"`
	LastStatus  int       `json:"last_http_status"`
}

const maxProbeDurationMs = 30000

var defaultProbeDomains = []string{
	"www.gstatic.com",
	"gstatic.com",
	"connectivitycheck.gstatic.com",
	"connectivitycheck.android.com",
	"cp.cloudflare.com",
	"captive.apple.com",
	"clients1.google.com",
	"clients3.google.com",
	"clients4.google.com",
	"www.msftconnecttest.com",
	"www.msftncsi.com",
	"dns.msftncsi.com",
	"detectportal.firefox.com",
	"nmcheck.gnome.org",
	"network-test.debian.org",
	"ping.archlinux.org",
	"connect.rom.miui.com",
	"connectivitycheck.platform.hicloud.com",
	"wifi.vivo.com.cn",
}

var defaultProbeDomainSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(defaultProbeDomains))
	for _, raw := range defaultProbeDomains {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if h != "" {
			m[h] = struct{}{}
		}
	}
	return m
}()

// IsDefaultProbeDomain reports whether host matches one of the built-in
// connectivity probe domains (case-insensitive, trailing dot ignored).
func IsDefaultProbeDomain(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	_, ok := defaultProbeDomainSet[h]
	return ok
}

func buildProbeDomainSet(cfg Config) map[string]struct{} {
	if cfg.KeepProbeLogs {
		return nil
	}
	base := defaultProbeDomains
	if len(cfg.ProbeDomains) > 0 {
		base = cfg.ProbeDomains
	}
	set := make(map[string]struct{}, len(base)+len(cfg.ExtraProbeDomains))
	for _, list := range [][]string{base, cfg.ExtraProbeDomains} {
		for _, raw := range list {
			h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
			if h != "" {
				set[h] = struct{}{}
			}
		}
	}
	return set
}

type Reporter struct {
	cfg          Config
	probeDomains map[string]struct{}
	filtered     atomic.Uint64
	queue        chan Event
	mu           sync.Mutex
	stats        Stats
	closed       bool
	stop         chan struct{}
	done         chan struct{}
	cancel       context.CancelFunc
	ctx          context.Context
	client       *http.Client
	statusPath   string
}

var active atomic.Pointer[Reporter]
var defaultEntryTag atomic.Value
var defaultIncludeStartedAt atomic.Bool

func Configure(cfg Config, statusPath string) error {
	cfg, err := cfg.Prepare()
	if err != nil {
		return err
	}
	defaultEntryTag.Store(sanitizeToken(cfg.EntryTag, 32))
	defaultIncludeStartedAt.Store(cfg.IncludeStartedAt)
	var next *Reporter
	if cfg.Enabled {
		next = newReporter(cfg, statusPath)
	}
	old := active.Swap(next)
	if old != nil {
		old.Close()
	}
	if next != nil {
		writeStatus(statusPath, next.Snapshot())
	}
	if next == nil && statusPath != "" {
		writeStatus(statusPath, Stats{UpdatedAt: time.Now().UTC()})
	}
	return nil
}

func Enabled() bool { return active.Load() != nil }

// Snapshot does not scan connections or touch any data-plane counters.
func Snapshot() Stats {
	if r := active.Load(); r != nil {
		return r.Snapshot()
	}
	return Stats{UpdatedAt: time.Now().UTC()}
}
func Record(event Event) {
	if r := active.Load(); r != nil {
		r.Try(event)
	}
}
func Shutdown() {
	if r := active.Swap(nil); r != nil {
		r.Close()
	}
}

func newReporter(cfg Config, statusPath string) *Reporter {
	ctx, cancel := context.WithCancel(context.Background())
	timeout, _ := time.ParseDuration(cfg.RequestTimeout)
	r := &Reporter{cfg: cfg, probeDomains: buildProbeDomainSet(cfg), queue: make(chan Event, cfg.QueueCapacity), stop: make(chan struct{}), done: make(chan struct{}), ctx: ctx, cancel: cancel, statusPath: statusPath,
		client: &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: timeout},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	r.stats.Enabled = true
	go r.run()
	return r
}

func eventBytes(e Event) int {
	return 192 + len(e.Time) + len(e.Network) + len(e.UserIP) + len(e.Host) + len(e.DestIP) +
		len(e.StartedAt) + len(e.Action) + len(e.RejectReason) + len(e.SniffProtocol) + len(e.OutboundTag) + len(e.CoreType) +
		len(e.CloseReason) + len(e.EntryTag)
}

func (r *Reporter) shouldDropProbe(e Event) bool {
	if r.cfg.KeepProbeLogs || len(r.probeDomains) == 0 {
		return false
	}
	if e.Action != "allow" || e.RejectReason != "" {
		return false
	}
	if e.DestPort != 80 && e.DestPort != 443 {
		return false
	}
	if e.DurationMs > maxProbeDurationMs {
		return false
	}
	maxBytes := r.cfg.ProbeMaxBytes
	if maxBytes == 0 {
		maxBytes = 65536
	}
	if e.UploadBytes > maxBytes || e.DownloadBytes > maxBytes-e.UploadBytes {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(e.Host, "."))
	_, hit := r.probeDomains[host]
	return hit
}

// Try never waits for network I/O. Limits include both queue count and bytes.
func (r *Reporter) Try(e Event) bool {
	if r.shouldDropProbe(e) {
		r.filtered.Add(1)
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	size := eventBytes(e)
	if r.closed || size > 2048 || r.stats.QueuedBytes+size > r.cfg.QueueMaxBytes {
		r.stats.Dropped++
		return false
	}
	select {
	case r.queue <- e:
		r.stats.QueuedBytes += size
		r.stats.Accepted++
		return true
	default:
		r.stats.Dropped++
		return false
	}
}

func (r *Reporter) Snapshot() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats
	s.Filtered = r.filtered.Load()
	s.QueueDepth = len(r.queue)
	s.UpdatedAt = time.Now().UTC()
	return s
}

func (r *Reporter) Close() {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		r.stats.Enabled = false
		close(r.stop)
	}
	r.mu.Unlock()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-r.done:
	case <-timer.C:
		r.cancel()
		<-r.done
	}
	r.client.CloseIdleConnections()
}

func writeStatus(path string, stats Stats) {
	if path == "" {
		return
	}
	b, _ := json.MarshalIndent(stats, "", "  ")
	// Fixed-size status, never access events or credentials. Use same-directory
	// rename so readers never observe a partial snapshot.
	f, err := os.CreateTemp(filepath.Dir(path), ".accesslog-status-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	closeErr := f.Close()
	if err == nil && closeErr == nil {
		_ = os.Rename(f.Name(), path)
	}
}

func (r *Reporter) run() {
	defer close(r.done)
	defer r.cancel()
	interval, _ := time.ParseDuration(r.cfg.FlushInterval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	status := time.NewTicker(30 * time.Second)
	defer status.Stop()
	batch := make([]byte, 0, r.cfg.BatchMaxBytes)
	var lineBuf bytes.Buffer
	lineBuf.Grow(512)
	enc := json.NewEncoder(&lineBuf)
	enc.SetEscapeHTML(false)
	count := 0
	flush := func() {
		if count == 0 {
			return
		}
		r.send(batch, count)
		clear(batch)
		batch = batch[:0]
		count = 0
	}
	appendEvent := func(e Event) {
		r.mu.Lock()
		r.stats.QueuedBytes -= eventBytes(e)
		r.mu.Unlock()
		lineBuf.Reset()
		_ = enc.Encode(e)
		line := lineBuf.Bytes() // already ends with '\n'
		if len(batch)+len(line) > r.cfg.BatchMaxBytes {
			flush()
		}
		batch = append(batch, line...)
		count++
		if count >= r.cfg.BatchSize {
			flush()
		}
	}
	writeStatus(r.statusPath, r.Snapshot())
	defer func() { writeStatus(r.statusPath, r.Snapshot()) }()
	for {
		select {
		case e := <-r.queue:
			appendEvent(e)
		case <-ticker.C:
			flush()
		case <-status.C:
			s := r.Snapshot()
			writeStatus(r.statusPath, s)
			if s.Failed+s.Dropped+s.Uncertain > 0 {
				log.WithFields(log.Fields{"sent": s.Sent, "dropped": s.Dropped, "failed": s.Failed, "uncertain": s.Uncertain, "queued": s.QueueDepth, "http_status": s.LastStatus}).Warn("Access log delivery status")
			}
		case <-r.stop:
			for {
				select {
				case e := <-r.queue:
					appendEvent(e)
				default:
					flush()
					return
				}
			}
		}
	}
}

func (r *Reporter) send(body []byte, count int) {
	req, err := http.NewRequestWithContext(r.ctx, http.MethodPost, r.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		r.mu.Lock()
		r.stats.Failed += uint64(count)
		r.mu.Unlock()
		return
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "V2bX/accesslog")
	req.Header.Set("X-ClickHouse-User", r.cfg.Username)
	req.Header.Set("X-ClickHouse-Key", r.cfg.Password)
	response, err := r.client.Do(req)
	if err != nil {
		r.mu.Lock()
		r.stats.Uncertain += uint64(count)
		r.stats.LastStatus = 0
		r.mu.Unlock()
		return
	}
	defer response.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stats.LastStatus = response.StatusCode
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		r.stats.Failed += uint64(count)
		return
	}
	if readErr != nil || len(bytes.TrimSpace(data)) != 0 || response.Header.Get("X-ClickHouse-Exception-Code") != "" {
		r.stats.Uncertain += uint64(count)
		return
	}
	r.stats.Sent += uint64(count)
	r.stats.LastSuccess = time.Now().UTC()
}
