package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/common/accesslog"
)

type Stats struct {
	QueueDepth int    `json:"queue_depth"`
	Dropped    uint64 `json:"dropped"`
	Failed     uint64 `json:"failed"`
	Uncertain  uint64 `json:"uncertain"`
}

type Reporter struct {
	mu     sync.Mutex
	cfg    accesslog.Config
	queue  chan Event
	stats  Stats
	closed bool
	stop   chan struct{}
	done   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
	client *http.Client
}

var active atomic.Pointer[Reporter]
var buildVersion atomic.Value

func Configure(cfg accesslog.Config, version string) error {
	cfg, err := cfg.ForTelemetry()
	if err != nil {
		return err
	}
	buildVersion.Store(version)
	var next *Reporter
	if cfg.Enabled {
		next = newReporter(cfg)
	}
	if old := active.Swap(next); old != nil {
		old.Close()
	}
	return nil
}

func Enabled() bool   { return active.Load() != nil }
func Version() string { v, _ := buildVersion.Load().(string); return v }
func Record(e Event) bool {
	if r := active.Load(); r != nil {
		return r.Try(e)
	}
	return false
}
func Snapshot() Stats {
	if r := active.Load(); r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		s := r.stats
		s.QueueDepth = len(r.queue)
		return s
	}
	return Stats{}
}
func Shutdown() {
	if r := active.Swap(nil); r != nil {
		r.Close()
	}
}

func newReporter(cfg accesslog.Config) *Reporter {
	ctx, cancel := context.WithCancel(context.Background())
	timeout, _ := time.ParseDuration(cfg.RequestTimeout)
	r := &Reporter{cfg: cfg, queue: make(chan Event, cfg.QueueCapacity), stop: make(chan struct{}), done: make(chan struct{}), ctx: ctx, cancel: cancel,
		client: &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: timeout}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	go r.run()
	return r
}

func (r *Reporter) Try(e Event) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Strings originate only from local identity/config, never per-packet input.
	if r.closed || len(e.EventID) > 160 || len(e.InstanceID) > 64 || len(e.Version) > 128 || len(e.NodeType) > 32 || len(e.CoreType) > 32 {
		r.stats.Dropped++
		return false
	}
	e.normalize()
	select {
	case r.queue <- e:
		return true
	default:
		r.stats.Dropped++
		return false
	}
}

func (r *Reporter) Close() {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.stop)
	}
	r.mu.Unlock()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-r.done:
	case <-timer.C:
		r.cancel()
		<-r.done
	}
	r.client.CloseIdleConnections()
}

func (r *Reporter) run() {
	defer close(r.done)
	defer r.cancel()
	interval, _ := time.ParseDuration(r.cfg.FlushInterval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	batch := make([]byte, 0, r.cfg.BatchMaxBytes)
	var lineBuf bytes.Buffer
	lineBuf.Grow(512)
	enc := json.NewEncoder(&lineBuf)
	enc.SetEscapeHTML(false)
	count := 0
	flush := func() {
		if count > 0 {
			r.send(batch, count)
			clear(batch)
			batch = batch[:0]
			count = 0
		}
	}
	appendEvent := func(e Event) {
		lineBuf.Reset()
		if err := enc.Encode(e); err != nil {
			r.mu.Lock()
			r.stats.Failed++
			r.mu.Unlock()
			return
		}
		line := lineBuf.Bytes()
		if len(batch)+len(line) > r.cfg.BatchMaxBytes {
			flush()
		}
		batch = append(batch, line...)
		count++
		if count >= r.cfg.BatchSize {
			flush()
		}
	}
	for {
		select {
		case e := <-r.queue:
			appendEvent(e)
		case <-ticker.C:
			flush()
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

// There is no automatic retry after an ambiguous INSERT result. Loss counters
// expose incomplete analytics; accounting retries remain owned by node.Controller.
func (r *Reporter) send(body []byte, count int) {
	req, err := http.NewRequestWithContext(r.ctx, http.MethodPost, r.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		r.mu.Lock()
		r.stats.Failed += uint64(count)
		r.mu.Unlock()
		return
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "V2bX/telemetry")
	req.Header.Set("X-ClickHouse-User", r.cfg.Username)
	req.Header.Set("X-ClickHouse-Key", r.cfg.Password)
	resp, err := r.client.Do(req)
	if err != nil {
		r.mu.Lock()
		r.stats.Uncertain += uint64(count)
		r.mu.Unlock()
		return
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
	r.mu.Lock()
	defer r.mu.Unlock()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		r.stats.Failed += uint64(count)
		return
	}
	if readErr != nil || len(bytes.TrimSpace(data)) != 0 || resp.Header.Get("X-ClickHouse-Exception-Code") != "" {
		r.stats.Uncertain += uint64(count)
	}
}
