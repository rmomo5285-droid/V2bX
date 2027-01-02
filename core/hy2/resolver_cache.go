package hy2

import (
	"container/list"
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/extras/v2/outbounds"
	"golang.org/x/sync/singleflight"
)

const (
	maxCachedDNSHosts = 4096
	dnsLookupTimeout  = 5 * time.Second
	dnsErrorCacheTTL  = 3 * time.Second
)

type dnsCacheEntry struct {
	host    string
	info    *outbounds.ResolveInfo
	expires time.Time
}

type outboundDNSCache struct {
	resolver outbounds.PluggableOutbound
	mu       sync.Mutex
	entries  map[string]*list.Element
	lru      list.List
	requests singleflight.Group
}

func cachedOutboundResolver(factory func(outbounds.PluggableOutbound) outbounds.PluggableOutbound) func(outbounds.PluggableOutbound) outbounds.PluggableOutbound {
	cache := &outboundDNSCache{
		resolver: factory(&resolveOnlyOutbound{}),
		entries:  make(map[string]*list.Element),
	}
	return func(next outbounds.PluggableOutbound) outbounds.PluggableOutbound {
		return &cachedDNSOutbound{next: next, cache: cache}
	}
}

func cloneResolveInfo(info *outbounds.ResolveInfo) *outbounds.ResolveInfo {
	if info == nil {
		return nil
	}
	return &outbounds.ResolveInfo{IPv4: append(net.IP(nil), info.IPv4...), IPv6: append(net.IP(nil), info.IPv6...), Err: info.Err}
}

func (c *outboundDNSCache) get(host string) *outbounds.ResolveInfo {
	// A trailing dot suppresses DNS search suffixes. Keep it in both the
	// lookup and cache identity so absolute and relative names stay distinct.
	host = strings.ToLower(host)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return &outbounds.ResolveInfo{IPv4: v4}
		}
		return &outbounds.ResolveInfo{IPv6: ip}
	}
	lookup := func() *outbounds.ResolveInfo {
		c.mu.Lock()
		defer c.mu.Unlock()
		if element := c.entries[host]; element != nil {
			entry := element.Value.(*dnsCacheEntry)
			if time.Now().Before(entry.expires) {
				c.lru.MoveToBack(element)
				return cloneResolveInfo(entry.info)
			}
			delete(c.entries, host)
			c.lru.Remove(element)
		}
		return nil
	}
	if info := lookup(); info != nil {
		return info
	}
	value, _, _ := c.requests.Do(host, func() (any, error) {
		if info := lookup(); info != nil {
			return info, nil
		}
		addr := &outbounds.AddrEx{Host: host}
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			err = c.resolver.CheckUDP(addr)
		}()
		timer := time.NewTimer(dnsLookupTimeout)
		var info *outbounds.ResolveInfo
		select {
		case <-done:
			timer.Stop()
			info = cloneResolveInfo(addr.ResolveInfo)
			if info == nil {
				info = &outbounds.ResolveInfo{Err: err}
			}
		case <-timer.C:
			info = &outbounds.ResolveInfo{Err: context.DeadlineExceeded}
		}
		ttl := 30 * time.Second
		if info.Err != nil || len(info.IPv4)+len(info.IPv6) == 0 {
			ttl = dnsErrorCacheTTL
		}
		c.mu.Lock()
		if len(c.entries) >= maxCachedDNSHosts {
			old := c.lru.Front()
			delete(c.entries, old.Value.(*dnsCacheEntry).host)
			c.lru.Remove(old)
		}
		c.entries[host] = c.lru.PushBack(&dnsCacheEntry{host: host, info: info, expires: time.Now().Add(ttl)})
		c.mu.Unlock()
		return info, nil
	})
	// Downstream safety filtering may clear an unsafe address family. Each
	// request gets a private copy so that it cannot alter cached DNS answers.
	return cloneResolveInfo(value.(*outbounds.ResolveInfo))
}

type cachedDNSOutbound struct {
	next  outbounds.PluggableOutbound
	cache *outboundDNSCache
}

func (r *cachedDNSOutbound) TCP(addr *outbounds.AddrEx) (net.Conn, error) {
	addr.ResolveInfo = r.cache.get(addr.Host)
	return r.next.TCP(addr)
}

func (r *cachedDNSOutbound) UDP(addr *outbounds.AddrEx) (outbounds.UDPConn, error) {
	addr.ResolveInfo = r.cache.get(addr.Host)
	return r.next.UDP(addr)
}

func (r *cachedDNSOutbound) CheckUDP(addr *outbounds.AddrEx) error {
	addr.ResolveInfo = r.cache.get(addr.Host)
	return r.next.CheckUDP(addr)
}
