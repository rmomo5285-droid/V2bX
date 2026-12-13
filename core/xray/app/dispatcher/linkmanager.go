package dispatcher

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

type trackedLink struct {
	ctx     context.Context
	stop    context.CancelFunc
	unblock func()
	done    chan struct{}
	manager *LinkManager
}

func (f *trackedLink) finish() {
	f.stop()
	f.manager.mu.Lock()
	delete(f.manager.links, f)
	close(f.done)
	f.manager.mu.Unlock()
}

func (f *trackedLink) finishAfter(stats *xrayConnStats) {
	if stats.linkDone == nil {
		f.finish()
		return
	}
	select {
	case <-stats.linkDone:
		f.finish()
	default:
		go func() {
			<-stats.linkDone
			f.finish()
		}()
	}
}

// LinkManager owns the direct and mux dispatches for one authenticated user.
type LinkManager struct {
	mu      sync.Mutex
	retired bool
	links   map[*trackedLink]struct{}
}

func (m *LinkManager) add(ctx context.Context, link transport.Link) *trackedLink {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retired {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	inbound := session.InboundFromContext(ctx)
	flow := &trackedLink{
		ctx: ctx, stop: cancel, done: make(chan struct{}), manager: m,
		unblock: func() {
			// Splice is copying between raw sockets and can ignore pipe closure.
			if inbound != nil && inbound.Conn != nil {
				_ = inbound.Conn.Close()
			}
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
		},
	}
	if m.links == nil {
		m.links = make(map[*trackedLink]struct{})
	}
	m.links[flow] = struct{}{}
	return flow
}

func (m *LinkManager) CloseAll(ctx context.Context) error {
	m.mu.Lock()
	m.retired = true
	links := make([]*trackedLink, 0, len(m.links))
	for flow := range m.links {
		links = append(links, flow)
	}
	m.mu.Unlock()
	for _, flow := range links {
		flow.stop()
		flow.unblock()
	}
	for _, flow := range links {
		select {
		case <-flow.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (d *DefaultDispatcher) ActivateUser(email string) {
	value, _ := d.LinkManagers.LoadOrStore(email, &LinkManager{})
	manager := value.(*LinkManager)
	manager.mu.Lock()
	manager.retired = false
	manager.mu.Unlock()
}

// RetireUser stops new dispatches and waits for active outbound copies to
// deposit their last counter increments before the caller drains the balance.
func (d *DefaultDispatcher) RetireUser(ctx context.Context, email string) error {
	value, ok := d.LinkManagers.Load(email)
	if !ok {
		return nil
	}
	manager := value.(*LinkManager)
	if err := manager.CloseAll(ctx); err != nil {
		return err
	}
	d.LinkManagers.CompareAndDelete(email, manager)
	return nil
}

func (d *DefaultDispatcher) trackUserLink(ctx context.Context, email string, link *transport.Link) *trackedLink {
	if value, ok := d.LinkManagers.Load(email); ok {
		return value.(*LinkManager).add(ctx, *link)
	}
	return nil
}
