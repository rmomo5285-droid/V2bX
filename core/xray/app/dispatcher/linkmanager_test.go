package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport"
)

func TestRetireUserWaitsForDispatchAccounting(t *testing.T) {
	var d DefaultDispatcher
	const user = "node|retiring-user"
	d.ActivateUser(user)
	flow := d.trackUserLink(context.Background(), user, &transport.Link{})
	if flow == nil {
		t.Fatal("active user could not register a link")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	retired := make(chan error, 1)
	go func() { retired <- d.RetireUser(ctx, user) }()
	select {
	case <-flow.ctx.Done():
	case <-ctx.Done():
		t.Fatal("retirement failed to stop the flow")
	}
	if d.trackUserLink(ctx, user, &transport.Link{}) != nil {
		t.Fatal("retiring user started another flow")
	}
	select {
	case <-retired:
		t.Fatal("retirement returned before the outbound copied its final bytes")
	default:
	}
	flow.finish()
	if err := <-retired; err != nil {
		t.Fatal(err)
	}
}
