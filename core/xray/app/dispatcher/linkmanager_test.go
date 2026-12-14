package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport"
)

func TestRetireUserWaitsForDispatchAccounting(t *testing.T) {
	var d DefaultDispatcher
	const user = "node|retiring-user"
	mUser := &protocol.MemoryUser{Email: user}
	d.ActivateUser(mUser)
	flow := d.trackUserLink(context.Background(), mUser, &transport.Link{})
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
	if d.trackUserLink(ctx, mUser, &transport.Link{}) != nil {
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

func TestActivateUserRetiresPreviousAuthenticationGeneration(t *testing.T) {
	var d DefaultDispatcher
	oldUser := &protocol.MemoryUser{Email: "node|rotated"}
	newUser := &protocol.MemoryUser{Email: oldUser.Email}
	if err := d.ActivateUser(oldUser); err != nil {
		t.Fatal(err)
	}
	oldFlow := d.trackUserLink(context.Background(), oldUser, &transport.Link{})
	if oldFlow == nil {
		t.Fatal("previous generation could not start a link")
	}

	replaced := make(chan error, 1)
	go func() { replaced <- d.ActivateUser(newUser) }()
	select {
	case <-oldFlow.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("replacement did not cancel the previous generation")
	}
	if stale := d.trackUserLink(context.Background(), oldUser, &transport.Link{}); stale != nil {
		stale.finish()
		t.Fatal("previous generation started a link while being replaced")
	}
	oldFlow.finish()
	if err := <-replaced; err != nil {
		t.Fatal(err)
	}
	if stale := d.trackUserLink(context.Background(), oldUser, &transport.Link{}); stale != nil {
		stale.finish()
		t.Fatal("previous generation started a link after replacement")
	}
	if current := d.trackUserLink(context.Background(), newUser, &transport.Link{}); current != nil {
		current.finish()
	} else {
		t.Fatal("replacement generation could not start a link")
	}
}
