package hy2

import (
	"testing"
	"time"
)

func TestQUICConfigUsesConfiguredStreamWindowAndPathMTUSetting(t *testing.T) {
	node := &Hysteria2node{}
	input := &serverConfig{}
	input.QUIC.InitStreamReceiveWindow = 1 << 20
	input.QUIC.InitConnectionReceiveWindow = 4 << 20
	input.QUIC.DisablePathMTUDiscovery = true

	got, err := node.getQUICConfig(input)
	if err != nil {
		t.Fatalf("get QUIC config: %v", err)
	}
	if got.InitialStreamReceiveWindow != input.QUIC.InitStreamReceiveWindow {
		t.Fatalf("initial stream window = %d, want %d", got.InitialStreamReceiveWindow, input.QUIC.InitStreamReceiveWindow)
	}
	if got.InitialConnectionReceiveWindow != input.QUIC.InitConnectionReceiveWindow {
		t.Fatalf("initial connection window = %d, want %d", got.InitialConnectionReceiveWindow, input.QUIC.InitConnectionReceiveWindow)
	}
	if !got.DisablePathMTUDiscovery {
		t.Fatal("disablePathMTUDiscovery was ignored")
	}
}

func TestQUICConfigDefaultsAreMemorySafe(t *testing.T) {
	node := &Hysteria2node{}
	got, err := node.getQUICConfig(&serverConfig{})
	if err != nil {
		t.Fatalf("get default QUIC config: %v", err)
	}
	if got.MaxStreamReceiveWindow != 4<<20 {
		t.Fatalf("default MaxStreamReceiveWindow = %d, want %d", got.MaxStreamReceiveWindow, 4<<20)
	}
	if got.MaxConnectionReceiveWindow != 16<<20 {
		t.Fatalf("default MaxConnectionReceiveWindow = %d, want %d", got.MaxConnectionReceiveWindow, 16<<20)
	}
	if got.MaxIncomingStreams != 256 {
		t.Fatalf("default MaxIncomingStreams = %d, want 256", got.MaxIncomingStreams)
	}
}

func TestHy2DefaultUDPIdleTimeout(t *testing.T) {
	if defaultUDPIdleTimeout != 45*time.Second {
		t.Fatalf("defaultUDPIdleTimeout = %v, want 45s", defaultUDPIdleTimeout)
	}
	if got := resolveUDPIdleTimeout(0); got != 45*time.Second {
		t.Fatalf("resolveUDPIdleTimeout(0) = %v, want 45s", got)
	}
	if got := resolveUDPIdleTimeout(90 * time.Second); got != 90*time.Second {
		t.Fatalf("resolveUDPIdleTimeout(90s) = %v, want 90s", got)
	}
}
