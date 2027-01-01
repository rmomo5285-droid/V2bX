package xray

import (
	"encoding/json/v2"
	"testing"

	coreConf "github.com/xtls/xray-core/infra/conf"
)

func TestNormalizeLegacyCustomOutboundConvertsBlackholeToFreedomFirewall(t *testing.T) {
	legacy := []byte(`[
		{"tag":"direct","protocol":"freedom","settings":{}},
		{"tag":"block","protocol":"blackhole"}
	]`)
	normalized, converted := normalizeLegacyCustomOutbound(legacy)
	if converted != 1 {
		t.Fatalf("converted = %d, want 1", converted)
	}
	var outbounds []coreConf.OutboundDetourConfig
	if err := json.Unmarshal(normalized, &outbounds); err != nil {
		t.Fatalf("unmarshal normalized outbounds: %v", err)
	}
	if len(outbounds) != 2 || outbounds[1].Protocol != "freedom" {
		t.Fatalf("unexpected outbounds: %+v", outbounds)
	}
	if _, err := outbounds[1].Build(); err != nil {
		t.Fatalf("converted block outbound failed to build: %v", err)
	}
}
