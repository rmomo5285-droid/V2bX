package panel

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"testing"

	"github.com/InazumaV/V2bX/conf"
)

func TestAppendBlockRulesNormalizesPanelDomains(t *testing.T) {
	var rules Rules
	err := appendBlockRules(&rules, []string{
		"Example.COM",
		"*.video.example.com",
		"regexp:^explicit\\.example$",
		"protocol:BitTorrent",
		"example.com",
	})
	if err != nil {
		t.Fatalf("append block rules: %v", err)
	}

	wantProtocols := []string{"bittorrent"}
	if !reflect.DeepEqual(rules.Protocol, wantProtocols) {
		t.Fatalf("protocol rules = %#v, want %#v", rules.Protocol, wantProtocols)
	}
	if len(rules.Regexp) != 3 {
		t.Fatalf("domain rule count = %d, want 3: %#v", len(rules.Regexp), rules.Regexp)
	}

	compiled := make([]*regexp.Regexp, len(rules.Regexp))
	for i, pattern := range rules.Regexp {
		compiled[i] = regexp.MustCompile(pattern)
	}
	assertAnyMatch(t, compiled, "example.com", true)
	assertAnyMatch(t, compiled, "WWW.EXAMPLE.COM", true)
	assertAnyMatch(t, compiled, "notexample.com", false)
	assertAnyMatch(t, compiled, "cdn.video.example.com", true)
	assertAnyMatch(t, compiled, "explicit.example", true)
}

func TestNormalizeDomainRuleEscapesDots(t *testing.T) {
	pattern, err := normalizeDomainRule("taobao.com")
	if err != nil {
		t.Fatalf("normalize domain rule: %v", err)
	}
	rule := regexp.MustCompile(pattern)
	if !rule.MatchString("www.taobao.com") {
		t.Fatal("normalized suffix rule did not match a subdomain")
	}
	if rule.MatchString("taobaoXcom") {
		t.Fatal("normalized suffix rule treated a dot as a wildcard")
	}
}

func TestRouteMatchesRejectsNonStringValues(t *testing.T) {
	if _, err := routeMatches([]interface{}{"ok.example", 42}); err == nil {
		t.Fatal("expected a non-string route match to fail")
	}
}

func TestAppendBlockRulesParsesPortsAndCIDRs(t *testing.T) {
	var rules Rules
	err := appendBlockRules(&rules, []string{
		"port:25",
		"tcp:465-587",
		"udp:6881-6889",
		"8080",
		"9000-9010",
		"port:25",
		"1.2.3.0/24",
		"cidr:2001:db8::/32",
		"ip:198.51.100.7",
		"domain:example.com",
		"regexp:^foo\\.bar$",
	})
	if err != nil {
		t.Fatalf("append block rules: %v", err)
	}
	wantPorts := []PortRule{
		{Network: "", Start: 25, End: 25},
		{Network: "tcp", Start: 465, End: 587},
		{Network: "udp", Start: 6881, End: 6889},
		{Network: "", Start: 8080, End: 8080},
		{Network: "", Start: 9000, End: 9010},
	}
	if !reflect.DeepEqual(rules.Ports, wantPorts) {
		t.Fatalf("ports = %#v, want %#v", rules.Ports, wantPorts)
	}
	wantCIDRs := []string{"1.2.3.0/24", "2001:db8::/32", "198.51.100.7/32"}
	if !reflect.DeepEqual(rules.IPCIDRs, wantCIDRs) {
		t.Fatalf("ip_cidrs = %#v, want %#v", rules.IPCIDRs, wantCIDRs)
	}
	if len(rules.Regexp) != 2 {
		t.Fatalf("domain regexp count = %d, want 2: %#v", len(rules.Regexp), rules.Regexp)
	}
}

func TestParsePortRuleRejectsInvalidSpecs(t *testing.T) {
	for _, spec := range []string{"", "port:", "0", "70000", "587-465", "port:abc", "tcp:0-10"} {
		if _, err := parsePortRule(spec, ""); err == nil {
			t.Fatalf("expected invalid port spec %q to fail", spec)
		}
	}
}

func TestGetNodeInfoSupportsExtendedRoutesSanitizationAndThresholds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"host": "example.com",
			"server_port": 443,
			"network": "tcp",
			"network_settings": [],
			"tls": 2,
			"tls_settings": {
				"server_names": ["a.example.com", "b.example.com"],
				"short_ids": ["1122", "3344"],
				"server_port": "443"
			},
			"routes": [
				{"id": 1, "action": "block_port", "match": [25, "tcp:465-587", "udp:1900"]},
				{"id": 2, "action": "block_ip", "match": ["203.0.113.0/24", "198.51.100.9"]},
				{"id": 3, "action": "protocol", "match": ["BitTorrent", "protocol:dns"]}
			],
			"custom_route_rules": [
				{
					"name": "block-mail-udp",
					"match": {"ports": ["2525"], "networks": ["udp"], "ip_cidrs": ["192.0.2.0/24"]},
					"action": {"type": "block"}
				},
				{
					"name": "disabled-rule",
					"disabled": true,
					"match": {"ports": ["9999"]},
					"action": {"type": "block"}
				}
			],
			"base_config": {
				"push_interval": 60,
				"pull_interval": 60,
				"device_online_min_traffic": 250,
				"node_report_min_traffic": "15"
			}
		}`))
	}))
	defer srv.Close()

	client, err := New(&conf.ApiConfig{
		APIHost:  srv.URL,
		NodeID:   1,
		Key:      "token",
		NodeType: "vless",
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	info, err := client.GetNodeInfo()
	if err != nil {
		t.Fatalf("GetNodeInfo: %v", err)
	}
	if info.DeviceOnlineMinTraffic != 250 || info.NodeReportMinTraffic != 15 {
		t.Fatalf("thresholds = (%d, %d), want (250, 15)", info.DeviceOnlineMinTraffic, info.NodeReportMinTraffic)
	}
	wantPorts := []PortRule{
		{Network: "", Start: 25, End: 25},
		{Network: "tcp", Start: 465, End: 587},
		{Network: "udp", Start: 1900, End: 1900},
		{Network: "udp", Start: 2525, End: 2525},
	}
	if !reflect.DeepEqual(info.Rules.Ports, wantPorts) {
		t.Fatalf("ports = %#v, want %#v", info.Rules.Ports, wantPorts)
	}
	wantCIDRs := []string{"203.0.113.0/24", "198.51.100.9/32", "192.0.2.0/24"}
	if !reflect.DeepEqual(info.Rules.IPCIDRs, wantCIDRs) {
		t.Fatalf("ip_cidrs = %#v, want %#v", info.Rules.IPCIDRs, wantCIDRs)
	}
	wantProtos := []string{"bittorrent", "dns"}
	if !reflect.DeepEqual(info.Rules.Protocol, wantProtos) {
		t.Fatalf("protocols = %#v, want %#v", info.Rules.Protocol, wantProtos)
	}
	if got := info.VAllss.TlsSettings.EffectiveServerNames(); !reflect.DeepEqual(got, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("server_names = %#v", got)
	}
	if got := info.VAllss.TlsSettings.EffectiveShortIds(); !reflect.DeepEqual(got, []string{"1122", "3344"}) {
		t.Fatalf("short_ids = %#v", got)
	}
}

func assertAnyMatch(t *testing.T, rules []*regexp.Regexp, value string, want bool) {
	t.Helper()
	got := false
	for _, rule := range rules {
		if rule.MatchString(value) {
			got = true
			break
		}
	}
	if got != want {
		t.Fatalf("rules match %q = %v, want %v", value, got, want)
	}
}
