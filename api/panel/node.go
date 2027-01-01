package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Security type
const (
	None    = 0
	Tls     = 1
	Reality = 2
)

type NodeInfo struct {
	Id                     int
	Type                   string
	Security               int
	PushInterval           time.Duration
	PullInterval           time.Duration
	DeviceOnlineMinTraffic int64
	NodeReportMinTraffic   int64
	RawDNS                 RawDNS
	Rules                  Rules

	// origin
	VAllss      *VAllssNode
	Shadowsocks *ShadowsocksNode
	Trojan      *TrojanNode
	Tuic        *TuicNode
	AnyTls      *AnyTlsNode
	Hysteria    *HysteriaNode
	Hysteria2   *Hysteria2Node
	Common      *CommonNode
}

type CommonNode struct {
	Host                 string            `json:"host"`
	ServerPort           int               `json:"server_port"`
	ServerName           string            `json:"server_name"`
	TrustedXForwardedFor []string          `json:"trusted_x_forwarded_for,omitempty"`
	Routes               []Route           `json:"routes"`
	CustomRouteRules     []CustomRouteRule `json:"custom_route_rules,omitempty"`
	BaseConfig           *BaseConfig       `json:"base_config"`
}

type Route struct {
	Id          int         `json:"id"`
	Match       interface{} `json:"match"`
	Action      string      `json:"action"`
	ActionValue string      `json:"action_value"`
}

type CustomRouteRule struct {
	Name     string            `json:"name,omitempty"`
	Disabled bool              `json:"disabled,omitempty"`
	Match    CustomRouteMatch  `json:"match"`
	Action   CustomRouteAction `json:"action"`
}

type CustomRouteMatch struct {
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domain_suffixes,omitempty"`
	IPCIDRs        []string `json:"ip_cidrs,omitempty"`
	Ports          []string `json:"ports,omitempty"`
	Networks       []string `json:"networks,omitempty"`
}

type CustomRouteAction struct {
	Type   string `json:"type,omitempty"`
	Target string `json:"target,omitempty"`
}

type BaseConfig struct {
	PushInterval           any `json:"push_interval"`
	PullInterval           any `json:"pull_interval"`
	DeviceOnlineMinTraffic any `json:"device_online_min_traffic"`
	NodeReportMinTraffic   any `json:"node_report_min_traffic"`
}

// VAllssNode is vmess and vless node info
type VAllssNode struct {
	CommonNode
	Tls                 int             `json:"tls"`
	TlsSettings         TlsSettings     `json:"tls_settings"`
	TlsSettingsBack     *TlsSettings    `json:"tlsSettings"`
	Network             string          `json:"network"`
	NetworkSettings     json.RawMessage `json:"network_settings"`
	NetworkSettingsBack json.RawMessage `json:"networkSettings"`
	Encryption          string          `json:"encryption"`
	EncryptionSettings  EncSettings     `json:"encryption_settings"`
	ServerName          string          `json:"server_name"`

	// vless only
	Flow          string        `json:"flow"`
	RealityConfig RealityConfig `json:"-"`
}

type TlsSettings struct {
	ServerName  string          `json:"server_name"`
	ServerNames []string        `json:"server_names,omitempty"`
	Dest        string          `json:"dest"`
	ServerPort  string          `json:"server_port"`
	ShortId     string          `json:"short_id"`
	ShortIds    []string        `json:"short_ids,omitempty"`
	PrivateKey  string          `json:"private_key"`
	Mldsa65Seed string          `json:"mldsa65Seed"`
	Xver        uint64          `json:"xver,string"`
	ECH         json.RawMessage `json:"ech,omitempty"`
}

func (t TlsSettings) EffectiveServerNames() []string {
	out := make([]string, 0, len(t.ServerNames)+1)
	seen := make(map[string]struct{}, len(t.ServerNames)+1)
	for _, name := range t.ServerNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; !ok {
			out = append(out, name)
			seen[name] = struct{}{}
		}
	}
	if len(out) == 0 {
		if name := strings.TrimSpace(t.ServerName); name != "" {
			return []string{name}
		}
		return nil
	}
	return out
}

func (t TlsSettings) EffectiveShortIds() []string {
	out := make([]string, 0, len(t.ShortIds)+1)
	seen := make(map[string]struct{}, len(t.ShortIds)+1)
	for _, id := range t.ShortIds {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			out = append(out, id)
			seen[id] = struct{}{}
		}
	}
	if len(out) == 0 {
		if id := strings.TrimSpace(t.ShortId); id != "" {
			return []string{id}
		}
		return nil
	}
	return out
}

func (t TlsSettings) PrimaryServerName() string {
	names := t.EffectiveServerNames()
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

type EncSettings struct {
	Mode          string `json:"mode"`
	Ticket        string `json:"ticket"`
	ServerPadding string `json:"server_padding"`
	PrivateKey    string `json:"private_key"`
}

type RealityConfig struct {
	Xver         uint64 `json:"Xver"`
	MinClientVer string `json:"MinClientVer"`
	MaxClientVer string `json:"MaxClientVer"`
	MaxTimeDiff  string `json:"MaxTimeDiff"`
}

type ShadowsocksNode struct {
	CommonNode
	Cipher    string `json:"cipher"`
	ServerKey string `json:"server_key"`
}

type TrojanNode struct {
	CommonNode
	Network         string          `json:"network"`
	NetworkSettings json.RawMessage `json:"networkSettings"`
}

type TuicNode struct {
	CommonNode
	CongestionControl string `json:"congestion_control"`
	ZeroRTTHandshake  bool   `json:"zero_rtt_handshake"`
}

type AnyTlsNode struct {
	CommonNode
	PaddingScheme []string `json:"padding_scheme,omitempty"`
}

type HysteriaNode struct {
	CommonNode
	UpMbps   int    `json:"up_mbps"`
	DownMbps int    `json:"down_mbps"`
	Obfs     string `json:"obfs"`
}

type Hysteria2Node struct {
	CommonNode
	Ignore_Client_Bandwidth bool   `json:"ignore_client_bandwidth"`
	UpMbps                  int    `json:"up_mbps"`
	DownMbps                int    `json:"down_mbps"`
	ObfsType                string `json:"obfs"`
	ObfsPassword            string `json:"obfs-password"`
}

type RawDNS struct {
	DNSMap  map[string]map[string]interface{}
	DNSJson []byte
}

type PortRule struct {
	Network string // "" (tcp+udp), "tcp", "udp"
	Start   uint16
	End     uint16
}

type Rules struct {
	Regexp   []string
	Protocol []string
	Ports    []PortRule
	IPCIDRs  []string
}

var barePortSpecRegexp = regexp.MustCompile(`^\d{1,5}(?:-\d{1,5})?$`)

func isBarePortSpec(s string) bool {
	return barePortSpecRegexp.MatchString(strings.TrimSpace(s))
}

func routeMatches(match interface{}) ([]string, error) {
	var matches []string
	switch value := match.(type) {
	case string:
		matches = strings.Split(value, ",")
	case []string:
		matches = append(matches, value...)
	case []interface{}:
		matches = make([]string, 0, len(value))
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("route match must contain strings, got %T", item)
			}
			matches = append(matches, text)
		}
	default:
		return nil, fmt.Errorf("route match must be a string or string array, got %T", match)
	}

	result := matches[:0]
	for _, match := range matches {
		if match = strings.TrimSpace(match); match != "" {
			result = append(result, match)
		}
	}
	return result, nil
}

func routePortMatches(match interface{}) ([]string, error) {
	var matches []string
	switch value := match.(type) {
	case string:
		matches = strings.Split(value, ",")
	case []string:
		matches = append(matches, value...)
	case int:
		matches = []string{strconv.Itoa(value)}
	case int64:
		matches = []string{strconv.FormatInt(value, 10)}
	case float64:
		if value != float64(int64(value)) || value <= 0 {
			return nil, fmt.Errorf("port route match must be a positive whole number, got %v", value)
		}
		matches = []string{strconv.FormatInt(int64(value), 10)}
	case []interface{}:
		matches = make([]string, 0, len(value))
		for _, item := range value {
			switch v := item.(type) {
			case string:
				matches = append(matches, strings.Split(v, ",")...)
			case int:
				matches = append(matches, strconv.Itoa(v))
			case int64:
				matches = append(matches, strconv.FormatInt(v, 10))
			case float64:
				if v != float64(int64(v)) || v <= 0 {
					return nil, fmt.Errorf("port route match must contain positive whole numbers, got %v", v)
				}
				matches = append(matches, strconv.FormatInt(int64(v), 10))
			default:
				return nil, fmt.Errorf("port route match must contain strings or numbers, got %T", item)
			}
		}
	default:
		return nil, fmt.Errorf("port route match must be a string, number, or array, got %T", match)
	}

	result := matches[:0]
	for _, item := range matches {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result, nil
}

func parsePortRange(item string) (uint16, uint16, error) {
	item = strings.TrimSpace(item)
	if item == "" {
		return 0, 0, fmt.Errorf("empty port rule")
	}
	startStr, endStr, hasRange := strings.Cut(item, "-")
	startVal, err := strconv.Atoi(strings.TrimSpace(startStr))
	if err != nil || startVal < 1 || startVal > 65535 {
		return 0, 0, fmt.Errorf("invalid port %q", item)
	}
	endVal := startVal
	if hasRange {
		endVal, err = strconv.Atoi(strings.TrimSpace(endStr))
		if err != nil || endVal < 1 || endVal > 65535 {
			return 0, 0, fmt.Errorf("invalid port range %q", item)
		}
		if startVal > endVal {
			return 0, 0, fmt.Errorf("invalid port range %q: start > end", item)
		}
	}
	return uint16(startVal), uint16(endVal), nil
}

func parsePortRule(spec string, defaultNetwork string) ([]PortRule, error) {
	spec = strings.TrimSpace(spec)
	network := strings.ToLower(strings.TrimSpace(defaultNetwork))
	lower := strings.ToLower(spec)
	switch {
	case strings.HasPrefix(lower, "port:"):
		spec = strings.TrimSpace(spec[len("port:"):])
	case strings.HasPrefix(lower, "tcp:"):
		network = "tcp"
		spec = strings.TrimSpace(spec[len("tcp:"):])
	case strings.HasPrefix(lower, "udp:"):
		network = "udp"
		spec = strings.TrimSpace(spec[len("udp:"):])
	}
	if network != "" && network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("invalid port rule network %q", network)
	}
	if spec == "" {
		return nil, fmt.Errorf("empty port rule")
	}
	parts := strings.Split(spec, ",")
	out := make([]PortRule, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		start, end, err := parsePortRange(part)
		if err != nil {
			return nil, err
		}
		out = append(out, PortRule{Network: network, Start: start, End: end})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty port rule")
	}
	return out, nil
}

func parseIPCIDRRule(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	lower := strings.ToLower(spec)
	switch {
	case strings.HasPrefix(lower, "cidr:"):
		spec = strings.TrimSpace(spec[len("cidr:"):])
	case strings.HasPrefix(lower, "ip:"):
		spec = strings.TrimSpace(spec[len("ip:"):])
	}
	if spec == "" {
		return "", fmt.Errorf("empty ip/cidr rule")
	}
	if prefix, err := netip.ParsePrefix(spec); err == nil {
		if prefix.Addr().Is4In6() {
			addr := prefix.Addr().Unmap()
			bits := prefix.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			prefix = netip.PrefixFrom(addr, bits)
		}
		return prefix.Masked().String(), nil
	}
	if addr, err := netip.ParseAddr(spec); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	}
	return "", fmt.Errorf("invalid ip/cidr rule %q", spec)
}

func appendPortRulesUnique(rules *Rules, portRules []PortRule) {
	seen := make(map[PortRule]struct{}, len(rules.Ports))
	for _, existing := range rules.Ports {
		seen[existing] = struct{}{}
	}
	for _, pr := range portRules {
		if _, exists := seen[pr]; !exists {
			rules.Ports = append(rules.Ports, pr)
			seen[pr] = struct{}{}
		}
	}
}

func appendPortBlockRules(rules *Rules, matches []string, defaultNetwork string) error {
	for _, match := range matches {
		parsed, err := parsePortRule(match, defaultNetwork)
		if err != nil {
			return err
		}
		appendPortRulesUnique(rules, parsed)
	}
	return nil
}

func appendIPBlockRules(rules *Rules, matches []string) error {
	seen := make(map[string]struct{}, len(rules.IPCIDRs))
	for _, existing := range rules.IPCIDRs {
		seen[existing] = struct{}{}
	}
	for _, match := range matches {
		cidr, err := parseIPCIDRRule(match)
		if err != nil {
			return err
		}
		if _, exists := seen[cidr]; !exists {
			rules.IPCIDRs = append(rules.IPCIDRs, cidr)
			seen[cidr] = struct{}{}
		}
	}
	return nil
}

func appendProtocolBlockRules(rules *Rules, matches []string) error {
	protocols := make(map[string]struct{}, len(rules.Protocol))
	for _, protocol := range rules.Protocol {
		protocols[protocol] = struct{}{}
	}
	for _, match := range matches {
		lower := strings.ToLower(strings.TrimSpace(match))
		if strings.HasPrefix(lower, "protocol:") {
			lower = strings.TrimSpace(lower[len("protocol:"):])
		}
		if lower == "" {
			return fmt.Errorf("empty protocol rule")
		}
		if _, exists := protocols[lower]; !exists {
			rules.Protocol = append(rules.Protocol, lower)
			protocols[lower] = struct{}{}
		}
	}
	return nil
}

func normalizeDomainRule(match string) (string, error) {
	match = strings.TrimSpace(match)
	if strings.HasPrefix(match, "regexp:") {
		pattern := strings.TrimSpace(strings.TrimPrefix(match, "regexp:"))
		if pattern == "" {
			return "", fmt.Errorf("empty regexp rule")
		}
		return pattern, nil
	}

	match = strings.TrimPrefix(match, "domain:")
	match = strings.TrimSpace(match)
	match = strings.TrimPrefix(match, "*.")
	match = strings.Trim(match, ".")
	if match == "" {
		return "", fmt.Errorf("empty domain rule")
	}
	if ip := net.ParseIP(match); ip != nil {
		return "^" + regexp.QuoteMeta(ip.String()) + "$", nil
	}
	match = strings.ToLower(match)
	return `(?i)(?:^|\.)` + regexp.QuoteMeta(match) + `\.?$`, nil
}

func appendBlockRules(rules *Rules, matches []string) error {
	domains := make(map[string]struct{}, len(rules.Regexp))
	protocols := make(map[string]struct{}, len(rules.Protocol))
	for _, rule := range rules.Regexp {
		domains[rule] = struct{}{}
	}
	for _, protocol := range rules.Protocol {
		protocols[protocol] = struct{}{}
	}

	for _, match := range matches {
		trimmed := strings.TrimSpace(match)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "protocol:"):
			protocol := strings.TrimSpace(lower[len("protocol:"):])
			if protocol == "" {
				return fmt.Errorf("empty protocol rule")
			}
			if _, exists := protocols[protocol]; !exists {
				rules.Protocol = append(rules.Protocol, protocol)
				protocols[protocol] = struct{}{}
			}
		case strings.HasPrefix(lower, "domain:"), strings.HasPrefix(lower, "regexp:"):
			pattern, err := normalizeDomainRule(trimmed)
			if err != nil {
				return err
			}
			if _, exists := domains[pattern]; !exists {
				rules.Regexp = append(rules.Regexp, pattern)
				domains[pattern] = struct{}{}
			}
		case strings.HasPrefix(lower, "port:"), strings.HasPrefix(lower, "tcp:"), strings.HasPrefix(lower, "udp:"), isBarePortSpec(trimmed):
			parsed, err := parsePortRule(trimmed, "")
			if err != nil {
				return err
			}
			appendPortRulesUnique(rules, parsed)
		case strings.HasPrefix(lower, "ip:"), strings.HasPrefix(lower, "cidr:"), strings.Contains(trimmed, "/"):
			if err := appendIPBlockRules(rules, []string{trimmed}); err != nil {
				return err
			}
		default:
			pattern, err := normalizeDomainRule(trimmed)
			if err != nil {
				return err
			}
			if _, exists := domains[pattern]; !exists {
				rules.Regexp = append(rules.Regexp, pattern)
				domains[pattern] = struct{}{}
			}
		}
	}
	return nil
}

func appendCustomBlockRules(rules *Rules, customRules []CustomRouteRule) error {
	for i, cr := range customRules {
		if cr.Disabled {
			continue
		}
		actionType := strings.ToLower(strings.TrimSpace(cr.Action.Type))
		if actionType != "" && actionType != "block" {
			continue
		}
		if len(cr.Match.Domains) > 0 {
			if err := appendBlockRules(rules, cr.Match.Domains); err != nil {
				return fmt.Errorf("parse custom route rule %d domains: %w", i, err)
			}
		}
		if len(cr.Match.DomainSuffixes) > 0 {
			if err := appendBlockRules(rules, cr.Match.DomainSuffixes); err != nil {
				return fmt.Errorf("parse custom route rule %d domain_suffixes: %w", i, err)
			}
		}
		if len(cr.Match.IPCIDRs) > 0 {
			if err := appendIPBlockRules(rules, cr.Match.IPCIDRs); err != nil {
				return fmt.Errorf("parse custom route rule %d ip_cidrs: %w", i, err)
			}
		}
		if len(cr.Match.Ports) > 0 {
			hasTCP := false
			hasUDP := false
			for _, n := range cr.Match.Networks {
				switch strings.ToLower(strings.TrimSpace(n)) {
				case "tcp":
					hasTCP = true
				case "udp":
					hasUDP = true
				}
			}
			defaultNet := ""
			if hasTCP && !hasUDP {
				defaultNet = "tcp"
			} else if hasUDP && !hasTCP {
				defaultNet = "udp"
			}
			if err := appendPortBlockRules(rules, cr.Match.Ports, defaultNet); err != nil {
				return fmt.Errorf("parse custom route rule %d ports: %w", i, err)
			}
		}
	}
	return nil
}

// sanitizeEmptyObjectJSON strips PHP-encoded empty arrays ("[]") where JSON
// objects are expected, both at the root and recursively inside nested objects.
func sanitizeEmptyObjectJSON(raw json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == "[]" {
		return nil
	}
	if !strings.HasPrefix(trimmed, "{") {
		return raw
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	sanitizeEmptyArrayFields(obj)
	cleaned, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return cleaned
}

func sanitizeEmptyArrayFields(m map[string]interface{}) {
	for k, v := range m {
		switch val := v.(type) {
		case []interface{}:
			if len(val) == 0 {
				delete(m, k)
			}
		case map[string]interface{}:
			sanitizeEmptyArrayFields(val)
		}
	}
}

func sanitizeNodeResponseBody(body []byte) []byte {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return body
	}
	changed := false
	for _, key := range []string{"network_settings", "networkSettings", "tls_settings", "tlsSettings"} {
		raw, ok := top[key]
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "[]" {
			delete(top, key)
			changed = true
		} else if strings.HasPrefix(trimmed, "{") {
			cleaned := sanitizeEmptyObjectJSON(raw)
			if string(cleaned) != string(raw) {
				top[key] = cleaned
				changed = true
			}
		}
	}
	if !changed {
		return body
	}
	reencoded, err := json.Marshal(top)
	if err != nil {
		return body
	}
	return reencoded
}

func (c *Client) GetNodeInfo() (node *NodeInfo, err error) {
	path := c.apiPath("config")
	r, err := c.client.
		R().
		SetHeader("If-None-Match", c.nodeEtag).
		ForceContentType("application/json").
		Get(path)

	if err = c.checkResponse(r, path, err); err != nil {
		return nil, err
	}
	if r.StatusCode() == 304 {
		return nil, nil
	}
	hash := sha256.Sum256(r.Body())
	newBodyHash := hex.EncodeToString(hash[:])
	if c.responseBodyHash == newBodyHash {
		return nil, nil
	}

	if r != nil {
		defer func() {
			if r.RawBody() != nil {
				r.RawBody().Close()
			}
		}()
	} else {
		return nil, fmt.Errorf("received nil response")
	}
	node = &NodeInfo{
		Id:   c.NodeId,
		Type: c.NodeType,
		RawDNS: RawDNS{
			DNSMap:  make(map[string]map[string]interface{}),
			DNSJson: []byte(""),
		},
	}
	body := sanitizeNodeResponseBody(r.Body())
	// parse protocol params
	var cm *CommonNode
	switch c.NodeType {
	case "vmess", "vless":
		rsp := &VAllssNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode v2ray params error: %s", err)
		}
		if len(rsp.NetworkSettingsBack) > 0 {
			rsp.NetworkSettings = rsp.NetworkSettingsBack
			rsp.NetworkSettingsBack = nil
		}
		rsp.NetworkSettings = sanitizeEmptyObjectJSON(rsp.NetworkSettings)
		if rsp.TlsSettingsBack != nil {
			rsp.TlsSettings = *rsp.TlsSettingsBack
			rsp.TlsSettingsBack = nil
		}
		cm = &rsp.CommonNode
		node.VAllss = rsp
		node.Security = node.VAllss.Tls
	case "shadowsocks":
		rsp := &ShadowsocksNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode shadowsocks params error: %s", err)
		}
		cm = &rsp.CommonNode
		node.Shadowsocks = rsp
		node.Security = None
	case "trojan":
		rsp := &TrojanNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode trojan params error: %s", err)
		}
		rsp.NetworkSettings = sanitizeEmptyObjectJSON(rsp.NetworkSettings)
		cm = &rsp.CommonNode
		node.Trojan = rsp
		node.Security = Tls
	case "tuic":
		rsp := &TuicNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode tuic params error: %s", err)
		}
		cm = &rsp.CommonNode
		node.Tuic = rsp
		node.Security = Tls
	case "anytls":
		rsp := &AnyTlsNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode anytls params error: %s", err)
		}
		cm = &rsp.CommonNode
		node.AnyTls = rsp
		node.Security = Tls
	case "hysteria":
		rsp := &HysteriaNode{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode hysteria params error: %s", err)
		}
		cm = &rsp.CommonNode
		node.Hysteria = rsp
		node.Security = Tls
	case "hysteria2":
		rsp := &Hysteria2Node{}
		err = json.Unmarshal(body, rsp)
		if err != nil {
			return nil, fmt.Errorf("decode hysteria2 params error: %s", err)
		}
		cm = &rsp.CommonNode
		node.Hysteria2 = rsp
		node.Security = Tls
	}
	if cm == nil {
		return nil, fmt.Errorf("unsupported node type %q", c.NodeType)
	}
	if cm.BaseConfig == nil {
		return nil, fmt.Errorf("node response is missing base_config")
	}

	// parse rules and dns
	for i := range cm.Routes {
		switch cm.Routes[i].Action {
		case "block":
			matches, matchErr := routeMatches(cm.Routes[i].Match)
			if matchErr != nil {
				return nil, fmt.Errorf("parse route %d matches: %w", cm.Routes[i].Id, matchErr)
			}
			if err := appendBlockRules(&node.Rules, matches); err != nil {
				return nil, fmt.Errorf("parse route %d block rule: %w", cm.Routes[i].Id, err)
			}
		case "block_port":
			matches, matchErr := routePortMatches(cm.Routes[i].Match)
			if matchErr != nil {
				return nil, fmt.Errorf("parse route %d port matches: %w", cm.Routes[i].Id, matchErr)
			}
			if len(matches) == 0 {
				return nil, fmt.Errorf("parse route %d block_port rule: empty matches", cm.Routes[i].Id)
			}
			if err := appendPortBlockRules(&node.Rules, matches, ""); err != nil {
				return nil, fmt.Errorf("parse route %d block_port rule: %w", cm.Routes[i].Id, err)
			}
		case "block_ip":
			matches, matchErr := routeMatches(cm.Routes[i].Match)
			if matchErr != nil {
				return nil, fmt.Errorf("parse route %d matches: %w", cm.Routes[i].Id, matchErr)
			}
			if err := appendIPBlockRules(&node.Rules, matches); err != nil {
				return nil, fmt.Errorf("parse route %d block_ip rule: %w", cm.Routes[i].Id, err)
			}
		case "protocol":
			matches, matchErr := routeMatches(cm.Routes[i].Match)
			if matchErr != nil {
				return nil, fmt.Errorf("parse route %d matches: %w", cm.Routes[i].Id, matchErr)
			}
			if err := appendProtocolBlockRules(&node.Rules, matches); err != nil {
				return nil, fmt.Errorf("parse route %d protocol rule: %w", cm.Routes[i].Id, err)
			}
		case "dns":
			matches, matchErr := routeMatches(cm.Routes[i].Match)
			if matchErr != nil {
				return nil, fmt.Errorf("parse route %d matches: %w", cm.Routes[i].Id, matchErr)
			}
			var domains []string
			domains = append(domains, matches...)
			if len(matches) == 0 {
				return nil, fmt.Errorf("parse route %d dns rule: empty matches", cm.Routes[i].Id)
			}
			if matches[0] != "main" {
				node.RawDNS.DNSMap[strconv.Itoa(i)] = map[string]interface{}{
					"address": cm.Routes[i].ActionValue,
					"domains": domains,
				}
			} else {
				dns := []byte(strings.Join(matches[1:], ""))
				node.RawDNS.DNSJson = dns
			}
		}
	}
	if len(cm.CustomRouteRules) > 0 {
		if err := appendCustomBlockRules(&node.Rules, cm.CustomRouteRules); err != nil {
			return nil, err
		}
	}

	// set interval
	node.PushInterval, err = intervalToTime(cm.BaseConfig.PushInterval)
	if err != nil {
		return nil, fmt.Errorf("parse push interval: %w", err)
	}
	node.PullInterval, err = intervalToTime(cm.BaseConfig.PullInterval)
	if err != nil {
		return nil, fmt.Errorf("parse pull interval: %w", err)
	}
	node.DeviceOnlineMinTraffic, err = nonNegativeInt64(cm.BaseConfig.DeviceOnlineMinTraffic)
	if err != nil {
		return nil, fmt.Errorf("parse device_online_min_traffic: %w", err)
	}
	node.NodeReportMinTraffic, err = nonNegativeInt64(cm.BaseConfig.NodeReportMinTraffic)
	if err != nil {
		return nil, fmt.Errorf("parse node_report_min_traffic: %w", err)
	}

	node.Common = cm
	// clear
	cm.Routes = nil
	cm.CustomRouteRules = nil
	cm.BaseConfig = nil
	// Commit cache validators only after the entire response is valid.
	c.responseBodyHash = newBodyHash
	c.nodeEtag = r.Header().Get("ETag")

	return node, nil
}

func nonNegativeInt64(value interface{}) (int64, error) {
	if value == nil {
		return 0, nil
	}
	var parsed int64
	switch v := value.(type) {
	case int:
		parsed = int64(v)
	case int64:
		parsed = v
	case float64:
		if v != float64(int64(v)) {
			return 0, fmt.Errorf("must be a whole number, got %v", v)
		}
		parsed = int64(v)
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return 0, nil
		}
		n, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid integer %q: %w", v, err)
		}
		parsed = n
	default:
		return 0, fmt.Errorf("unsupported integer type %T", value)
	}
	if parsed < 0 {
		return 0, fmt.Errorf("must be non-negative, got %d", parsed)
	}
	return parsed, nil
}

func intervalToTime(value interface{}) (time.Duration, error) {
	var seconds int64
	switch value := value.(type) {
	case int:
		seconds = int64(value)
	case int64:
		seconds = value
	case float64:
		if value != float64(int64(value)) {
			return 0, fmt.Errorf("interval must be a whole number, got %v", value)
		}
		seconds = int64(value)
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid interval %q: %w", value, err)
		}
		seconds = parsed
	default:
		return 0, fmt.Errorf("unsupported interval type %T", value)
	}
	if seconds <= 0 || seconds > int64((1<<63-1)/time.Second) {
		return 0, fmt.Errorf("interval must be positive, got %d", seconds)
	}
	return time.Duration(seconds) * time.Second, nil
}
