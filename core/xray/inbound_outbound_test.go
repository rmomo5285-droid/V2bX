package xray

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"reflect"
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"google.golang.org/protobuf/proto"
)

func TestBuildInboundSniffsQUICAndSupportsRealityArraysAndTrustedXFF(t *testing.T) {
	priv := make([]byte, 32)
	priv[0] = 1
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	info := &panel.NodeInfo{
		Id:       1,
		Type:     "vless",
		Security: panel.Reality,
		Common: &panel.CommonNode{
			Host:                 "example.com",
			ServerPort:           443,
			TrustedXForwardedFor: []string{"127.0.0.1"},
		},
		VAllss: &panel.VAllssNode{
			CommonNode: panel.CommonNode{
				Host:                 "example.com",
				ServerPort:           443,
				TrustedXForwardedFor: []string{"127.0.0.1"},
			},
			Network:         "tcp",
			NetworkSettings: json.RawMessage(`{"acceptProxyProtocol":true}`),
			Tls:             panel.Reality,
			TlsSettings: panel.TlsSettings{
				ServerNames: []string{"a.example.com", "b.example.com"},
				ShortIds:    []string{"1122", "3344"},
				ServerPort:  "443",
				PrivateKey:  privB64,
			},
		},
	}
	opts := &conf.Options{
		ListenIP:    "127.0.0.1",
		XrayOptions: conf.NewXrayOptions(),
	}
	cfg, err := buildInbound(opts, info, "vless-test")
	if err != nil {
		t.Fatalf("buildInbound: %v", err)
	}
	receiverMsg, err := cfg.ReceiverSettings.GetInstance()
	if err != nil {
		t.Fatalf("decode receiver settings: %v", err)
	}
	receiver := receiverMsg.(*proxyman.ReceiverConfig)
	wantSniff := []string{"http", "tls", "quic"}
	if !reflect.DeepEqual(receiver.SniffingSettings.DestinationOverride, wantSniff) {
		t.Fatalf("DestinationOverride = %#v, want %#v", receiver.SniffingSettings.DestinationOverride, wantSniff)
	}
	stream := receiver.StreamSettings
	if stream.SocketSettings == nil || !reflect.DeepEqual(stream.SocketSettings.TrustedXForwardedFor, []string{"127.0.0.1"}) {
		t.Fatalf("TrustedXForwardedFor not preserved: %#v", stream.SocketSettings)
	}
	var realityCfg reality.Config
	if len(stream.SecuritySettings) != 1 || proto.Unmarshal(stream.SecuritySettings[0].Value, &realityCfg) != nil {
		t.Fatalf("failed to decode reality settings")
	}
	if !reflect.DeepEqual(realityCfg.ServerNames, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("reality ServerNames = %#v", realityCfg.ServerNames)
	}
	if len(realityCfg.ShortIds) != 2 {
		t.Fatalf("reality ShortIds len = %d, want 2", len(realityCfg.ShortIds))
	}
}

func TestGenerateShadowsocksPlaceholderPasswordSS2022Lengths(t *testing.T) {
	for _, tc := range []struct {
		cipher string
		want   int
	}{
		{"2022-blake3-aes-128-gcm", 16},
		{"2022-blake3-aes-256-gcm", 32},
		{"2022-blake3-chacha20-poly1305", 32},
	} {
		pw, err := generateShadowsocksPlaceholderPassword(tc.cipher, true)
		if err != nil {
			t.Fatalf("%s: %v", tc.cipher, err)
		}
		decoded, err := base64.StdEncoding.DecodeString(pw)
		if err != nil {
			t.Fatalf("%s invalid base64: %v", tc.cipher, err)
		}
		if len(decoded) != tc.want {
			t.Fatalf("%s decoded len = %d, want %d", tc.cipher, len(decoded), tc.want)
		}
	}
}

func TestExtractECHServerKeysPEMAndRaw(t *testing.T) {
	rawBytes := []byte("0123456789abcdef")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: rawBytes})
	rawJSON, _ := json.Marshal(map[string]any{"enabled": true, "key": string(pemBytes)})
	got, err := extractECHServerKeys(rawJSON)
	if err != nil {
		t.Fatalf("extractECHServerKeys PEM: %v", err)
	}
	want := base64.StdEncoding.EncodeToString(rawBytes)
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, err := extractECHServerKeys(json.RawMessage(`{"enabled":true,"key":"-----BEGIN WRONG-----\nAA==\n-----END WRONG-----"}`)); err == nil {
		t.Fatal("expected wrong PEM type to fail")
	}
}

func TestBuildOutboundMovesDomainStrategyToSocketSettings(t *testing.T) {
	opts := &conf.Options{
		XrayOptions: &conf.XrayOptions{EnableDNS: true, DNSType: "Auto"},
	}
	outCfg, err := buildOutbound(opts, "direct")
	if err != nil {
		t.Fatalf("buildOutbound: %v", err)
	}
	senderMsg, err := outCfg.SenderSettings.GetInstance()
	if err != nil {
		t.Fatalf("decode sender settings: %v", err)
	}
	sender := senderMsg.(*proxyman.SenderConfig)
	if sender.StreamSettings == nil || sender.StreamSettings.SocketSettings == nil {
		t.Fatal("expected SocketSettings on Freedom outbound")
	}
	got := sender.StreamSettings.SocketSettings.DomainStrategy
	if got != internet.DomainStrategy_USE_IP4 && got != internet.DomainStrategy_USE_IP46 {
		t.Fatalf("unexpected auto DomainStrategy: %v", got)
	}
	if got := resolveFreedomDomainStrategy(&conf.XrayOptions{EnableDNS: true, DNSType: "Auto"}, false); got != "UseIPv4" {
		t.Fatalf("no-ipv6 auto strategy = %q, want UseIPv4", got)
	}
	if got := resolveFreedomDomainStrategy(&conf.XrayOptions{EnableDNS: true, DNSType: "Auto"}, true); got != "UseIPv4v6" {
		t.Fatalf("ipv6 auto strategy = %q, want UseIPv4v6", got)
	}
}

func TestBuildInboundAndUsersForAnyTLSAndTuic(t *testing.T) {
	anyInfo := &panel.NodeInfo{
		Id:       10,
		Type:     "anytls",
		Security: panel.Tls,
		Common:   &panel.CommonNode{Host: "example.com", ServerPort: 443},
		AnyTls: &panel.AnyTlsNode{
			CommonNode:    panel.CommonNode{Host: "example.com", ServerPort: 443},
			PaddingScheme: []string{"stop=8", "0=30-30"},
		},
	}
	opts := &conf.Options{
		ListenIP:    "127.0.0.1",
		XrayOptions: conf.NewXrayOptions(),
		CertConfig:  &conf.CertConfig{CertMode: "none"},
	}
	if _, err := buildInbound(opts, anyInfo, "anytls-test"); err != nil {
		t.Fatalf("buildInbound anytls: %v", err)
	}
	anyUsers := buildAnyTLSUsers("anytls-test", []panel.UserInfo{{Id: 1, Uuid: "secret-pass"}})
	if len(anyUsers) != 1 || anyUsers[0].Email != "anytls-test|secret-pass" {
		t.Fatalf("unexpected anytls users: %#v", anyUsers)
	}

	tuicInfo := &panel.NodeInfo{
		Id:       11,
		Type:     "tuic",
		Security: panel.Tls,
		Common:   &panel.CommonNode{Host: "example.com", ServerPort: 8443},
		Tuic: &panel.TuicNode{
			CommonNode:        panel.CommonNode{Host: "example.com", ServerPort: 8443},
			CongestionControl: "bbr",
			ZeroRTTHandshake:  true,
		},
	}
	if _, err := buildInbound(opts, tuicInfo, "tuic-test"); err != nil {
		t.Fatalf("buildInbound tuic: %v", err)
	}
	tuicUsers := buildTuicUsers("tuic-test", []panel.UserInfo{{Id: 2, Uuid: "11111111-1111-1111-1111-111111111111"}})
	if len(tuicUsers) != 1 {
		t.Fatalf("unexpected tuic users: %#v", tuicUsers)
	}
}
