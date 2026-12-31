package xray

import (
	"net"
	"strings"

	conf2 "github.com/InazumaV/V2bX/conf"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

func hasPublicIPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipNet.IP
		if ip.To4() == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsPrivate() {
			return true
		}
	}
	return false
}

func resolveFreedomDomainStrategy(opts *conf2.XrayOptions, hasIPv6 bool) string {
	if opts == nil || !opts.EnableDNS {
		return "AsIs"
	}
	strategy := strings.TrimSpace(opts.DNSType)
	if strategy == "" || strings.EqualFold(strategy, "Auto") {
		if hasIPv6 {
			return "UseIPv4v6"
		}
		return "UseIPv4"
	}
	return strategy
}

// BuildOutbound build freedom outbound config for addoutbound
func buildOutbound(config *conf2.Options, tag string) (*core.OutboundHandlerConfig, error) {
	outboundDetourConfig := &conf.OutboundDetourConfig{}
	outboundDetourConfig.Protocol = "freedom"
	outboundDetourConfig.Tag = tag

	// Build Send IP address
	if config.SendIP != "" {
		outboundDetourConfig.SendThrough = &config.SendIP
	}

	domainStrategy := resolveFreedomDomainStrategy(config.XrayOptions, hasPublicIPv6())
	outboundDetourConfig.StreamSetting = &conf.StreamConfig{
		SocketSettings: &conf.SocketConfig{
			DomainStrategy: domainStrategy,
		},
	}
	return outboundDetourConfig.Build()
}
