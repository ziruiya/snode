package model

import (
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/panel"
)

func TestNodeSpecFromPanelValidated(t *testing.T) {
	t.Run("valid custom outbounds and route targets", func(t *testing.T) {
		node, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{
				{Tag: "warp", Protocol: "wireguard", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408, "private_key": "pk"}},
				{Tag: "proxy", Protocol: "socks", ProxyTag: "warp", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
			CustomRouteRules: []panel.CustomRouteRule{{
				Action: panel.RouteAction{Type: "route", Target: "proxy"},
				Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
			}},
			Routes: []panel.RouteRule{{ID: 3, Match: []string{"example.com"}, Action: "direct", ActionValue: "av"}},
			CertConfig: &panel.CertConfig{
				CertMode: "dns", Domain: "node.example.com", Email: "a@example.com",
				DNSProvider: "cloudflare", HTTPPort: 8080,
			},
			Multiplex: &panel.MultiplexConfig{
				Enabled: true, Protocol: "smux", MaxConnections: 4,
				Brutal: &panel.BrutalConfig{Enabled: true, UpMbps: 10, DownMbps: 20},
			},
		}, config.KernelConfig{Type: "singbox"})
		if err != nil {
			t.Fatalf("NodeSpecFromPanelValidated: %v", err)
		}
		if node == nil || len(node.CustomOutbounds) != 2 {
			t.Fatalf("unexpected node spec: %#v", node)
		}
		// F-N-23-07: verify the converted fields, not only the outbound
		// count, so field mix-ups/losses cannot pass green.
		if len(node.Routes) != 1 || node.Routes[0].ID != 3 || len(node.Routes[0].Match) != 1 ||
			node.Routes[0].Match[0] != "example.com" || node.Routes[0].Action != "direct" || node.Routes[0].ActionValue != "av" {
			t.Fatalf("routes conversion mismatch: %#v", node.Routes)
		}
		if len(node.CustomRouteRules) != 1 || node.CustomRouteRules[0].Action.Target != "proxy" ||
			len(node.CustomRouteRules[0].Match.DomainSuffixes) != 1 || node.CustomRouteRules[0].Match.DomainSuffixes[0] != "example.com" {
			t.Fatalf("custom route rules conversion mismatch: %#v", node.CustomRouteRules)
		}
		if node.CertConfig == nil || node.CertConfig.CertMode != "dns" || node.CertConfig.Domain != "node.example.com" ||
			node.CertConfig.DNSProvider != "cloudflare" || node.CertConfig.HTTPPort != 8080 {
			t.Fatalf("cert config conversion mismatch: %#v", node.CertConfig)
		}
		if node.Multiplex == nil || !node.Multiplex.Enabled || node.Multiplex.Protocol != "smux" || node.Multiplex.MaxConnections != 4 ||
			node.Multiplex.Brutal == nil || node.Multiplex.Brutal.UpMbps != 10 || node.Multiplex.Brutal.DownMbps != 20 {
			t.Fatalf("multiplex conversion mismatch: %#v", node.Multiplex)
		}
	})

	t.Run("invalid custom outbounds", func(t *testing.T) {
		_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{{
				Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
			}},
		}, config.KernelConfig{Type: "singbox"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), `custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("reject unsupported protocol for kernel", func(t *testing.T) {
		_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{{
				Tag: "hy2", Protocol: "hysteria2", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443},
			}},
		}, config.KernelConfig{Type: "xray"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), `protocol "hysteria2" is not supported by kernel "xray"`) {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("reject unknown route target", func(t *testing.T) {
		_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{{
				Tag: "warp", Protocol: "wireguard", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408, "private_key": "pk"},
			}},
			CustomRouteRules: []panel.CustomRouteRule{{
				Action: panel.RouteAction{Type: "route", Target: "missing"},
				Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
			}},
		}, config.KernelConfig{Type: "singbox"})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), `custom_route_rules[0].action.target references unknown outbound "missing"`) {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
