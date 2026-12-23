package model

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

func TestNodeSpecFromStandalone(t *testing.T) {
	cfg := &config.Config{
		Kernel: config.KernelConfig{Type: "xray", LogLevel: "info"},
		Standalone: &config.StandaloneConfig{
			Enabled: true,
			Node: config.StandaloneNodeConfig{
				Protocol:            "vless",
				ListenIP:            "::",
				ServerPort:          8443,
				Network:             "ws",
				NetworkSettings:     map[string]any{"path": "/ws"},
				TLS:                 1,
				Host:                "node.example.com",
				ServerName:          "node.example.com",
				AcceptProxyProtocol: true,
				PaddingScheme:       "stop=8\n0=30-30",
				Routes:              []config.StandaloneRouteRule{{ID: 1, Match: []string{"example.com"}, Action: "direct"}},
				CustomRouteRules: []config.StandaloneCustomRouteRule{{
					Name:   "r1",
					Match:  config.StandaloneRouteMatch{DomainSuffixes: []string{"example.com"}, Ports: []string{"443"}},
					Action: config.StandaloneRouteAction{Type: "route", Target: "proxy"},
				}},
				Multiplex: &config.StandaloneMultiplexConfig{Enabled: true, Protocol: "smux", MaxConnections: 4},
			},
			Users: []config.StandaloneUser{{ID: 7, UUID: "11111111-1111-1111-1111-111111111111", SpeedLimit: 50, DeviceLimit: 2}},
		},
	}

	nc := NodeSpecFromStandalone(cfg)
	users := UserSpecsFromStandalone(cfg)
	if nc.Protocol != "vless" || nc.ServerPort != 8443 {
		t.Fatalf("unexpected node spec: %#v", nc)
	}
	if nc.NetworkSettings["path"] != "/ws" {
		t.Fatalf("network_settings.path: got %v", nc.NetworkSettings["path"])
	}
	if nc.PaddingScheme != "stop=8\n0=30-30" {
		t.Fatalf("padding_scheme: got %q", nc.PaddingScheme)
	}
	if nc.Multiplex == nil || !nc.Multiplex.Enabled {
		t.Fatal("expected multiplex config to be copied")
	}
	if len(users) != 1 || users[0].DeviceLimit != 2 {
		t.Fatalf("users: %#v", users)
	}
	// F-N-23-11: verify routes, custom route rules and kernel fields
	// are copied, not merely that the spec exists.
	if len(nc.Routes) != 1 || nc.Routes[0].ID != 1 || len(nc.Routes[0].Match) != 1 ||
		nc.Routes[0].Match[0] != "example.com" || nc.Routes[0].Action != "direct" {
		t.Fatalf("routes conversion mismatch: %#v", nc.Routes)
	}
	if len(nc.CustomRouteRules) != 1 || nc.CustomRouteRules[0].Name != "r1" ||
		len(nc.CustomRouteRules[0].Match.DomainSuffixes) != 1 || nc.CustomRouteRules[0].Match.DomainSuffixes[0] != "example.com" ||
		len(nc.CustomRouteRules[0].Match.Ports) != 1 || nc.CustomRouteRules[0].Match.Ports[0] != "443" ||
		nc.CustomRouteRules[0].Action.Type != "route" || nc.CustomRouteRules[0].Action.Target != "proxy" {
		t.Fatalf("custom route rules conversion mismatch: %#v", nc.CustomRouteRules)
	}
	if nc.KernelType != "xray" || nc.KernelLogLevel != "info" {
		t.Fatalf("kernel fields not copied: type=%q level=%q", nc.KernelType, nc.KernelLogLevel)
	}
}

// F-N-23-08/09: nil config must not panic either standalone converter.
func TestStandaloneConvertersNilConfig(t *testing.T) {
	if got := NodeSpecFromStandalone(nil); got != nil {
		t.Fatalf("NodeSpecFromStandalone(nil) = %#v, want nil", got)
	}
	if got := UserSpecsFromStandalone(nil); got != nil {
		t.Fatalf("UserSpecsFromStandalone(nil) = %#v, want nil", got)
	}
}

// F-N-23-11: the Validated constructor and the nil-Standalone path
// were previously untested.
func TestNodeSpecFromStandaloneValidatedPaths(t *testing.T) {
	if _, err := NodeSpecFromStandaloneValidated(&config.Config{}); err == nil {
		t.Fatal("expected error for nil Standalone, got nil")
	}
	if _, err := NodeSpecFromStandaloneValidated(nil); err == nil {
		t.Fatal("expected error for nil config, got nil")
	}
	cfg := &config.Config{
		Kernel: config.KernelConfig{Type: "xray", LogLevel: "info"},
		Standalone: &config.StandaloneConfig{
			Enabled: true,
			Node:    config.StandaloneNodeConfig{Protocol: "vless", ServerPort: 8443},
		},
	}
	spec, err := NodeSpecFromStandaloneValidated(cfg)
	if err != nil || spec == nil || spec.Protocol != "vless" || spec.ServerPort != 8443 {
		t.Fatalf("validated standalone = %#v, %v", spec, err)
	}
}
