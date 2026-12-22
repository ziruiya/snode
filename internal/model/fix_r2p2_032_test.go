package model

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/panel"
)

// F-N-23-01: CIDR and domain matchers must be content-validated.
func TestFix032RouteRulesValidateCIDRsAndDomains(t *testing.T) {
	bad := []struct {
		name  string
		match RouteMatch
	}{
		{"bad ip cidr", RouteMatch{IPCIDRs: []string{"not-a-cidr"}}},
		{"bad source cidr", RouteMatch{SourceCIDRs: []string{"999.0.0.0/8"}}},
		{"bad domain", RouteMatch{Domains: []string{"exa mple.com"}}},
		{"bad suffix", RouteMatch{DomainSuffixes: []string{"-bad-.com"}}},
	}
	for _, tc := range bad {
		rules := []CustomRouteRule{{Match: tc.match, Action: RouteAction{Type: "direct"}}}
		if err := ValidateCustomRouteRules(rules, "singbox", nil); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
	good := []CustomRouteRule{{
		Match: RouteMatch{
			Domains:        []string{"example.com", "*.example.org"},
			DomainSuffixes: []string{"example.net"},
			IPCIDRs:        []string{"10.0.0.0/8", "192.168.1.1"},
			SourceCIDRs:    []string{"2001:db8::/32"},
		},
		Action: RouteAction{Type: "direct"},
	}}
	if err := ValidateCustomRouteRules(good, "singbox", nil); err != nil {
		t.Errorf("valid cidrs/domains: unexpected error %v", err)
	}
}

// F-N-23-15 / F-N-23-16: nil spec and basic fields.
func TestFix032ValidateNodeSpecNilAndBasicFields(t *testing.T) {
	if err := ValidateNodeSpec(nil, config.KernelConfig{Type: "singbox"}); err == nil {
		t.Fatal("nil spec: expected error, got nil")
	}
	kcfg := config.KernelConfig{Type: "singbox"}
	bad := []*NodeSpec{
		{ServerPort: 8388},                           // no protocol
		{Protocol: "shadowsocks"},                    // port 0
		{Protocol: "shadowsocks", ServerPort: 70000}, // port too large
		{Protocol: "shadowsocks", ServerPort: 8388, ListenIP: "not-an-ip"},
		{Protocol: "shadowsocks", ServerPort: 8388, UpMbps: -1},
		{Protocol: "shadowsocks", ServerPort: 8388, DownMbps: -1},
	}
	for i, spec := range bad {
		if err := ValidateNodeSpec(spec, kcfg); err == nil {
			t.Errorf("bad spec %d: expected error, got nil", i)
		}
	}
	good := &NodeSpec{Protocol: "shadowsocks", ServerPort: 8388, ListenIP: "::"}
	if err := ValidateNodeSpec(good, kcfg); err != nil {
		t.Errorf("valid spec: unexpected error %v", err)
	}
}

// F-N-23-06: panel validated constructor must not return (nil, nil).
func TestFix032PanelValidatedNil(t *testing.T) {
	spec, err := NodeSpecFromPanelValidated(nil, config.KernelConfig{Type: "singbox"})
	if err == nil || spec != nil {
		t.Fatalf("got (%v, %v), want (nil, error)", spec, err)
	}
}

// F-N-23-10: standalone validated constructor must not return (nil, nil),
// and must not panic on a nil config.
func TestFix032StandaloneValidatedNil(t *testing.T) {
	if spec, err := NodeSpecFromStandaloneValidated(nil); err == nil || spec != nil {
		t.Fatalf("nil cfg: got (%v, %v), want (nil, error)", spec, err)
	}
	if spec, err := NodeSpecFromStandaloneValidated(&config.Config{}); err == nil || spec != nil {
		t.Fatalf("nil standalone: got (%v, %v), want (nil, error)", spec, err)
	}
}

// F-N-23-12: negative speed limits must not degrade to unlimited.
func TestFix032EffectiveSpeedBpsNegativeFailClosed(t *testing.T) {
	if got := (UserSpec{SpeedLimitBps: -1}).EffectiveSpeedBps(); got <= 0 {
		t.Errorf("negative bps: got %d, want positive fail-closed rate", got)
	}
	if got := (UserSpec{SpeedLimit: -5}).EffectiveSpeedBps(); got <= 0 {
		t.Errorf("negative mbps: got %d, want positive fail-closed rate", got)
	}
	if got := (UserSpec{SpeedLimitBps: -1, SpeedLimit: 100}).EffectiveSpeedBps(); got != 12500000 {
		t.Errorf("negative bps with valid mbps: got %d, want 12500000", got)
	}
	if got := (UserSpec{}).EffectiveSpeedBps(); got != 0 {
		t.Errorf("zero spec: got %d, want 0 (unlimited)", got)
	}
}

// F-N-23-13: conversion clones must be deep — mutating the source's
// nested containers must not leak into the converted spec, or back.
func TestFix032CloneAnyMapDeep(t *testing.T) {
	src := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		NetworkSettings: map[string]any{
			"nested": map[string]any{"path": "/ws"},
			"list":   []any{map[string]any{"k": "v"}},
		},
		CustomOutbounds: []panel.OutboundConfig{{
			Tag: "x", Protocol: "socks",
			Settings: map[string]any{"nested": map[string]any{"a": 1}},
		}},
	}
	spec, err := NodeSpecFromPanelValidated(src, config.KernelConfig{Type: "singbox"})
	if err != nil {
		t.Fatalf("validated: %v", err)
	}
	src.NetworkSettings["nested"].(map[string]any)["path"] = "/evil"
	src.NetworkSettings["list"].([]any)[0].(map[string]any)["k"] = "evil"
	src.CustomOutbounds[0].Settings["nested"].(map[string]any)["a"] = 2

	if got := spec.NetworkSettings["nested"].(map[string]any)["path"]; got != "/ws" {
		t.Errorf("nested map aliased: got %v, want /ws", got)
	}
	if got := spec.NetworkSettings["list"].([]any)[0].(map[string]any)["k"]; got != "v" {
		t.Errorf("nested slice aliased: got %v, want v", got)
	}
	if got := spec.CustomOutbounds[0].Settings["nested"].(map[string]any)["a"]; got != 1 {
		t.Errorf("outbound settings aliased: got %v, want 1", got)
	}
}
