package model

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/panel"
)

func TestNodeSpecFromPanelValidated_AllowsTargetsFromCustomConfigOutbounds(t *testing.T) {
	dir := t.TempDir()
	customConfigPath := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(customConfigPath, []byte(`{"outbounds":[{"tag":"wg-exit","protocol":"wireguard"}]}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		CustomOutbounds: []panel.OutboundConfig{{
			Tag:      "proxy",
			Protocol: "socks",
			ProxyTag: "wg-exit",
			Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
		}},
		CustomRouteRules: []panel.CustomRouteRule{{
			Action: panel.RouteAction{Type: "route", Target: "wg-exit"},
			Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
		}},
	}, config.KernelConfig{Type: "singbox", CustomConfig: customConfigPath})
	if err != nil {
		t.Fatalf("expected custom_config outbound tags to be available, got %v", err)
	}
}

func TestNodeSpecFromPanelValidated_RejectsDuplicateTagsAcrossSources(t *testing.T) {
	dir := t.TempDir()
	customConfigPath := filepath.Join(dir, "custom.yaml")
	if err := os.WriteFile(customConfigPath, []byte("outbounds:\n  - tag: warp\n    protocol: wireguard\n"), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		CustomOutbounds: []panel.OutboundConfig{{
			Tag:      "warp",
			Protocol: "socks",
			Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
		}},
	}, config.KernelConfig{
		Type:         "singbox",
		CustomConfig: customConfigPath,
		CustomOutbound: []map[string]any{{
			"tag":      "proxy",
			"protocol": "socks",
		}},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `custom_outbounds[0].tag duplicates "warp" from kernel.custom_config.outbounds[0]`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateOutboundTagCollisions_RejectsDuplicateRawSources(t *testing.T) {
	err := validateOutboundTagCollisions(nil, []outboundTagSource{
		{Tag: "warp", Source: "kernel.custom_outbound[0]"},
		{Tag: "warp", Source: "kernel.custom_config.outbounds[0]"},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `kernel.custom_config.outbounds[0].tag duplicates "warp" from kernel.custom_outbound[0]`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

// F-N-22-11: duplicates within the structured list itself must be
// caught by validateOutboundTagCollisions alone (case-insensitive).
func TestValidateOutboundTagCollisions_RejectsDuplicateWithinStructured(t *testing.T) {
	err := validateOutboundTagCollisions([]OutboundConfig{
		{Tag: "warp"},
		{Tag: "WARP"},
	}, nil)
	if err == nil {
		t.Fatal("expected duplicate-within-structured error, got nil")
	}
	if !strings.Contains(err.Error(), `custom_outbounds[1].tag duplicates "WARP" from custom_outbounds[0]`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

// F-N-22-12: a non-object entry in a custom config's outbounds list
// is a hard error, not a silently dropped item.
func TestCollectCustomConfigOutboundTagSources_RejectsNonObjectEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(path, []byte(`{"outbounds":[{"tag":"ok"},"bogus"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := collectCustomConfigOutboundTagSources(path); err == nil {
		t.Fatal("expected error for non-object outbounds entry, got nil")
	} else if !strings.Contains(err.Error(), "outbounds[1] must be an object") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// F-N-22-14: custom outbounds may not claim the built-in tags.
func TestValidateCustomOutbounds_RejectsBuiltinTags(t *testing.T) {
	for _, tag := range []string{"direct", "block", "DIRECT", "Block"} {
		err := ValidateCustomOutbounds([]OutboundConfig{
			{Tag: tag, Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
		})
		if err == nil {
			t.Fatalf("tag %q: expected built-in tag rejection, got nil", tag)
		}
		if !strings.Contains(err.Error(), "duplicates") {
			t.Fatalf("tag %q: unexpected error: %v", tag, err)
		}
	}
}
