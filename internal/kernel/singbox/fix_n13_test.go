package singbox

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-13-18: geoip:/geosite: panel matches compile into native
// sing-box geo fields, never into domain_suffix.
func TestCompilePanelRouteRuleGeo(t *testing.T) {
	rules := compilePanelRouteRule(model.RouteRule{
		Match:  []string{"geoip:cn", "GeoSite:Category-Ads", "example.com", "*.example.org"},
		Action: "direct",
	})
	var geoRule, domainRule M
	for _, r := range rules {
		if _, ok := r["geoip"]; ok {
			geoRule = r
		}
		if _, ok := r["domain_suffix"]; ok {
			domainRule = r
		}
	}
	if geoRule == nil {
		t.Fatalf("no geo rule compiled: %v", rules)
	}
	if got := geoRule["geoip"]; len(got.([]string)) != 1 || got.([]string)[0] != "cn" {
		t.Fatalf("geoip = %v, want [cn]", got)
	}
	if got := geoRule["geosite"]; len(got.([]string)) != 1 || got.([]string)[0] != "category-ads" {
		t.Fatalf("geosite = %v, want [category-ads]", got)
	}
	if domainRule == nil {
		t.Fatalf("no domain rule compiled: %v", rules)
	}
	for _, d := range domainRule["domain_suffix"].([]string) {
		if strings.HasPrefix(strings.ToLower(d), "geo") {
			t.Fatalf("geo entry leaked into domain_suffix: %q", d)
		}
	}
}

// F-N-13-19: malformed CIDR entries are dropped, valid ones kept.
func TestCompilePanelRouteRuleInvalidCIDR(t *testing.T) {
	rules := compilePanelRouteRule(model.RouteRule{
		Match:  []string{"999.0.0.0/8", "example.com/path", "10.0.0.0/8"},
		Action: "direct",
	})
	found := false
	for _, r := range rules {
		cidrs, _ := r["ip_cidr"].([]string)
		for _, c := range cidrs {
			if c == "10.0.0.0/8" {
				found = true
			} else {
				t.Fatalf("invalid CIDR survived compilation: %q", c)
			}
		}
	}
	if !found {
		t.Fatalf("valid CIDR lost: %v", rules)
	}
}

// F-N-13-20: Action=dns without a value must reference an outbound
// that buildConfig actually defines.
func TestBuildConfigDefinesDNSOutbound(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol: "vless",
		Routes:   []model.RouteRule{{Match: []string{"example.com"}, Action: "dns"}},
	}
	cfg := buildConfig(config.KernelConfig{}, nc, nil, kernel.TLSCert{}, false)
	outbounds, _ := cfg["outbounds"].([]M)
	found := false
	for _, ob := range outbounds {
		if ob["tag"] == "dns-out" && ob["type"] == "dns" {
			found = true
		}
	}
	if !found {
		t.Fatalf("dns-out outbound not defined: %v", outbounds)
	}
}

// F-N-13-22: structured custom rules compile geo entries into geo
// fields and validate CIDRs.
func TestCompileCustomRouteRuleGeo(t *testing.T) {
	rules := compileCustomRouteRule(model.CustomRouteRule{
		Match: model.RouteMatch{
			Domains: []string{"geosite:cn", "example.com"},
			IPCIDRs: []string{"geoip:cn", "999.0.0.0/8", "10.0.0.0/8"},
		},
		Action: model.RouteAction{Type: "direct"},
	})
	if len(rules) != 1 {
		t.Fatalf("compiled rules = %v, want exactly 1", rules)
	}
	entry := rules[0]
	if got := entry["geoip"]; len(got.([]string)) != 1 || got.([]string)[0] != "cn" {
		t.Fatalf("geoip = %v, want [cn]", got)
	}
	if got := entry["geosite"]; len(got.([]string)) != 1 || got.([]string)[0] != "cn" {
		t.Fatalf("geosite = %v, want [cn]", got)
	}
	if got := entry["ip_cidr"]; len(got.([]string)) != 1 || got.([]string)[0] != "10.0.0.0/8" {
		t.Fatalf("ip_cidr = %v, want [10.0.0.0/8]", got)
	}
	if got := entry["domain"]; len(got.([]string)) != 1 || got.([]string)[0] != "example.com" {
		t.Fatalf("domain = %v, want [example.com]", got)
	}
}

// F-N-13-23: splitPorts validates range and syntax.
func TestSplitPortsValidation(t *testing.T) {
	ports, ranges := splitPorts([]string{"80", "70000", "0", "abc", "8080-8090", "90:80", "65535"})
	if len(ports) != 2 || ports[0] != 80 || ports[1] != 65535 {
		t.Fatalf("ports = %v, want [80 65535]", ports)
	}
	if len(ranges) != 1 || ranges[0] != "8080:8090" {
		t.Fatalf("ranges = %v, want [8080:8090]", ranges)
	}
}

// F-N-13-25: panel Settings must not overwrite the outbound's
// type/tag.
func TestOutboundSettingsCannotOverrideTypeTag(t *testing.T) {
	oc := model.OutboundConfig{
		Tag:      "panel-tag",
		Protocol: "trojan",
		Settings: map[string]any{
			"type":     "socks",
			"tag":      "evil",
			"password": "secret",
		},
	}
	m := outboundConfigToSingbox(oc)
	if m["type"] != "trojan" {
		t.Fatalf("type overwritten by settings: %v", m["type"])
	}
	if m["tag"] != "panel-tag" {
		t.Fatalf("tag overwritten by settings: %v", m["tag"])
	}
	if m["password"] != "secret" {
		t.Fatalf("legitimate setting lost: %v", m)
	}
}

// F-N-13-30: SS2022 per-user passwords are not derivable from the
// UUID alone and do not collide for UUIDs differing only after the
// key length.
func TestSS2022PasswordDerivation(t *testing.T) {
	serverKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	uuidA := "aaaaaaaa-1111-2222-3333-444444444444"
	uuidB := "aaaaaaaa-1111-2222-3333-444444444445" // differs only in the final byte
	nc := &model.NodeSpec{Cipher: "2022-blake3-aes-128-gcm", ServerKey: serverKey}
	users := []model.UserSpec{{ID: 1, UUID: uuidA}, {ID: 2, UUID: uuidB}}

	out := buildShadowsocks(M{}, nc, users)
	list := out["users"].([]M)
	if len(list) != 2 {
		t.Fatalf("users = %v", list)
	}
	pwA, pwB := list[0]["password"].(string), list[1]["password"].(string)
	if pwA == pwB {
		t.Fatal("SS2022 passwords collide for late-differing UUIDs")
	}
	// The legacy derivation was base64(zero-padded raw UUID bytes).
	legacy := base64.StdEncoding.EncodeToString(append([]byte(uuidA), make([]byte, 16-len(uuidA)%16)...))
	raw := make([]byte, 16)
	copy(raw, uuidA)
	if pwA == base64.StdEncoding.EncodeToString(raw) || pwA == legacy {
		t.Fatal("SS2022 password still derived from raw UUID bytes")
	}
	// Deterministic across rebuilds.
	out2 := buildShadowsocks(M{}, nc, users)
	if out2["users"].([]M)[0]["password"] != pwA {
		t.Fatal("SS2022 password derivation is not deterministic")
	}
}

// F-N-13-32: malformed TLSSettings must not silently produce a
// Reality section.
func TestBuildRealityConfigDecodeError(t *testing.T) {
	nc := &model.NodeSpec{TLSSettings: map[string]any{
		"private_key": "secret",
		"server_port": []string{"not-a-port"}, // cannot decode into int
	}}
	tls := buildRealityConfig(nc)
	if _, ok := tls["reality"]; ok {
		t.Fatalf("reality section present despite decode error: %v", tls)
	}
	// A well-formed settings map still produces Reality.
	nc2 := &model.NodeSpec{TLSSettings: map[string]any{
		"private_key": "secret",
		"server_name": "example.com",
	}}
	tls2 := buildRealityConfig(nc2)
	reality, ok := tls2["reality"].(M)
	if !ok || reality["private_key"] != "secret" {
		t.Fatalf("valid settings lost reality config: %v", tls2)
	}
}

// F-N-13-34: proxy_protocol is emitted only when requested.
func TestApplyProxyProtocol(t *testing.T) {
	base := M{}
	applyProxyProtocol(base, &model.NodeSpec{AcceptProxyProtocol: true})
	if base["proxy_protocol"] != true {
		t.Fatalf("proxy_protocol not enabled: %v", base)
	}
	base2 := M{}
	applyProxyProtocol(base2, &model.NodeSpec{})
	if _, ok := base2["proxy_protocol"]; ok {
		t.Fatalf("proxy_protocol enabled without request: %v", base2)
	}
}

// F-N-13-25 (rework): structural / routing / identity keys beyond
// type/tag must also be refused — the finding names detour and
// domain_resolver explicitly, and the reserved set covers every
// DialerOptions field plus group and override fields from the
// vendored sing-box fork's option package.
func TestOutboundSettingsReservedStructuralKeysBlocked(t *testing.T) {
	reserved := []string{
		"type", "tag",
		"detour", "bind_interface", "inet4_bind_address", "inet6_bind_address",
		"bind_address_no_port", "protect_path", "routing_mark", "reuse_addr",
		"netns", "connect_timeout", "tcp_fast_open", "tcp_multi_path",
		"disable_tcp_keep_alive", "tcp_keep_alive", "tcp_keep_alive_interval",
		"udp_fragment", "domain_resolver", "domain_strategy",
		"network_strategy", "network_type", "fallback_network_type",
		"fallback_delay",
		"outbounds", "default", "interrupt_exist_connections",
		"override_address", "override_port",
		"proxy_tag", "proxyTag",
		// Differently-cased spellings must not slip past the check.
		"Detour", "Domain_Resolver", "TYPE",
	}
	for _, key := range reserved {
		oc := model.OutboundConfig{
			Tag:      "panel-tag",
			Protocol: "trojan",
			Settings: map[string]any{
				key:        "injected",
				"password": "secret",
			},
		}
		m := outboundConfigToSingbox(oc)
		// "type"/"tag" legitimately exist from the structured fields;
		// for them the value check below is the assertion. Every other
		// reserved key must be absent from the output entirely.
		if key != "type" && key != "tag" {
			if _, ok := m[key]; ok {
				t.Fatalf("reserved key %q was copied into outbound: %v", key, m)
			}
		}
		if m["type"] != "trojan" || m["tag"] != "panel-tag" {
			t.Fatalf("identity rewritten via key %q: %v", key, m)
		}
		if m["password"] != "secret" {
			t.Fatalf("legitimate setting lost while blocking %q: %v", key, m)
		}
	}
	// The structured ProxyTag field remains the only chain-proxy
	// source: a Settings "proxy_tag" is dropped, the structured field
	// is still applied.
	oc := model.OutboundConfig{
		Tag: "panel-tag", Protocol: "socks", ProxyTag: "chain-next",
		Settings: map[string]any{
			"server": "5.6.7.8", "server_port": 1080, "proxy_tag": "injected",
		},
	}
	m := outboundConfigToSingbox(oc)
	// Merge note (train-node): R2-P3-024 F-N-13-27 superseded the
	// proxy_tag key on the sing-box side — the structured field is
	// emitted as "detour" (sing-box vocabulary); "proxy_tag" was
	// silently ignored by sing-box. The settings-injection half of
	// this assertion is unchanged.
	if m["detour"] != "chain-next" {
		t.Fatalf("structured proxy_tag not applied as detour / settings injection won: %v", m)
	}
	if _, ok := m["proxy_tag"]; ok {
		t.Fatalf("proxy_tag key must not be emitted on the sing-box side: %v", m)
	}
}

// F-N-13-25 (rework): legitimate panel settings — protocol endpoint
// fields and forward-compatible unknown keys, as used by the in-repo
// fixtures (custom_outbound_translate_test.go) — must not be
// false-positived by the expanded reserved set.
func TestOutboundSettingsLegitimateKeysPassThrough(t *testing.T) {
	settings := map[string]any{
		"server": "5.6.7.8", "server_port": 1080,
		"username": "u", "password": "p",
		"version": 5, "extra": true,
	}
	got := outboundConfigToSingbox(model.OutboundConfig{
		Tag: "proxy", Protocol: "socks", Settings: settings,
	})
	for k, want := range settings {
		if got[k] != want {
			t.Fatalf("legitimate setting %q = %v, want %v (full map %v)", k, got[k], want, got)
		}
	}
	if got["type"] != "socks" || got["tag"] != "proxy" {
		t.Fatalf("identity lost: %v", got)
	}
}
