package singbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-13-16: credential sorting applies only under a "users" key.
// A credential-shaped array elsewhere keeps its (semantic) order.
func TestR2P3024CanonicalSortsOnlyUsersKey(t *testing.T) {
	mk := func() map[string]any {
		return map[string]any{
			"inbounds": []any{map[string]any{
				"users": []any{
					map[string]any{"name": "b", "uuid": "u-b"},
					map[string]any{"name": "a", "uuid": "u-a"},
				},
				"settings_ordered": []any{
					map[string]any{"password": "zzz"},
					map[string]any{"password": "aaa"},
				},
			}},
		}
	}
	out := canonicalizeConfigValue(mk()).(map[string]any)
	in := out["inbounds"].([]any)[0].(map[string]any)
	users := in["users"].([]any)
	if users[0].(map[string]any)["uuid"] != "u-a" {
		t.Fatalf("users list not sorted: %v", users)
	}
	ordered := in["settings_ordered"].([]any)
	if ordered[0].(map[string]any)["password"] != "zzz" {
		t.Fatalf("non-users credential-shaped list was reordered: %v", ordered)
	}
	// Hash equivalence: same users in different order hash equal.
	a := mk()
	b := mk()
	bIn := b["inbounds"].([]any)[0].(map[string]any)
	u := bIn["users"].([]any)
	bIn["users"] = []any{u[1], u[0]}
	ha, oka := canonicalGeneratedHash(a)
	hb, okb := canonicalGeneratedHash(b)
	if !oka || !okb || ha != hb {
		t.Fatalf("user order changed hash: %s/%v vs %s/%v", ha, oka, hb, okb)
	}
}

// F-N-13-21: proxy action without a target must not compile to block.
func TestR2P3024PanelRuleProxyNoTargetSkipped(t *testing.T) {
	if got := compilePanelRouteRule(model.RouteRule{Match: []string{"example.com"}, Action: "proxy"}); got != nil {
		t.Fatalf("proxy-without-target compiled to %v, want nil (was block)", got)
	}
	got := compilePanelRouteRule(model.RouteRule{Match: []string{"example.com"}, Action: "proxy", ActionValue: "wg-out"})
	if len(got) != 1 || got[0]["outbound"] != "wg-out" {
		t.Fatalf("proxy with target broken: %v", got)
	}
}

// F-N-13-24: SSRF block lists cover 0.0.0.0/8 and ::/128.
func TestR2P3024PrivateBlocksCoverReservedRanges(t *testing.T) {
	route := buildRoutes(nil, nil, nil, nil)
	rules := route["rules"].([]M)
	var v4, v6 []string
	for _, r := range rules {
		if cidrs, ok := r["ip_cidr"].([]string); ok {
			for _, c := range cidrs {
				if c == "0.0.0.0/8" {
					v4 = append(v4, c)
				}
				if c == "::/128" {
					v6 = append(v6, c)
				}
			}
		}
	}
	if len(v4) != 1 || len(v6) != 1 {
		t.Fatalf("block lists missing reserved ranges: v4=%v v6=%v", v4, v6)
	}
}

// F-N-13-26: WireGuard peer with a non-numeric port gets no port key
// (was port=0); a valid endpoint keeps address+port.
func TestR2P3024WireGuardPeerBadPort(t *testing.T) {
	oc := model.OutboundConfig{Tag: "wg", Protocol: "wireguard", Settings: map[string]any{
		"secret_key": "k",
		"peers": []any{
			map[string]any{"endpoint": "10.0.0.1:notaport", "public_key": "p1"},
			map[string]any{"endpoint": "10.0.0.2:51820", "public_key": "p2"},
		},
	}}
	m := outboundConfigToSingbox(oc)
	peers := m["peers"].([]M)
	if _, has := peers[0]["port"]; has {
		t.Fatalf("bad-port peer got a port key: %v", peers[0])
	}
	if peers[0]["address"] != "10.0.0.1" {
		t.Fatalf("bad-port peer address: %v", peers[0])
	}
	if peers[1]["port"] != 51820 || peers[1]["address"] != "10.0.0.2" {
		t.Fatalf("valid peer broken: %v", peers[1])
	}
}

// F-N-13-27: ProxyTag maps to sing-box "detour", not "proxy_tag".
func TestR2P3024ProxyTagBecomesDetour(t *testing.T) {
	m := outboundConfigToSingbox(model.OutboundConfig{Tag: "s", Protocol: "socks", ProxyTag: "chain", Settings: map[string]any{}})
	if m["detour"] != "chain" {
		t.Fatalf("detour missing: %v", m)
	}
	if _, has := m["proxy_tag"]; has {
		t.Fatalf("proxy_tag still emitted: %v", m)
	}
}

// F-N-13-28: custom experimental merges key-wise; generated cache_file
// survives a custom experimental section that does not mention it.
func TestR2P3024ExperimentalMergeKeepsCacheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(path, []byte(`{"experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := M{"experimental": M{"cache_file": M{"enabled": true, "path": "/tmp/c.db"}}}
	mergeCustomSingbox(cfg, config.KernelConfig{CustomConfig: path})
	exp := cfg["experimental"].(M)
	if _, ok := exp["cache_file"]; !ok {
		t.Fatalf("cache_file dropped by custom experimental: %v", exp)
	}
	if _, ok := exp["clash_api"]; !ok {
		t.Fatalf("custom experimental key lost: %v", exp)
	}
}

// F-N-13-31: VLESS with a non-"none" decryption must fail closed
// (no inbound), not serve unencrypted.
func TestR2P3024VLESSDecryptionFailsClosed(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "vless", ServerPort: 443, Decryption: "mlkem768x25519plus.native"}
	if got := buildInbound(nc, []model.UserSpec{{ID: 1, UUID: "u"}}, kernel.TLSCert{}); got != nil {
		t.Fatalf("VLESS decryption inbound built despite unsupported encryption: %v", got)
	}
	nc2 := &model.NodeSpec{Protocol: "vless", ServerPort: 443, Decryption: "none"}
	if got := buildInbound(nc2, []model.UserSpec{{ID: 1, UUID: "u"}}, kernel.TLSCert{}); got == nil {
		t.Fatal("VLESS decryption=none inbound missing")
	}
}

// F-N-13-33: Reality with nil TLS settings yields nil, not a bare
// {enabled:true} shell.
func TestR2P3024RealityNilSettings(t *testing.T) {
	if got := buildRealityConfig(&model.NodeSpec{}); got != nil {
		t.Fatalf("nil TLSSettings produced %v, want nil", got)
	}
	got := buildRealityConfig(&model.NodeSpec{TLSSettings: map[string]interface{}{"private_key": "pk", "dest": "example.com:443"}})
	if got == nil || got["reality"] == nil {
		t.Fatalf("valid reality settings broken: %v", got)
	}
}

// F-N-13-35: ECH key_path with traversal is dropped; plain path kept.
func TestR2P3024ECHKeyPathTraversal(t *testing.T) {
	ech := extractECHInbound(map[string]interface{}{"ech": map[string]interface{}{"enabled": true, "key_path": "../../etc/ech.key"}})
	if ech == nil {
		t.Fatal("ech dropped entirely")
	}
	if _, has := ech["key_path"]; has {
		t.Fatalf("traversal key_path kept: %v", ech)
	}
	ech2 := extractECHInbound(map[string]interface{}{"ech": map[string]interface{}{"enabled": true, "key_path": "/var/lib/node/ech.key"}})
	if ech2["key_path"] != "/var/lib/node/ech.key" {
		t.Fatalf("plain key_path lost: %v", ech2)
	}
}

// F-N-13-37: duplicate outbound tags are de-duplicated (first wins),
// across panel and local static sources.
func TestR2P3024BuildConfigDuplicateTags(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "socks", ServerPort: 1080, CustomOutbounds: []model.OutboundConfig{
		{Tag: "dup", Protocol: "socks", Settings: map[string]any{"server": "1.1.1.1"}},
		{Tag: "DUP", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2"}},
	}}
	kcfg := config.KernelConfig{CustomOutbound: []map[string]any{{"type": "socks", "tag": "dup", "server": "3.3.3.3"}}}
	cfg := buildConfig(kcfg, nc, []model.UserSpec{{ID: 1, UUID: "u"}}, kernel.TLSCert{}, false)
	count := 0
	for _, ob := range cfg["outbounds"].([]M) {
		if tag, _ := ob["tag"].(string); tag == "dup" || tag == "DUP" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("duplicate tags survived: %d dup outbounds in %v", count, cfg["outbounds"])
	}
}
