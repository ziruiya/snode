package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-13-04/F-N-13-08: geo prefix detection is case-insensitive and
// shared between panel rules and structured custom rules.
func TestR2P3024GeoPrefixCaseInsensitive(t *testing.T) {
	panel := []model.RouteRule{{Match: []string{"GeoIP:CN"}}, {Match: []string{"GEOSITE:ads"}}}
	if !NeedsGeoIP(panel) {
		t.Fatal("NeedsGeoIP missed GeoIP: variant")
	}
	if !NeedsGeoSite(panel) {
		t.Fatal("NeedsGeoSite missed GEOSITE: variant")
	}
	structured := []model.CustomRouteRule{
		{Match: model.RouteMatch{IPCIDRs: []string{"GeoIP:us"}, Domains: []string{"GeoSite:cn"}}},
	}
	if !NeedsGeoIPRules(structured) {
		t.Fatal("NeedsGeoIPRules missed GeoIP: variant")
	}
	if !NeedsGeoSiteRules(structured) {
		t.Fatal("NeedsGeoSiteRules missed GeoSite: variant")
	}
	plain := []model.RouteRule{{Match: []string{"example.com", "1.2.3.0/24"}}}
	if NeedsGeoIP(plain) || NeedsGeoSite(plain) {
		t.Fatal("false positive on non-geo matches")
	}
}

// F-N-13-14: ComputeHash must change when a config-relevant UserSpec
// field other than ID/UUID changes.
func TestR2P3024ComputeHashCoversUserFields(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	base := []model.UserSpec{{ID: 1, UUID: "u-1"}}
	h0 := ComputeHash(nc, base)
	for name, mutated := range map[string][]model.UserSpec{
		"SpeedLimit":    {{ID: 1, UUID: "u-1", SpeedLimit: 10}},
		"DeviceLimit":   {{ID: 1, UUID: "u-1", DeviceLimit: 3}},
		"SpeedLimitBps": {{ID: 1, UUID: "u-1", SpeedLimitBps: 12345}},
	} {
		if h := ComputeHash(nc, mutated); h == h0 {
			t.Fatalf("ComputeHash unchanged after %s change", name)
		}
	}
	if h := ComputeHash(nc, base); h != h0 {
		t.Fatal("ComputeHash not deterministic for identical input")
	}
}

// F-N-13-05: LoadCustomConfig rejects files over the size cap.
func TestR2P3024LoadCustomConfigSizeCap(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, []byte("{\""+strings.Repeat("a", int(maxCustomConfigSize))+"\": 1}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCustomConfig(big); err == nil {
		t.Fatal("oversized custom config accepted")
	}
	small := filepath.Join(dir, "small.json")
	if err := os.WriteFile(small, []byte(`{"log": {"level": "info"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadCustomConfig(small)
	if err != nil || cfg == nil {
		t.Fatalf("small custom config: cfg=%v err=%v", cfg, err)
	}
}

// F-N-13-06: toSliceOfMaps still drops non-map elements (behavior
// pinned) but keeps map elements; an all-non-map list reports !ok.
func TestR2P3024ToSliceOfMapsDropsNonMaps(t *testing.T) {
	out, ok := toSliceOfMaps([]any{map[string]any{"a": 1}, "junk", 42})
	if !ok || len(out) != 1 {
		t.Fatalf("mixed list: out=%v ok=%v", out, ok)
	}
	if _, ok := toSliceOfMaps([]any{"junk"}); ok {
		t.Fatal("all-non-map list reported ok")
	}
}

// F-N-13-07: toMap stringification collision keeps exactly one entry
// (last wins, now logged); distinct keys survive.
func TestR2P3024ToMapKeyCollision(t *testing.T) {
	m, ok := toMap(map[any]any{1: "int", "1": "str"})
	if !ok || len(m) != 1 {
		t.Fatalf("collision map: %v ok=%v", m, ok)
	}
	m2, _ := toMap(map[any]any{1: "int", 2: "two"})
	if len(m2) != 2 {
		t.Fatalf("distinct keys lost: %v", m2)
	}
}
