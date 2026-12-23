package singbox

// FIX2-N1 regression tests (deep-audit P1-1): route rules are split
// by SOURCE. Only raw routes from the local node config file
// (kcfg.CustomRoute) precede the private-range blocks; every
// panel-issued rule — raw nc.CustomRoutes and structured
// nc.CustomRouteRules alike — is emitted after the blocks, so the
// panel can no longer shadow the SSRF guard, while panel rules for
// public destinations keep working behind it.
//
// F-N-15-20: every first-match verdict below is produced by the REAL
// sing-box router (newFixN5RealRouter in fix_n5_test.go), not by the
// former hand-written mirror — the SSRF conclusion is proven against
// the engine that will actually evaluate these rules in production.

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/model"
)

func fix2N1IndexOfOutbound(rules []M, outbound string, cidr string) int {
	for i, rule := range rules {
		if rule["outbound"] != outbound {
			continue
		}
		if cidr == "" {
			return i
		}
		cidrs, _ := rule["ip_cidr"].([]string)
		for _, c := range cidrs {
			if c == cidr {
				return i
			}
		}
	}
	return -1
}

// fix2N1AssertPrivateBlock verifies that rules[idx] is one of the
// private-range block rules (F-N-15-21): an index-only ordering
// assertion cannot tell a block rule from any other rule that
// happens to sit at that index.
func fix2N1AssertPrivateBlock(t *testing.T, rules []M, idx int, cidr string) {
	t.Helper()
	if idx >= len(rules) {
		t.Fatalf("rules[%d] missing (only %d rules), want private block containing %s", idx, len(rules), cidr)
	}
	rule := rules[idx]
	if rule["outbound"] != "block" {
		t.Fatalf("rules[%d] outbound = %v, want block (private-range guard)", idx, rule["outbound"])
	}
	cidrs, _ := rule["ip_cidr"].([]string)
	for _, c := range cidrs {
		if c == cidr {
			return
		}
	}
	t.Fatalf("rules[%d] ip_cidr = %v, want it to contain %s", idx, cidrs, cidr)
}

func TestFIX2N1_PanelPrivateRulesAreBlockedByPrivateBlock(t *testing.T) {
	structured := []model.CustomRouteRule{{
		Name:   "panel-private-direct",
		Match:  model.RouteMatch{IPCIDRs: []string{"10.0.0.0/8"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	panelRaw := []map[string]any{
		{"ip_cidr": []string{"192.168.0.0/16"}, "outbound": "direct"},
	}
	route := buildRoutes(nil, structured, nil, panelRaw)
	rules := route["rules"].([]M)
	evaluator := newFixN5RealRouter(t, route)

	// F-N-15-21: exact shape — total count, indices 0-1 verified
	// to BE the private blocks, and exact panel rule positions.
	if len(rules) != 4 {
		t.Fatalf("rules count: got %d, want 4 (2 private blocks + panel raw + panel structured)", len(rules))
	}
	fix2N1AssertPrivateBlock(t, rules, 0, "10.0.0.0/8")
	fix2N1AssertPrivateBlock(t, rules, 1, "::1/128")
	structuredIdx := fix2N1IndexOfOutbound(rules, "direct", "10.0.0.0/8")
	rawIdx := fix2N1IndexOfOutbound(rules, "direct", "192.168.0.0/16")
	if rawIdx != 2 || structuredIdx != 3 {
		t.Fatalf("panel rules must follow the 2 private blocks: raw at %d, structured at %d, want exactly 2 and 3", rawIdx, structuredIdx)
	}

	// First-match evaluation: private destinations hit the block,
	// not the panel's direct rules.
	for _, ip := range []string{"10.0.0.5", "192.168.1.5"} {
		outbound, ok := evaluator.FirstOutbound(fixN5Flow{ip: ip, network: "tcp", port: 443})
		if !ok || outbound != "block" {
			t.Errorf("panel private flow to %s: first outbound = %q (matched %v), want block", ip, outbound, ok)
		}
	}
}

func TestFIX2N1_LocalPrivateRuleStillPrecedesPrivateBlock(t *testing.T) {
	localRaw := []map[string]any{
		{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{8080}, "outbound": "direct"},
	}
	route := buildRoutes(nil, nil, localRaw, nil)
	rules := route["rules"].([]M)
	evaluator := newFixN5RealRouter(t, route)

	// F-N-15-21: exact shape — the local rule, then the 2 blocks.
	if len(rules) != 3 {
		t.Fatalf("rules count: got %d, want 3 (1 local raw + 2 private blocks)", len(rules))
	}
	fix2N1AssertPrivateBlock(t, rules, 1, "10.0.0.0/8")
	fix2N1AssertPrivateBlock(t, rules, 2, "::1/128")
	if idx := fix2N1IndexOfOutbound(rules, "direct", "127.0.0.1/32"); idx != 0 {
		t.Fatalf("local raw rule index = %d, want 0 (before the private blocks)", idx)
	}
	outbound, ok := evaluator.FirstOutbound(fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 8080})
	if !ok || outbound != "direct" {
		t.Fatalf("local allowlisted flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	// The local hatch is narrow: any other loopback port stays blocked.
	outbound, ok = evaluator.FirstOutbound(fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 9090})
	if !ok || outbound != "block" {
		t.Fatalf("non-allowlisted loopback flow: first outbound = %q (matched %v), want block", outbound, ok)
	}
}

func TestFIX2N1_PanelPublicRulesStillApplyAfterBlock(t *testing.T) {
	structured := []model.CustomRouteRule{{
		Name:   "panel-public-direct",
		Match:  model.RouteMatch{IPCIDRs: []string{"1.1.1.0/24"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	panelRaw := []map[string]any{
		{"domain": []string{"panel.example"}, "outbound": "direct"},
	}
	route := buildRoutes(nil, structured, nil, panelRaw)
	rules := route["rules"].([]M)
	evaluator := newFixN5RealRouter(t, route)

	// Panel raw keeps its original relative order ahead of the
	// structured panel rules, both behind the blocks.
	rawIdx := -1
	for i, rule := range rules {
		if domains, ok := rule["domain"].([]string); ok && len(domains) == 1 && domains[0] == "panel.example" {
			rawIdx = i
		}
	}
	structuredIdx := fix2N1IndexOfOutbound(rules, "direct", "1.1.1.0/24")
	// F-N-15-21: exact shape and positions.
	if len(rules) != 4 {
		t.Fatalf("rules count: got %d, want 4 (2 private blocks + panel raw + panel structured)", len(rules))
	}
	fix2N1AssertPrivateBlock(t, rules, 0, "10.0.0.0/8")
	fix2N1AssertPrivateBlock(t, rules, 1, "::1/128")
	if rawIdx != 2 || structuredIdx != 3 {
		t.Fatalf("panel order after blocks: raw at %d, structured at %d, want exactly 2 and 3", rawIdx, structuredIdx)
	}

	outbound, ok := evaluator.FirstOutbound(fixN5Flow{domain: "panel.example", ip: "93.184.216.34", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("panel raw public flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	outbound, ok = evaluator.FirstOutbound(fixN5Flow{ip: "1.1.1.1", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("panel structured public flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
}
