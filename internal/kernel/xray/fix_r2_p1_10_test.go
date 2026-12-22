package xray

// F-N-16-22 regression tests (round-2 fix batch R2-P1-10).
//
// Before the fix the generated routing used domainStrategy "AsIs":
// Xray never resolved domain targets before rule matching, so the
// private-range block — an ip-only field rule — could never match a
// domain target, and a domain resolving to 127.0.0.1 / RFC1918 /
// ::1 fell through to the freedom "direct" outbound, which resolved
// it and connected to the internal address (SSRF guard bypass).
//
// The fix sets domainStrategy "IPIfNonMatch": a domain matched by
// no rule as-is is resolved and the full rule list is re-matched
// against the resolved IPs, so the private-range block (emitted
// ahead of every panel rule) catches it. These tests drive the
// REAL vendored Xray router (app/router + infra/conf) with a fake
// DNS client — no network access — instead of mirroring the
// semantics by hand.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/ziruiya/xboard-node/internal/model"
)

// r2p110DNS is a static dns.Client: LookupIP answers from a table.
type r2p110DNS struct {
	table map[string][]net.IP
}

func (f *r2p110DNS) Type() interface{} { return dns.ClientType() }
func (f *r2p110DNS) Start() error      { return nil }
func (f *r2p110DNS) Close() error      { return nil }

func (f *r2p110DNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	ips, ok := f.table[domain]
	if !ok {
		return nil, 0, errors.New("r2p110 fake dns: no such host: " + domain)
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip.To4() != nil && !option.IPv4Enable {
			continue
		}
		if ip.To4() == nil && !option.IPv6Enable {
			continue
		}
		out = append(out, ip)
	}
	return out, 600, nil
}

// r2p110Router builds a real Xray router from the generated routing
// config exactly as the core would load it (JSON -> infra/conf ->
// router.Config -> Router.Init).
func r2p110Router(t *testing.T, routing M, dnsClient dns.Client) *router.Router {
	t.Helper()
	if got := routing["domainStrategy"]; got != "IPIfNonMatch" {
		t.Fatalf("domainStrategy = %v, want IPIfNonMatch", got)
	}
	raw, err := json.Marshal(routing)
	if err != nil {
		t.Fatalf("marshal routing: %v", err)
	}
	var rc conf.RouterConfig
	if err := json.Unmarshal(raw, &rc); err != nil {
		t.Fatalf("unmarshal RouterConfig: %v", err)
	}
	cfg, err := rc.Build()
	if err != nil {
		t.Fatalf("RouterConfig.Build: %v", err)
	}
	if cfg.DomainStrategy != router.Config_IpIfNonMatch {
		t.Fatalf("parsed DomainStrategy = %v, want Config_IpIfNonMatch", cfg.DomainStrategy)
	}
	r := new(router.Router)
	if err := r.Init(context.Background(), cfg, dnsClient, nil, nil); err != nil {
		t.Fatalf("Router.Init: %v", err)
	}
	return r
}

// r2p110Pick returns the outbound tag the router selects for a
// domain target, or "" when no rule matches (Xray then falls back
// to the first outbound — the freedom "direct" outbound in the
// generated config).
func r2p110Pick(t *testing.T, r *router.Router, domain string) string {
	t.Helper()
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: xnet.TCPDestination(xnet.DomainAddress(domain), 443),
	}})
	route, err := r.PickRoute(routingsession.AsRoutingContext(ctx))
	if err != nil {
		return ""
	}
	return route.GetOutboundTag()
}

func TestR2P110_DomainStrategyIsIPIfNonMatch(t *testing.T) {
	routing := buildRouting(nil, nil, nil, nil)
	if got := routing["domainStrategy"]; got != "IPIfNonMatch" {
		t.Fatalf("domainStrategy = %v, want IPIfNonMatch (F-N-16-22)", got)
	}
}

func TestR2P110_DomainsResolvingToPrivateRangesAreBlocked(t *testing.T) {
	dnsClient := &r2p110DNS{table: map[string][]net.IP{
		"internal.example": {net.ParseIP("127.0.0.1")},
		"lan.example":      {net.ParseIP("192.168.1.10")},
		"ten.example":      {net.ParseIP("10.0.0.5")},
		"cg.example":       {net.ParseIP("100.64.0.1")},
		"v6loop.example":   {net.ParseIP("::1")},
		"mixed.example":    {net.ParseIP("8.8.8.8"), net.ParseIP("10.1.2.3")},
		"public.example":   {net.ParseIP("8.8.8.8")},
		"public6.example":  {net.ParseIP("2606:4700:4700::1111")},
	}}
	r := r2p110Router(t, buildRouting(nil, nil, nil, nil), dnsClient)

	for _, domain := range []string{
		"internal.example", // -> 127.0.0.1
		"lan.example",      // -> 192.168.1.10
		"ten.example",      // -> 10.0.0.5
		"cg.example",       // -> 100.64.0.1 (CGNAT range is in the block list)
		"v6loop.example",   // -> ::1
		"mixed.example",    // -> public + private: any private hit blocks
	} {
		if got := r2p110Pick(t, r, domain); got != "block" {
			t.Errorf("domain %s: outbound = %q, want \"block\"", domain, got)
		}
	}

	// Public domains are NOT caught by the guard: no rule matches,
	// so routing falls through to the default (direct) outbound,
	// exactly as before the fix.
	for _, domain := range []string{"public.example", "public6.example"} {
		if got := r2p110Pick(t, r, domain); got == "block" {
			t.Errorf("public domain %s: blocked, want fall-through to default outbound", domain)
		} else if got != "" {
			t.Errorf("public domain %s: outbound = %q, want no rule match (default direct)", domain, got)
		}
	}
}

func TestR2P110_ExistingDomainAndIPRulesKeepWorking(t *testing.T) {
	rules := []model.RouteRule{
		{ID: 1, Match: []string{"*.google.com"}, Action: "direct"},
		{ID: 2, Match: []string{"9.9.9.0/24"}, Action: "proxy", ActionValue: "warp-test"},
	}
	dnsClient := &r2p110DNS{table: map[string][]net.IP{
		"www.google.com": {net.ParseIP("8.8.8.8")},
		"other.example":  {net.ParseIP("9.9.9.9")},
		"plain.example":  {net.ParseIP("1.1.1.1")},
	}}
	r := r2p110Router(t, buildRouting(rules, nil, nil, nil), dnsClient)

	// First pass unchanged: a domain rule that matches the domain
	// as-is decides, without any resolution being needed.
	if got := r2p110Pick(t, r, "www.google.com"); got != "direct" {
		t.Errorf("www.google.com: outbound = %q, want \"direct\" (panel domain rule)", got)
	}
	// Second pass: an unmatched domain is resolved and panel ip
	// rules apply to the resolved addresses.
	if got := r2p110Pick(t, r, "other.example"); got != "warp-test" {
		t.Errorf("other.example (-> 9.9.9.9): outbound = %q, want \"warp-test\" (panel ip rule)", got)
	}
	// Unmatched public domain: no rule fires, default outbound.
	if got := r2p110Pick(t, r, "plain.example"); got != "" {
		t.Errorf("plain.example (-> 1.1.1.1): outbound = %q, want no rule match (default direct)", got)
	}
}
