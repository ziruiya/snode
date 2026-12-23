package singbox

// FIX-N5 regression tests (findings F-N-12-4, F-N-12-9, F-N-12-10,
// F-N-12-11, F-N-12-19; F-N-15-22: first-match verdicts are produced
// by the REAL sing-box router built from buildRoutes output — see
// fixN5RealRouter below — never by a hand-written mirror):
//   - a custom route rule's match dimensions combine with AND semantics
//     (one combined sing-box rule), never as independent OR rules;
//   - the private-range block rules precede every custom rule, so a
//     network=tcp custom rule cannot route private destinations direct;
//   - the TCP zero-copy CountFunc records destlog bytes exactly once;
//   - the UDP zero-copy CountFuncs count upload/download in the right
//     direction and record destlog bytes exactly once.

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	routeRule "github.com/sagernet/sing-box/route/rule"
	singJSON "github.com/sagernet/sing/common/json"
	singM "github.com/sagernet/sing/common/metadata"

	"github.com/ziruiya/xboard-node/internal/log3"
	"github.com/ziruiya/xboard-node/internal/model"
)

type fixN5Flow struct {
	domain  string
	ip      string
	port    int
	network string
	srcIP   string
	srcPort int
}

// fixN5RealRouter evaluates flows with the REAL sing-box router:
// the route object produced by buildRoutes is marshalled into a
// complete sing-box configuration (with the same direct/block
// outbounds buildConfig emits), parsed and started as an actual
// sing-box instance, and first-match verdicts come from the engine's
// own compiled rules (Router().Rules(), Rule.Match, Rule.Action).
// F-N-15-22: the previous hand-written mirror (fixN5RuleMatches /
// fixN5FirstOutbound) re-implemented route evaluation for only the
// field shapes it knew about and silently skipped everything else,
// so the SSRF private-range verdicts were only ever proven against
// the mirror — a shared misunderstanding between mirror and
// buildRoutes would have passed green. No field semantics are
// re-implemented here: unknown fields, new match dimensions and
// action-only rules are all handled by the engine itself.
type fixN5RealRouter struct {
	rules []adapter.Rule
}

// newFixN5RealRouter starts a real sing-box instance whose route
// section is exactly route (the buildRoutes result under test).
func newFixN5RealRouter(t *testing.T, route M) *fixN5RealRouter {
	t.Helper()
	cfg := M{
		"log": M{"level": "warn"},
		"outbounds": []M{
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"},
		},
		"route": route,
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal sing-box config: %v", err)
	}
	ctx := include.Context(context.Background())
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("parse sing-box options (real engine rejected buildRoutes output): %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("create sing-box instance: %v", err)
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		t.Fatalf("start sing-box instance: %v", err)
	}
	t.Cleanup(func() { instance.Close() })
	return &fixN5RealRouter{rules: instance.Router().Rules()}
}

// FirstOutbound returns the outbound of the first rule — in the
// engine's own compiled order — whose real sing-box Match accepts
// the flow. Non-final actions (sniff/resolve/route-options) do not
// decide a flow and are skipped via the engine's own
// adapter.IsFinalAction classification. ok=false means no rule
// matched; the route's "final" fallback is deliberately NOT
// reported as a rule match, so a test can distinguish "the custom
// rule applied" from "nothing matched".
func (r *fixN5RealRouter) FirstOutbound(f fixN5Flow) (string, bool) {
	md := &adapter.InboundContext{Network: f.network, Domain: f.domain}
	switch {
	case f.ip != "":
		addr, err := netip.ParseAddr(f.ip)
		if err != nil {
			return "", false
		}
		md.Destination = singM.Socksaddr{Addr: addr, Port: uint16(f.port)}
		// A resolved destination: ip_cidr matching in the real
		// engine consults DestinationAddresses for domain flows.
		md.DestinationAddresses = []netip.Addr{addr}
	case f.domain != "":
		md.Destination = singM.ParseSocksaddrHostPort(f.domain, uint16(f.port))
	default:
		md.Destination = singM.Socksaddr{Port: uint16(f.port)}
	}
	if f.srcIP != "" {
		if addr, err := netip.ParseAddr(f.srcIP); err == nil {
			md.Source = singM.Socksaddr{Addr: addr, Port: uint16(f.srcPort)}
		}
	} else if f.srcPort != 0 {
		md.Source = singM.Socksaddr{Port: uint16(f.srcPort)}
	}
	for _, rule := range r.rules {
		probe := *md // Match may populate per-rule cache fields; isolate each rule.
		if !rule.Match(&probe) {
			continue
		}
		action := rule.Action()
		if !adapter.IsFinalAction(action) {
			continue
		}
		if routeAction, ok := action.(*routeRule.RuleActionRoute); ok {
			return routeAction.Outbound, true
		}
		if _, ok := action.(*routeRule.RuleActionReject); ok {
			return "reject", true
		}
		return action.Type(), true
	}
	return "", false
}

func TestFIXN5_NetworkOnlyCustomRuleCannotBypassPrivateBlock(t *testing.T) {
	custom := []model.CustomRouteRule{{
		Name:   "all-tcp-direct",
		Match:  model.RouteMatch{Networks: []string{"tcp"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutes(nil, custom, nil, nil)
	rules := route["rules"].([]M)
	if len(rules) != 3 {
		t.Fatalf("rules count: got %d, want 3 (2 private blocks + 1 combined custom rule)", len(rules))
	}
	evaluator := newFixN5RealRouter(t, route)

	// Private destinations over TCP hit the block rules first, even
	// though the custom rule would match them on network alone.
	for _, ip := range []string{"10.0.0.5", "172.16.0.9", "192.168.1.10", "127.0.0.1", "fd00::1", "::1"} {
		outbound, ok := evaluator.FirstOutbound(fixN5Flow{ip: ip, network: "tcp", port: 443})
		if !ok || outbound != "block" {
			t.Errorf("private flow to %s: first outbound = %q (matched %v), want block", ip, outbound, ok)
		}
	}
	// The same custom rule still applies to public destinations.
	outbound, ok := evaluator.FirstOutbound(fixN5Flow{ip: "1.1.1.1", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("public TCP flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
}

func TestFIXN5_CustomRuleMatchDimensionsAreANDed(t *testing.T) {
	custom := []model.CustomRouteRule{{
		Name: "example-tcp-443",
		Match: model.RouteMatch{
			Domains:  []string{"example.com"},
			Networks: []string{"tcp"},
			Ports:    []string{"443"},
		},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutes(nil, custom, nil, nil)
	rules := route["rules"].([]M)
	if len(rules) != 3 {
		t.Fatalf("rules count: got %d, want 3 (2 private blocks + 1 combined custom rule)", len(rules))
	}
	evaluator := newFixN5RealRouter(t, route)

	// All dimensions satisfied -> the custom rule applies.
	outbound, ok := evaluator.FirstOutbound(fixN5Flow{domain: "example.com", ip: "93.184.216.34", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("fully matching flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	// Any single dimension failing -> the custom rule must NOT apply
	// (before the fix each dimension was its own OR rule, so e.g. the
	// network=tcp fragment alone redirected every TCP flow).
	for name, f := range map[string]fixN5Flow{
		"wrong network": {domain: "example.com", ip: "93.184.216.34", network: "udp", port: 443},
		"wrong port":    {domain: "example.com", ip: "93.184.216.34", network: "tcp", port: 80},
		"wrong domain":  {domain: "other.example", ip: "93.184.216.34", network: "tcp", port: 443},
	} {
		if outbound, ok := evaluator.FirstOutbound(f); ok && outbound == "direct" {
			t.Errorf("%s: custom rule applied (outbound direct), want no match", name)
		}
	}
}

func TestFIXN5_UDPPacketZeroCopyDirection(t *testing.T) {
	tracker := NewConnTracker()
	us := &userStats{userTraffic: &userTraffic{}}
	pc := &trackedPacketConn{
		tracker: tracker,
		us:      us,
		ctx:     context.Background(),
	}

	_, readers := pc.UnwrapPacketReader()
	if len(readers) != 1 {
		t.Fatalf("UnwrapPacketReader returned %d count funcs, want 1", len(readers))
	}
	readers[0](100) // reading from the inbound = user upload
	if got := us.upload.Load(); got != 100 {
		t.Errorf("after packet read: upload = %d, want 100", got)
	}
	if got := us.download.Load(); got != 0 {
		t.Errorf("after packet read: download = %d, want 0", got)
	}

	_, writers := pc.UnwrapPacketWriter()
	if len(writers) != 1 {
		t.Fatalf("UnwrapPacketWriter returned %d count funcs, want 1", len(writers))
	}
	writers[0](250) // writing to the inbound = user download
	if got := us.download.Load(); got != 250 {
		t.Errorf("after packet write: download = %d, want 250", got)
	}
	if got := us.upload.Load(); got != 100 {
		t.Errorf("after packet write: upload = %d, want 100 (unchanged)", got)
	}
}

func TestFIXN5_DestlogBytesCountedExactlyOnce(t *testing.T) {
	ring, err := log3.NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}
	agg := log3.NewAggregator(ring, 1, 1)
	tracker := NewConnTracker()
	tracker.destlog = agg
	obs := log3.Observation{
		Window:          time.Now(),
		UserID:          7,
		DestDomain:      "example.com",
		DestPort:        443,
		FactSource:      "requested_domain",
		EvidenceQuality: 1,
	}

	// TCP zero-copy path: 100 up + 40 down.
	tc := &trackedConn{
		tracker: tracker,
		us:      &userStats{userTraffic: &userTraffic{}},
		log3Obs: obs,
		ctx:     context.Background(),
	}
	var tcpCounter atomic.Int64
	tc.makeCountFunc(&tcpCounter, true)(100)
	tc.makeCountFunc(&tcpCounter, false)(40)

	// UDP zero-copy path: 50 up (must be recorded, exactly once).
	pc := &trackedPacketConn{
		tracker: tracker,
		us:      &userStats{userTraffic: &userTraffic{}},
		log3Obs: obs,
		ctx:     context.Background(),
	}
	var udpCounter atomic.Int64
	pc.makeCountFunc(&udpCounter, true)(50)

	if err := agg.Flush(); err != nil {
		t.Fatalf("Aggregator.Flush: %v", err)
	}
	rows, err := ring.ReadSlice([]int{7}, time.Now().Add(-2*time.Hour), time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatalf("Ring.ReadSlice: %v", err)
	}
	var up, down int64
	for _, row := range rows {
		up += row.BytesUp
		down += row.BytesDown
	}
	if up != 150 {
		t.Errorf("destlog BytesUp total = %d, want 150 (100 TCP + 50 UDP, each counted once)", up)
	}
	if down != 40 {
		t.Errorf("destlog BytesDown total = %d, want 40", down)
	}
}

func TestFIXN5_RawEscapeHatchStillOverridesPrivateBlock(t *testing.T) {
	// Raw LOCAL routes are the operator escape hatch: a narrow raw
	// rule from the local node config may deliberately allow one
	// specific private target (the behaviour TestEmptyAuthInbound
	// relies on). Panel-issued rules, raw or structured, get no such
	// precedence (see the tests above and fix2_n1_test.go).
	raw := []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{8080}, "outbound": "direct"}}
	route := buildRoutes(nil, nil, raw, nil)
	rules := route["rules"].([]M)
	if len(rules) != 3 {
		t.Fatalf("rules count: got %d, want 3 (1 local raw + 2 private blocks)", len(rules))
	}
	evaluator := newFixN5RealRouter(t, route)
	outbound, ok := evaluator.FirstOutbound(fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 8080})
	if !ok || outbound != "direct" {
		t.Fatalf("raw escape hatch flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	// Any other private destination stays blocked.
	outbound, ok = evaluator.FirstOutbound(fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 9090})
	if !ok || outbound != "block" {
		t.Fatalf("non-allowlisted loopback flow: first outbound = %q (matched %v), want block", outbound, ok)
	}
}

// Merge note (train-node): the helpers below are R2-P3-026's
// hand-written mirror, retained only for the JSON-decoded port
// shape pinned by r2p3026_fixes_test.go (F-N-15-23). The FIX-N5
// verdict tests above use the real router per F-N-15-22.
func fixN5IPInCIDRs(ip string, cidrs []string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, c := range cidrs {
		_, network, err := net.ParseCIDR(c)
		if err == nil && network.Contains(parsed) {
			return true
		}
	}
	return false
}

func fixN5PortIn(port int, ports []int, ranges []string) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	for _, r := range ranges {
		parts := strings.SplitN(r, ":", 2)
		if len(parts) != 2 {
			continue
		}
		lo, err1 := strconv.Atoi(parts[0])
		hi, err2 := strconv.Atoi(parts[1])
		if err1 == nil && err2 == nil && port >= lo && port <= hi {
			return true
		}
	}
	return false
}

// fixN5PortValues normalises a rule's port list across the
// representations it can actually arrive in (F-N-15-23): []int
// from compileCustomRouteRule/splitPorts, or []any of float64
// when a raw rule was decoded from JSON config. The previous
// []int-only assertion silently treated every JSON-shaped port
// list as empty, so the mirror judged flows unmatched that the
// real kernel matches.
func fixN5PortValues(v any) []int {
	switch list := v.(type) {
	case []int:
		return list
	case []uint16:
		out := make([]int, len(list))
		for i, p := range list {
			out[i] = int(p)
		}
		return out
	case []any:
		out := make([]int, 0, len(list))
		for _, item := range list {
			switch n := item.(type) {
			case float64:
				out = append(out, int(n))
			case int:
				out = append(out, n)
			case int64:
				out = append(out, int(n))
			case json.Number:
				if parsed, err := n.Int64(); err == nil {
					out = append(out, int(parsed))
				}
			}
		}
		return out
	}
	return nil
}

// fixN5RuleMatches mirrors sing-box route evaluation for the field
// shapes buildRoutes emits: every field present in a rule must match
// (AND); absent fields impose no condition.
func fixN5RuleMatches(rule M, f fixN5Flow) bool {
	if v, ok := rule["domain"].([]string); ok {
		found := false
		for _, d := range v {
			if f.domain == d {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if v, ok := rule["domain_suffix"].([]string); ok {
		found := false
		for _, s := range v {
			if f.domain == s || strings.HasSuffix(f.domain, "."+s) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if v, ok := rule["ip_cidr"].([]string); ok {
		if f.ip == "" || !fixN5IPInCIDRs(f.ip, v) {
			return false
		}
	}
	if v, ok := rule["network"].([]string); ok {
		found := false
		for _, n := range v {
			if f.network == n {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if _, hasPort := rule["port"]; hasPort {
		ports := fixN5PortValues(rule["port"])
		ranges, _ := rule["port_range"].([]string)
		if !fixN5PortIn(f.port, ports, ranges) {
			return false
		}
	} else if v, ok := rule["port_range"].([]string); ok {
		if !fixN5PortIn(f.port, nil, v) {
			return false
		}
	}
	if v, ok := rule["source_ip_cidr"].([]string); ok {
		if f.srcIP == "" || !fixN5IPInCIDRs(f.srcIP, v) {
			return false
		}
	}
	if _, hasPort := rule["source_port"]; hasPort {
		ports := fixN5PortValues(rule["source_port"])
		ranges, _ := rule["source_port_range"].([]string)
		if !fixN5PortIn(f.srcPort, ports, ranges) {
			return false
		}
	} else if v, ok := rule["source_port_range"].([]string); ok {
		if !fixN5PortIn(f.srcPort, nil, v) {
			return false
		}
	}
	return true
}

// fixN5FirstOutbound returns the outbound of the first rule (in
// generated order) that matches the flow, mirroring sing-box's
// first-match route evaluation.
func fixN5FirstOutbound(rules []M, f fixN5Flow) (string, bool) {
	for _, rule := range rules {
		outbound, ok := rule["outbound"].(string)
		if !ok {
			continue // action-only rules (sniff/resolve) carry no outbound
		}
		if fixN5RuleMatches(rule, f) {
			return outbound, true
		}
	}
	return "", false
}
