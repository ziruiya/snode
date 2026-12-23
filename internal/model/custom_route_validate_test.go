package model

import (
	"strings"
	"testing"
)

func TestValidateCustomRouteRules(t *testing.T) {
	available := map[string]struct{}{"direct": {}, "block": {}, "warp": {}, "proxy": {}}
	tests := []struct {
		name    string
		rules   []CustomRouteRule
		kernel  string
		wantErr string
	}{
		{
			name: "valid route target",
			rules: []CustomRouteRule{{
				Match:  RouteMatch{DomainSuffixes: []string{"example.com"}, Ports: []string{"443"}, Networks: []string{"tcp"}},
				Action: RouteAction{Type: "route", Target: "warp"},
			}},
			kernel: "singbox",
		},
		{
			name:    "missing match",
			rules:   []CustomRouteRule{{Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: "custom_route_rules[0].match is required",
		},
		{
			name:    "unknown target",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "route", Target: "missing"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].action.target references unknown outbound "missing"`,
		},
		{
			name:    "route target required",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "route"}}},
			kernel:  "singbox",
			wantErr: "custom_route_rules[0].action.target is required when action.type is route",
		},
		{
			name:    "direct target forbidden",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "direct", Target: "warp"}}},
			kernel:  "singbox",
			wantErr: "custom_route_rules[0].action.target is only allowed when action.type is route",
		},
		{
			name:    "unsupported action",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "dns"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].action.type "dns" is not supported by kernel "singbox"`,
		},
		{
			name:    "invalid port range",
			rules:   []CustomRouteRule{{Match: RouteMatch{Ports: []string{"2000-1000"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.ports contains invalid port range "2000-1000"`,
		},
		{
			name:    "invalid ip cidr",
			rules:   []CustomRouteRule{{Match: RouteMatch{IPCIDRs: []string{"not-a-cidr"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.ip_cidrs contains invalid CIDR "not-a-cidr"`,
		},
		{
			name:    "invalid source cidr",
			rules:   []CustomRouteRule{{Match: RouteMatch{SourceCIDRs: []string{"999.1.1.1/24"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.source_cidrs contains invalid CIDR "999.1.1.1/24"`,
		},
		{
			name:    "invalid domain",
			rules:   []CustomRouteRule{{Match: RouteMatch{Domains: []string{"bad domain!"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.domains contains invalid domain "bad domain!"`,
		},
		{
			name:    "invalid domain suffix",
			rules:   []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"-bad-.com"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.domain_suffixes contains invalid domain "-bad-.com"`,
		},
		{
			name:    "invalid source port",
			rules:   []CustomRouteRule{{Match: RouteMatch{SourcePorts: []string{"70000"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.source_ports contains invalid port "70000"`,
		},
		{
			name:   "empty kernel skips matcher support",
			rules:  []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: "direct"}}},
			kernel: "",
		},
		{
			name:   "disabled rule skipped",
			rules:  []CustomRouteRule{{Disabled: true, Match: RouteMatch{Ports: []string{"not-a-port"}}, Action: RouteAction{Type: "dns"}}},
			kernel: "singbox",
		},
		{
			name:    "invalid network",
			rules:   []CustomRouteRule{{Match: RouteMatch{Networks: []string{"icmp"}}, Action: RouteAction{Type: "direct"}}},
			kernel:  "singbox",
			wantErr: `custom_route_rules[0].match.networks contains unsupported network "icmp"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomRouteRules(tc.rules, tc.kernel, available)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}

// F-N-23-02: with several unsupported matchers present, the reported
// matcher must be deterministic (sorted order) across repeated calls.
func TestEnsureRouteMatcherSupportedDeterministic(t *testing.T) {
	match := RouteMatch{
		Domains:  []string{"example.com"},
		IPCIDRs:  []string{"10.0.0.0/8"},
		Networks: []string{"tcp"},
	}
	support := map[string]struct{}{"ports": {}}
	first := ""
	for i := 0; i < 50; i++ {
		err := ensureRouteMatcherSupported(0, "singbox", support, match)
		if err == nil {
			t.Fatal("expected unsupported matcher error, got nil")
		}
		if first == "" {
			first = err.Error()
		} else if err.Error() != first {
			t.Fatalf("non-deterministic error: %q vs %q", err.Error(), first)
		}
	}
	if !strings.Contains(first, "match.domains") {
		t.Fatalf("expected alphabetically-first unsupported matcher (domains), got %q", first)
	}
}

// F-N-23-03: a caller-supplied tag set with mixed-case keys must still
// match a legal route target.
func TestValidateCustomRouteRulesMixedCaseAvailableTags(t *testing.T) {
	rules := []CustomRouteRule{{
		Match:  RouteMatch{DomainSuffixes: []string{"example.com"}},
		Action: RouteAction{Type: "route", Target: "WaRp"},
	}}
	if err := ValidateCustomRouteRules(rules, "singbox", map[string]struct{}{"WARP": {}}); err != nil {
		t.Fatalf("mixed-case available tags rejected legal target: %v", err)
	}
}
