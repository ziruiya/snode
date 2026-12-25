package singbox

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

// M is a shorthand for building JSON-like maps
type M = map[string]interface{}

func buildConfig(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert, log3Enabled bool) M {
	var outbounds []M
	tags := make(map[string]bool)

	// Panel-defined custom outbounds (structured, converted to sing-box native)
	for _, co := range nc.CustomOutbounds {
		// F-N-13-37: duplicate tags (within the panel list, within
		// the local static list, or across both) used to be appended
		// blindly; sing-box then rejected the WHOLE config and the
		// node could not start, with the cause invisible at this
		// layer. Now the later duplicate is skipped and logged at
		// error level; the first definition wins.
		key := strings.ToLower(co.Tag)
		if co.Tag != "" && tags[key] {
			nlog.Core().Error("duplicate outbound tag in panel custom outbounds, skipping duplicate", "tag", co.Tag)
			continue
		}
		outbounds = append(outbounds, outboundConfigToSingbox(co))
		tags[key] = true
	}

	// Static outbounds from local config file
	for _, co := range kcfg.CustomOutbound {
		tag, _ := co["tag"].(string)
		if tag != "" {
			key := strings.ToLower(tag)
			if tags[key] {
				nlog.Core().Error("duplicate outbound tag in local custom outbounds, skipping duplicate", "tag", tag)
				continue
			}
			tags[key] = true
		}
		outbounds = append(outbounds, M(co))
	}

	// Add default outbounds only if not already defined
	if !tags["direct"] {
		outbounds = append([]M{{"type": "direct", "tag": "direct"}}, outbounds...)
	}
	if !tags["block"] {
		outbounds = append(outbounds, M{"type": "block", "tag": "block"})
	}

	// F-N-13-20: a panel route with Action="dns" and no ActionValue
	// compiles to outbound "dns-out"; define that outbound so the
	// generated config does not reference a nonexistent outbound.
	if !tags["dns-out"] && panelRoutesNeedDNSOutbound(nc.Routes) {
		outbounds = append(outbounds, M{"type": "dns", "tag": "dns-out"})
	}

	cfg := M{
		"log": M{
			"level":     kcfg.LogLevel,
			"timestamp": true,
		},
		"outbounds": outbounds,
	}

	inbound := buildInbound(nc, users, tc)
	if inbound != nil {
		cfg["inbounds"] = []M{inbound}
	}

	// FIX2-N1: route sources stay separate — only the local static
	// routes (kcfg.CustomRoute) keep precedence over the private-range
	// blocks; everything panel-issued (nc.CustomRoutes raw and
	// nc.CustomRouteRules structured) is emitted after the blocks.
	cfg["route"] = buildRoutes(nc.Routes, nc.CustomRouteRules, kcfg.CustomRoute, nc.CustomRoutes)

	// Automatically enable rule_set caching (cache_file) when panel routes
	// reference geoip:/geosite: entries so that the downloaded .srs rule_set
	// files survive across process restarts.
	if kernel.NeedsGeoIP(nc.Routes) || kernel.NeedsGeoSite(nc.Routes) || kernel.NeedsGeoIPRules(nc.CustomRouteRules) || kernel.NeedsGeoSiteRules(nc.CustomRouteRules) {
		cfg["experimental"] = M{
			"cache_file": M{
				"enabled": true,
				"path":    filepath.Join(kcfg.ConfigDir, "cache.db"),
			},
		}
	}

	mergeCustomSingbox(cfg, kcfg)
	if log3Enabled {
		prependLog3RouteActions(cfg)
	}
	return cfg
}

func panelRoutesNeedDNSOutbound(routes []model.RouteRule) bool {
	for _, r := range routes {
		if r.Action == "dns" && r.ActionValue == "" {
			return true
		}
	}
	return false
}

func prependLog3RouteActions(cfg M) {
	route, ok := cfg["route"].(M)
	if !ok {
		return
	}
	switch rules := route["rules"].(type) {
	case []M:
		route["rules"] = append([]M{{"action": "sniff"}, {"action": "resolve"}}, rules...)
	case []interface{}:
		prepended := make([]interface{}, 0, len(rules)+2)
		prepended = append(prepended, M{"action": "sniff"}, M{"action": "resolve"})
		prepended = append(prepended, rules...)
		route["rules"] = prepended
	default:
		// F-N-13-36: an unexpected rules representation used to skip
		// the LOG-3 sniff/resolve prepend silently. Log it so the
		// missing LOG-3 actions are diagnosable.
		nlog.Core().Warn("prependLog3RouteActions: unexpected route rules type, LOG-3 actions not prepended", "type", fmt.Sprintf("%T", route["rules"]))
	}
}

// reservedOutboundSettingKeys lists the sing-box outbound keys that a
// panel-supplied Settings entry must never set. F-N-13-25 (rework):
// the original fix reserved only "type"/"tag", but the finding covers
// arbitrary structural injection (e.g. "detour", "domain_resolver"),
// so the reserved set now covers every structural / routing /
// identity field of a sing-box outbound, as enumerated from the
// vendored sing-box fork's option package:
//
//   - identity: "type", "tag" (option.Outbound)
//   - dialer/routing: every field of option.DialerOptions, including
//     the deprecated "domain_strategy" alias — these decide where and
//     how the outbound dials (chain detour, DNS resolution, bind
//     interface/address, routing mark, network namespace, network
//     strategy/fallback), i.e. the node's egress structure
//   - group membership: "outbounds", "default",
//     "interrupt_exist_connections" (option.Selector/URLTest) — these
//     would let one outbound redefine group routing
//   - destination override: "override_address", "override_port"
//     (option.DirectOutboundOptions)
//   - chain-proxy aliases: "proxy_tag"/"proxytag" — chaining is owned
//     by the structured OutboundConfig.ProxyTag field, which is
//     applied after this copy loop; model.ValidateCustomOutbounds
//     already reserves the same keys at panel validation time
//
// Protocol endpoint fields (server, server_port, uuid, password,
// method, version, tls, transport, multiplex, ...) are deliberately
// NOT reserved: they are the legitimate content of a panel outbound
// definition, and the in-repo fixtures rely on them (plus unknown
// forward-compatible keys such as "extra") passing through. Matching
// is case-insensitive so a differently-cased spelling cannot slip a
// structural key past the check.
var reservedOutboundSettingKeys = map[string]struct{}{
	"type": {}, "tag": {},
	"detour": {}, "bind_interface": {},
	"inet4_bind_address": {}, "inet6_bind_address": {},
	"bind_address_no_port": {}, "protect_path": {},
	"routing_mark": {}, "reuse_addr": {}, "netns": {},
	"connect_timeout": {}, "tcp_fast_open": {}, "tcp_multi_path": {},
	"disable_tcp_keep_alive": {}, "tcp_keep_alive": {},
	"tcp_keep_alive_interval": {}, "udp_fragment": {},
	"domain_resolver": {}, "domain_strategy": {},
	"network_strategy": {}, "network_type": {},
	"fallback_network_type": {}, "fallback_delay": {},
	"outbounds": {}, "default": {}, "interrupt_exist_connections": {},
	"override_address": {}, "override_port": {},
	"proxy_tag": {}, "proxytag": {},
}

// setOutboundSetting copies one panel-supplied Settings entry into a
// sing-box outbound map, refusing any reserved structural key (see
// reservedOutboundSettingKeys). Reserved keys are set only from the
// structured OutboundConfig fields / node-owned logic, never from
// panel Settings.
func setOutboundSetting(m M, key string, v any) {
	if _, reserved := reservedOutboundSettingKeys[strings.ToLower(key)]; reserved {
		nlog.Core().Warn("sing-box outbound settings key is reserved, ignoring", "key", key)
		return
	}
	m[key] = v
}

// outboundConfigToSingbox converts a structured OutboundConfig (from the panel)
// into a sing-box outbound object. sing-box uses a flat layout where all
// protocol-specific fields sit at the top level alongside "type" and "tag".
func outboundConfigToSingbox(oc model.OutboundConfig) M {
	m := M{
		"type": oc.Protocol,
		"tag":  oc.Tag,
	}

	// Transform common protocol keys to sing-box native format
	// WireGuard: secret_key -> private_key; peers: endpoint -> address+port
	if oc.Protocol == "wireguard" {
		if sk, ok := oc.Settings["secret_key"]; ok {
			m["private_key"] = sk
		}
		if peers, ok := oc.Settings["peers"].([]any); ok {
			var wgPeers []M
			for _, p := range peers {
				if peerMap, ok := p.(map[string]any); ok {
					newPeer := M{}
					for k, v := range peerMap {
						if k == "endpoint" {
							if ep, ok := v.(string); ok {
								host, portStr, err := net.SplitHostPort(ep)
								if err == nil {
									newPeer["address"] = host
									// F-N-13-26: a non-numeric port used
									// to be written as port=0 silently.
									if port, perr := strconv.Atoi(portStr); perr == nil {
										newPeer["port"] = port
									} else {
										nlog.Core().Warn("wireguard peer endpoint has non-numeric port, omitting port", "endpoint", ep)
									}
								} else {
									// F-N-13-26: endpoint without a port
									// used to become a portless peer
									// silently; keep the address but
									// surface the malformed endpoint.
									nlog.Core().Warn("wireguard peer endpoint has no port, using address only", "endpoint", ep)
									newPeer["address"] = ep
								}
							}
						} else {
							newPeer[k] = v
						}
					}
					wgPeers = append(wgPeers, newPeer)
				}
			}
			m["peers"] = wgPeers
		}

		// Copy any other top-level settings not handled above
		for k, v := range oc.Settings {
			if k != "secret_key" && k != "peers" {
				setOutboundSetting(m, k, v)
			}
		}
	} else {
		arrayKey := xrayOutboundArrayKey(oc.Protocol)
		if arrayKey == "" {
			for k, v := range oc.Settings {
				setOutboundSetting(m, k, v)
			}
		} else if first, ok := firstOutboundObject(oc.Settings[arrayKey]); ok {
			for k, v := range oc.Settings {
				if k != arrayKey {
					setOutboundSetting(m, k, v)
				}
			}
			translateXrayOutboundSettings(m, oc.Protocol, first)
		} else {
			for k, v := range oc.Settings {
				setOutboundSetting(m, k, v)
			}
		}
	}

	if oc.ProxyTag != "" {
		// F-N-13-27: "proxy_tag" is xray outbound vocabulary; the
		// sing-box equivalent is "detour". The old key was silently
		// ignored by sing-box, so chained proxying never took effect.
		m["detour"] = oc.ProxyTag
	}
	return m
}

func xrayOutboundArrayKey(protocol string) string {
	switch protocol {
	case "socks", "http", "trojan", "shadowsocks":
		return "servers"
	case "vmess", "vless":
		return "vnext"
	default:
		return ""
	}
}

func firstOutboundObject(value any) (map[string]any, bool) {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil, false
	}
	object, ok := items[0].(map[string]any)
	return object, ok
}

func translateXrayOutboundSettings(outbound M, protocol string, first map[string]any) {
	copyOutboundFields(outbound, first, map[string]string{
		"address": "server",
		"port":    "server_port",
	})

	switch protocol {
	case "socks", "http":
		copyOutboundFields(outbound, firstOutboundUser(first), map[string]string{
			"user": "username",
			"pass": "password",
		})
	case "vmess":
		user := firstOutboundUser(first)
		copyOutboundFields(outbound, user, map[string]string{
			"id":      "uuid",
			"alterId": "alter_id",
		})
		if security, ok := user["security"].(string); ok && security != "" {
			outbound["security"] = security
		}
	case "vless":
		user := firstOutboundUser(first)
		copyOutboundFields(outbound, user, map[string]string{
			"id": "uuid",
		})
		if flow, ok := user["flow"].(string); ok && flow != "" {
			outbound["flow"] = flow
		}
	case "trojan":
		copyOutboundFields(outbound, first, map[string]string{"password": "password"})
	case "shadowsocks":
		copyOutboundFields(outbound, first, map[string]string{
			"method":   "method",
			"password": "password",
		})
	}
}

func firstOutboundUser(first map[string]any) map[string]any {
	user, _ := firstOutboundObject(first["users"])
	return user
}

func copyOutboundFields(outbound M, source map[string]any, fields map[string]string) {
	for sourceKey, targetKey := range fields {
		if value, ok := source[sourceKey]; ok {
			if targetKey == "server_port" {
				if port, ok := value.(float64); ok {
					value = int(port)
				}
			}
			outbound[targetKey] = value
		}
	}
}

// buildRoutes assembles the sing-box route rules in evaluation order:
//
//  1. localCustom: raw routes from the LOCAL node config file only
//     (kcfg.CustomRoute). These are the operator's deliberate escape
//     hatch (e.g. allowing one specific loopback target through the
//     private block for local health checks) and are the only custom
//     routes that keep precedence over the private blocks below.
//  2. the private-range block rules (SSRF guard);
//  3. panelCustom: raw routes issued by the panel (nc.CustomRoutes),
//     followed by the structured panel rules (customRules) and the
//     panel route rules (panelRoutes), keeping their original
//     relative order. FIX2-N1: panel-issued rules used to be merged
//     with the local ones (mergeRouteList) and emitted before the
//     blocks, so the panel could shadow the SSRF guard exactly like
//     the structured rules did before FIX-N5; they now sit behind it.
func buildRoutes(panelRoutes []model.RouteRule, customRules []model.CustomRouteRule, localCustom []map[string]any, panelCustom []map[string]any) M {
	var rules []M

	for _, cr := range localCustom {
		rules = append(rules, M(cr))
	}

	// Standard blocks for private IPv4 and IPv6 ranges to prevent SSRF.
	// FIX-N5 (F-N-12-4): the blocks MUST precede the structured custom
	// rules. Structured rules used to be emitted before them, so a single
	// broad rule (e.g. network=tcp -> direct) shadowed the blocks and
	// routed private destinations direct, defeating the SSRF guard.
	rules = append(rules,
		M{
			"outbound": "block",
			"ip_cidr": []string{
				"10.0.0.0/8",
				"100.64.0.0/10",
				"127.0.0.0/8",
				"169.254.0.0/16",
				"172.16.0.0/12",
				"192.0.0.0/24",
				"192.168.0.0/16",
				"198.18.0.0/15",
				// F-N-13-24: 0.0.0.0/8 ("this network") can reach the
				// local host on some stacks; it was missing from the
				// SSRF block list.
				"0.0.0.0/8",
			},
		},
		M{
			"outbound": "block",
			"ip_cidr": []string{
				"fc00::/7",
				"fe80::/10",
				"::1/128",
				// F-N-13-24: ::/128 is the IPv6 unspecified address.
				"::/128",
			},
		},
	)

	// Panel-issued raw routes follow the private blocks (FIX2-N1):
	// they remain panel-managed overrides for non-private traffic,
	// but can no longer shadow the SSRF blocks above.
	for _, cr := range panelCustom {
		rules = append(rules, M(cr))
	}

	// Structured custom routes follow the private blocks: they remain
	// the highest-priority panel-managed overrides for non-private
	// traffic, but can no longer shadow the SSRF blocks above.
	for _, rule := range customRules {
		if rule.Disabled {
			continue
		}
		rules = append(rules, compileCustomRouteRule(rule)...)
	}

	for _, pr := range panelRoutes {
		rules = append(rules, compilePanelRouteRule(pr)...)
	}

	return M{
		"final": "direct",
		"rules": rules,
	}
}

func compilePanelRouteRule(pr model.RouteRule) []M {
	if len(pr.Match) == 0 {
		return nil
	}

	var domains, cidrs, geoips, geosites []string
	for _, item := range pr.Match {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		// F-N-13-18: geoip:/geosite: entries are geo database
		// lookups, not domains. Compile them into sing-box's native
		// geoip/geosite rule fields (prefix match is
		// case-insensitive, codes are normalised to lower case);
		// previously they fell into domain_suffix and could never
		// match.
		if code, ok := splitGeoPrefix(item, "geoip:"); ok {
			if code != "" {
				geoips = append(geoips, code)
			}
			continue
		}
		if code, ok := splitGeoPrefix(item, "geosite:"); ok {
			if code != "" {
				geosites = append(geosites, code)
			}
			continue
		}
		item = strings.TrimPrefix(item, "*.")
		if strings.Contains(item, "/") {
			// F-N-13-19: anything carrying "/" is meant as a CIDR;
			// validate it so one malformed panel entry cannot make
			// sing-box reject the entire generated config.
			if _, _, err := net.ParseCIDR(item); err != nil {
				nlog.Core().Warn("sing-box panel route: invalid CIDR entry skipped", "entry", item)
				continue
			}
			cidrs = append(cidrs, item)
			continue
		}
		domains = append(domains, item)
	}

	outbound := "block"
	switch pr.Action {
	case "direct":
		outbound = "direct"
	case "dns":
		if pr.ActionValue != "" {
			outbound = pr.ActionValue
		} else {
			outbound = "dns-out"
		}
	case "proxy":
		if pr.ActionValue != "" {
			outbound = pr.ActionValue
		} else {
			// F-N-13-21: a proxy action without a target used to fall
			// through to outbound="block", silently compiling the
			// panel's proxy intent into a block. Skip the rule and
			// log it instead.
			nlog.Core().Warn("panel route rule with proxy action has no target, skipping rule", "match", pr.Match)
			return nil
		}
	}

	var compiled []M
	if len(domains) > 0 {
		compiled = append(compiled, M{
			"domain_suffix": copyStrings(domains),
			"outbound":      outbound,
		})
	}
	if len(cidrs) > 0 {
		compiled = append(compiled, M{
			"ip_cidr":  copyStrings(cidrs),
			"outbound": outbound,
		})
	}
	if len(geoips) > 0 || len(geosites) > 0 {
		geoRule := M{"outbound": outbound}
		if len(geoips) > 0 {
			geoRule["geoip"] = copyStrings(geoips)
		}
		if len(geosites) > 0 {
			geoRule["geosite"] = copyStrings(geosites)
		}
		compiled = append(compiled, geoRule)
	}
	return compiled
}

// splitGeoPrefix reports whether item carries the given geo prefix
// (case-insensitive) and returns the normalised (lower-cased) code.
func splitGeoPrefix(item, prefix string) (string, bool) {
	if len(item) >= len(prefix) && strings.EqualFold(item[:len(prefix)], prefix) {
		return strings.ToLower(strings.TrimSpace(item[len(prefix):])), true
	}
	return "", false
}

// compileCustomRouteRule compiles ONE structured custom rule into ONE
// sing-box route rule carrying every match dimension. FIX-N5 (F-N-12-4):
// the dimensions used to be split into separate rules, which turned the
// rule's AND semantics into OR -- a rule that only intended, say,
// domain+tcp+port matching also matched on network=tcp alone, sending
// ALL TCP traffic to the rule's outbound. Fields within a single
// sing-box route rule are conjunctive, so combining them restores AND.
func compileCustomRouteRule(rule model.CustomRouteRule) []M {
	if rule.Disabled {
		return nil
	}

	outbound := singboxOutboundForAction(rule.Action)
	entry := M{"outbound": outbound}

	// F-N-13-22: structured match fields carry geoip:/geosite:
	// entries (see custom_route_compile.go). Compile them into
	// sing-box's native geo fields instead of emitting the raw
	// prefixed strings as domain/ip_cidr values, where they could
	// never match (domain) or were outright invalid (ip_cidr).
	// Remaining CIDRs are validated (F-N-13-19 applies here too).
	var geoips, geosites, sourceGeoIPs []string
	domains := partitionGeoEntries(rule.Match.Domains, &geosites)
	if len(domains) > 0 {
		entry["domain"] = domains
	}
	suffixes := partitionGeoEntries(rule.Match.DomainSuffixes, &geosites)
	if len(suffixes) > 0 {
		entry["domain_suffix"] = suffixes
	}
	cidrs := partitionGeoCIDRs(rule.Match.IPCIDRs, &geoips)
	if len(cidrs) > 0 {
		entry["ip_cidr"] = cidrs
	}
	if len(geoips) > 0 {
		entry["geoip"] = geoips
	}
	if len(geosites) > 0 {
		entry["geosite"] = geosites
	}
	if len(rule.Match.Ports) > 0 {
		ports, portRanges := splitPorts(rule.Match.Ports)
		if len(ports) > 0 {
			entry["port"] = ports
		}
		if len(portRanges) > 0 {
			entry["port_range"] = portRanges
		}
	}
	if len(rule.Match.Networks) > 0 {
		entry["network"] = copyStrings(rule.Match.Networks)
	}
	if len(rule.Match.SourceCIDRs) > 0 {
		sourceCIDRs := partitionGeoCIDRs(rule.Match.SourceCIDRs, &sourceGeoIPs)
		if len(sourceCIDRs) > 0 {
			entry["source_ip_cidr"] = sourceCIDRs
		}
		if len(sourceGeoIPs) > 0 {
			entry["source_geoip"] = sourceGeoIPs
		}
	}
	if len(rule.Match.SourcePorts) > 0 {
		ports, portRanges := splitPorts(rule.Match.SourcePorts)
		if len(ports) > 0 {
			entry["source_port"] = ports
		}
		if len(portRanges) > 0 {
			entry["source_port_range"] = portRanges
		}
	}
	if len(entry) == 1 {
		// No effective match condition: an outbound-only rule would match
		// every flow, which the source rule never expressed.
		return nil
	}
	return []M{entry}
}

func singboxOutboundForAction(action model.RouteAction) string {
	switch action.Type {
	case "direct":
		return "direct"
	case "route":
		if action.Target != "" {
			return action.Target
		}
		return "block"
	default:
		return "block"
	}
}

// partitionGeoEntries splits geosite:-prefixed entries out of a
// domain list, appending their codes to geosites, and returns the
// remaining plain entries.
func partitionGeoEntries(values []string, geosites *[]string) []string {
	var plain []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if code, ok := splitGeoPrefix(v, "geosite:"); ok {
			if code != "" {
				*geosites = append(*geosites, code)
			}
			continue
		}
		plain = append(plain, v)
	}
	return plain
}

// partitionGeoCIDRs splits geoip:-prefixed entries out of a CIDR
// list, appending their codes to geoips, validates the remaining
// entries as CIDRs (invalid ones are logged and dropped), and
// returns the valid plain CIDRs.
func partitionGeoCIDRs(values []string, geoips *[]string) []string {
	var plain []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if code, ok := splitGeoPrefix(v, "geoip:"); ok {
			if code != "" {
				*geoips = append(*geoips, code)
			}
			continue
		}
		if _, _, err := net.ParseCIDR(v); err != nil {
			nlog.Core().Warn("sing-box custom route: invalid CIDR entry skipped", "entry", v)
			continue
		}
		plain = append(plain, v)
	}
	return plain
}

// splitPorts parses port and port-range strings. F-N-13-23: entries
// that fail to parse or fall outside 1-65535 are logged and dropped
// instead of being silently discarded or passed through to make
// sing-box reject the whole config.
func splitPorts(values []string) ([]int, []string) {
	var ports []int
	var ranges []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if strings.ContainsAny(value, ":-") {
			parts := strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '-' })
			if len(parts) != 2 {
				nlog.Core().Warn("sing-box route: invalid port range skipped", "entry", value)
				continue
			}
			lo, errLo := strconv.Atoi(parts[0])
			hi, errHi := strconv.Atoi(parts[1])
			if errLo != nil || errHi != nil || lo < 1 || hi > 65535 || lo > hi {
				nlog.Core().Warn("sing-box route: invalid port range skipped", "entry", value)
				continue
			}
			ranges = append(ranges, fmt.Sprintf("%d:%d", lo, hi))
			continue
		}
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			nlog.Core().Warn("sing-box route: invalid port skipped", "entry", value)
			continue
		}
		ports = append(ports, port)
	}
	return ports, ranges
}

func copyStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func mergeCustomSingbox(cfg M, kcfg config.KernelConfig) {
	custom, err := kernel.LoadCustomConfig(kcfg.CustomConfig)
	if err != nil {
		nlog.Core().Error("failed to load custom sing-box config", "error", err)
		return
	}
	if custom == nil {
		return
	}

	// dns — custom replaces
	if v, ok := custom["dns"]; ok {
		cfg["dns"] = v
	}

	// experimental — custom merges key-wise (F-N-13-28): a wholesale
	// replace used to silently drop the cache_file block buildConfig
	// had just auto-enabled for geo rule_set caching whenever the
	// custom file carried any experimental section. Custom keys win
	// per key; generated keys the custom file does not mention (notably
	// cache_file) survive.
	if v, ok := custom["experimental"]; ok {
		if customExp, ok := v.(map[string]any); ok {
			if existing, ok := cfg["experimental"].(M); ok {
				for k, val := range customExp {
					existing[k] = val
				}
				cfg["experimental"] = existing
			} else {
				cfg["experimental"] = v
			}
		} else {
			cfg["experimental"] = v
		}
	}

	// outbounds — append custom entries
	if v, ok := custom["outbounds"]; ok {
		if existing, ok := cfg["outbounds"].([]M); ok {
			cfg["outbounds"] = kernel.MergeAppendList(existing, v)
		}
	}

	// endpoints (sing-box 1.11+ wireguard etc.) — append
	if v, ok := custom["endpoints"]; ok {
		if existing, ok := cfg["endpoints"].([]M); ok {
			cfg["endpoints"] = kernel.MergeAppendList(existing, v)
		} else {
			if items := kernel.MergeAppendList(nil, v); len(items) > 0 {
				cfg["endpoints"] = items
			}
		}
	}

	// route — merge sub-fields
	if customRoute, ok := custom["route"]; ok {
		if customRouteMap, ok := customRoute.(map[string]any); ok {
			mergeCustomSingboxRoute(cfg, customRouteMap)
		}
	}
}

func mergeCustomSingboxRoute(cfg M, customRoute map[string]any) {
	route, ok := cfg["route"].(M)
	if !ok {
		route = M{}
		cfg["route"] = route
	}

	// rules — custom rules prepended (so they match before panel rules)
	//
	// FROZEN (F-N-13-29, trust boundary — do not "fix" unilaterally):
	// the custom sing-box config file is LOCAL OPERATOR input (same
	// trust class as kcfg.CustomRoute, whose precedence over the
	// private-range blocks is the deliberate operator escape hatch of
	// FIX2-N1). Rules from this file therefore MAY precede the SSRF
	// private blocks and MAY override route.final: the operator who
	// can write this file already controls the node. Panel-issued
	// routes are a different trust class and remain behind the blocks
	// (see buildRoutes). Narrowing this precedence is a policy change
	// for the operator contract, not a local code fix.
	if v, ok := customRoute["rules"]; ok {
		if existing, ok := route["rules"].([]M); ok {
			route["rules"] = kernel.MergePrependList(existing, v)
		}
	}

	// rule_set — custom rule_sets appended
	if v, ok := customRoute["rule_set"]; ok {
		if existing, ok := route["rule_set"].([]M); ok {
			route["rule_set"] = kernel.MergeAppendList(existing, v)
		} else {
			route["rule_set"] = kernel.MergeAppendList(nil, v)
		}
	}

	// final, auto_detect_interface, default_interface, etc. — custom overrides
	for k, v := range customRoute {
		if k == "rules" || k == "rule_set" {
			continue
		}
		route[k] = v
	}
}

// These inbounds use auth.NewAuthenticator, which returns nil for zero users.
func omitEmptyAuthInbound(nc *model.NodeSpec, users []model.UserSpec) bool {
	if nc == nil || len(users) != 0 {
		return false
	}
	switch nc.Protocol {
	case "socks", "http", "naive":
		return true
	default:
		return false
	}
}

func buildInbound(nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if omitEmptyAuthInbound(nc, users) {
		return nil
	}
	base := M{
		"tag":         nc.Protocol + "-in",
		"listen":      "::",
		"listen_port": nc.ServerPort,
		"reuse_addr":  true, // allow a replacement instance to bind before the old one drains
	}

	switch nc.Protocol {
	case "shadowsocks":
		return buildShadowsocks(base, nc, users)
	case "vmess":
		return buildVMess(base, nc, users, tc)
	case "vless":
		return buildVLESS(base, nc, users, tc)
	case "trojan":
		return buildTrojan(base, nc, users, tc)
	case "hysteria":
		return buildHysteria(base, nc, users, tc)
	case "tuic":
		return buildTUIC(base, nc, users, tc)
	case "anytls":
		return buildAnyTLS(base, nc, users, tc)
	case "naive":
		return buildNaive(base, nc, users, tc)
	case "socks":
		return buildSocks(base, users)
	case "http":
		return buildHTTP(base, nc, users, tc)
	case "mieru":
		return buildMieru(base, nc, users)
	default:
		return nil
	}
}

func buildMieru(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	base["type"] = "mieru"
	if nc.Transport != "" {
		base["transport"] = nc.Transport
	}
	if nc.TrafficPattern != "" {
		base["traffic_pattern"] = nc.TrafficPattern
	}

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":     u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList
	return base
}

type ss2022Config struct {
	method string
	size   int
}

var ss2022Methods = map[string]ss2022Config{
	"2022-blake3-aes-128-gcm":       {"2022-blake3-aes-128-gcm", 16},
	"2022-blake3-aes-256-gcm":       {"2022-blake3-aes-256-gcm", 32},
	"2022-blake3-chacha20-poly1305": {"2022-blake3-chacha20-poly1305", 32},
}

func buildShadowsocks(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	base["type"] = "shadowsocks"
	base["method"] = nc.Cipher

	ss2022, isSS2022 := ss2022Methods[nc.Cipher]
	if isSS2022 {
		base["password"] = nc.ServerKey
	}

	userList := make([]M, len(users))
	var rawBuf []byte
	if isSS2022 {
		rawBuf = make([]byte, ss2022.size)
	}

	for i := range users {
		u := &users[i]
		user := M{
			"name":     u.UUID,
			"password": u.UUID,
		}

		if isSS2022 {
			// F-N-13-30: the per-user key must not be derivable
			// from the UUID alone (the UUID doubles as the user
			// name and as the password of other protocols, and
			// raw truncation made UUIDs differing only after the
			// buffer length collide). Derive it as
			// SHA-256(server_key || ":" || UUID) truncated to the
			// method key size: the server key is node secret
			// material the panel also holds, so the panel can
			// derive the same per-user passwords for client
			// configs, while a UUID by itself no longer suffices.
			// Dual-side deployment gate (F-N-16-25, wave7-t2c
			// 4076f6c): the panel MUST derive client passwords
			// with the identical formula (panel
			// Server::generateServerPassword); this derivation
			// must never be deployed without the panel side
			// shipping the same formula in the same window.
			for j := range rawBuf {
				rawBuf[j] = 0
			}
			sum := sha256.Sum256([]byte(nc.ServerKey + ":" + u.UUID))
			copy(rawBuf, sum[:])
			user["password"] = base64.StdEncoding.EncodeToString(rawBuf)
		}
		userList[i] = user
	}
	base["users"] = userList

	if nc.Plugin != "" {
		nlog.Core().Warn("sing-box shadowsocks inbound does not support plugin, ignoring", "plugin", nc.Plugin)
	}

	return base
}

func buildVMess(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "vmess"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":    u.UUID,
			"uuid":    u.UUID,
			"alterId": 0,
		})
	}
	base["users"] = userList

	applyTransport(base, nc)
	applyProxyProtocol(base, nc)
	applyMultiplex(base, nc)

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}

	return base
}

func buildVLESS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if nc.Decryption != "" && nc.Decryption != "none" {
		// F-N-13-31: this used to log a warning and then serve the
		// inbound WITHOUT the encryption the panel asked for — a
		// silent security downgrade. Fail closed instead: refuse to
		// build the inbound (buildInbound/buildConfig then emit no
		// inbound, a loud, visible failure) rather than run plaintext
		// under an encrypted configuration's name.
		nlog.Core().Error("sing-box does not support VLESS encryption (decryption); refusing to build inbound unencrypted, use xray kernel for this feature", "decryption", nc.Decryption)
		return nil
	}

	base["type"] = "vless"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		user := M{
			"name": u.UUID,
			"uuid": u.UUID,
		}
		if nc.Flow != "" {
			user["flow"] = nc.Flow
		}
		userList = append(userList, user)
	}
	base["users"] = userList

	applyTransport(base, nc)
	applyProxyProtocol(base, nc)
	applyMultiplex(base, nc)

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	} else if nc.TLS == 2 {
		if reality := buildRealityConfig(nc); reality != nil {
			base["tls"] = reality
		}
	}

	return base
}

func buildTrojan(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "trojan"

	userList := make([]M, len(users))
	for i := range users {
		u := &users[i]
		userList[i] = M{
			"name":     u.UUID,
			"password": u.UUID,
		}
	}
	base["users"] = userList

	applyTransport(base, nc)
	applyProxyProtocol(base, nc)
	applyMultiplex(base, nc)

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	} else if nc.TLS == 2 {
		if reality := buildRealityConfig(nc); reality != nil {
			base["tls"] = reality
		}
	}

	// If still no TLS/Reality but cert paths exist, enable TLS (panel may omit tls=1).
	if _, ok := base["tls"]; !ok {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}

	if base["tls"] == nil {
		nlog.Core().Warn("trojan inbound has no TLS (no certificate paths and no Reality); sing-box may refuse to start until cert_mode provides cert/key or Reality is configured")
	}

	return base
}

func buildHysteria(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if nc.Version == 2 {
		base["type"] = "hysteria2"

		userList := make([]M, 0, len(users))
		for _, u := range users {
			userList = append(userList, M{
				"name":     u.UUID,
				"password": u.UUID,
			})
		}
		base["users"] = userList

		if nc.Obfs != "" {
			base["obfs"] = M{
				"type":     nc.Obfs,
				"password": nc.ObfsPassword,
			}
		}
	} else {
		base["type"] = "hysteria"

		userList := make([]M, 0, len(users))
		for _, u := range users {
			userList = append(userList, M{
				"name":     u.UUID,
				"auth_str": u.UUID,
			})
		}
		base["users"] = userList
		base["up_mbps"] = nc.UpMbps
		base["down_mbps"] = nc.DownMbps

		if nc.Obfs != "" {
			base["obfs"] = nc.Obfs
		}
	}

	tls := buildTLSConfig(nc, tc)
	if tls == nil {
		nlog.Core().Warn("hysteria requires TLS certificate files on disk; configure cert_mode (self, file, http, dns, or content). Sing-box will not start this inbound without tls.")
		return base
	}
	// Hysteria/Hysteria2 uses QUIC and requires ALPN; default to h3 if not set.
	if _, ok := tls["alpn"]; !ok {
		tls["alpn"] = []string{"h3"}
	}
	base["tls"] = tls
	return base
}

func buildTUIC(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "tuic"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":     u.UUID,
			"uuid":     u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList

	if nc.CongestionControl != "" {
		base["congestion_control"] = nc.CongestionControl
	}

	tls := buildTLSConfig(nc, tc)
	if tls == nil {
		nlog.Core().Warn("tuic requires TLS certificate files on disk; configure cert_mode (self, file, http, dns, or content). Sing-box will not start this inbound without tls.")
		return base
	}
	// TUIC requires ALPN for QUIC negotiation; default to h3 if not set by panel.
	if _, ok := tls["alpn"]; !ok {
		tls["alpn"] = []string{"h3"}
	}
	base["tls"] = tls
	return base
}

func buildAnyTLS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "anytls"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":     u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList

	if nc.PaddingScheme != "" {
		base["padding_scheme"] = nc.PaddingScheme
	}

	if tls := buildTLSConfig(nc, tc); tls != nil {
		base["tls"] = tls
	} else {
		nlog.Core().Warn("anytls requires TLS certificate files on disk; configure cert_mode (self, file, http, dns, or content). Sing-box will not start this inbound without tls.")
	}
	return base
}

func buildNaive(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "naive"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"username": strconv.Itoa(u.ID),
			"password": u.UUID,
		})
	}
	base["users"] = userList

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}
	return base
}

func buildSocks(base M, users []model.UserSpec) M {
	base["type"] = "socks"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"username": u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList
	return base
}

func buildHTTP(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "http"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"username": u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList

	applyProxyProtocol(base, nc)
	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}
	return base
}

func applyTransport(base M, nc *model.NodeSpec) {
	if nc.Network == "" || nc.Network == "tcp" {
		return
	}

	transport := M{"type": nc.Network}

	if nc.NetworkSettings != nil {
		switch nc.Network {
		case "ws":
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["headers"]; ok {
				transport["headers"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				if transport["headers"] == nil {
					transport["headers"] = M{"Host": v}
				}
			}
			if v, ok := nc.NetworkSettings["max_early_data"]; ok {
				transport["max_early_data"] = v
			}
			if v, ok := nc.NetworkSettings["early_data_header_name"]; ok {
				transport["early_data_header_name"] = v
			}
		case "grpc":
			if v, ok := nc.NetworkSettings["serviceName"]; ok {
				transport["service_name"] = v
			} else if v, ok := nc.NetworkSettings["service_name"]; ok {
				transport["service_name"] = v
			}
		case "httpupgrade":
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				transport["host"] = v
			}
		case "h2", "http":
			transport["type"] = "http"
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				transport["host"] = v
			}
		}
	}

	base["transport"] = transport
}

// buildTLSConfig returns sing-box inbound TLS options when certificate material
// is available. Returns nil if no TLS material is provided.
func buildTLSConfig(nc *model.NodeSpec, tc kernel.TLSCert) M {
	if !tc.HasCert() {
		return nil
	}

	t := M{"enabled": true}

	serverName := nc.ServerName
	if serverName == "" && nc.Host != "" {
		serverName = nc.Host
	}
	if serverName != "" {
		t["server_name"] = serverName
	}

	if nc.TLSSettings != nil {
		if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
			t["server_name"] = sn
		}
		if alpn, ok := nc.TLSSettings["alpn"]; ok {
			t["alpn"] = alpn
		}
		// ECH server-side: only key/key_path needed for inbound
		if ech := extractECHInbound(nc.TLSSettings); ech != nil {
			t["ech"] = ech
		}
	}

	t["certificate"] = []string{string(tc.CertPEM)}
	t["key"] = []string{string(tc.KeyPEM)}

	return t
}

func buildRealityConfig(nc *model.NodeSpec) M {
	if nc.TLSSettings == nil {
		// F-N-13-33: TLS=2 (Reality) without TLS settings used to
		// produce a bare {enabled:true} TLS object — neither Reality
		// material nor certificates — and hand the broken config to
		// sing-box. Return nil (callers omit the tls block) and log
		// the misconfiguration at its source.
		nlog.Core().Error("reality TLS requested but node has no TLS settings, omitting tls config")
		return nil
	}
	tls := M{"enabled": true}

	reality := M{"enabled": true}
	var settings struct {
		PrivateKey string `mapstructure:"private_key"`
		ShortID    any    `mapstructure:"short_id"`
		Dest       string `mapstructure:"dest"`
		ServerName string `mapstructure:"server_name"`
		ServerPort int    `mapstructure:"server_port"`
	}

	decoderConfig := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           &settings,
		WeaklyTypedInput: true,
	}
	// F-N-13-32: decoder errors must not be swallowed — a malformed
	// TLSSettings used to yield a silently truncated Reality config.
	// On error, log it and return the bare TLS object without a
	// Reality section so the failure is visible instead of surfacing
	// later as an unexplained sing-box start failure.
	decoder, err := mapstructure.NewDecoder(decoderConfig)
	if err != nil {
		nlog.Core().Error("sing-box reality: failed to create TLS settings decoder", "error", err)
		return tls
	}
	if err := decoder.Decode(nc.TLSSettings); err != nil {
		nlog.Core().Error("sing-box reality: failed to decode TLS settings", "error", err)
		return tls
	}

	if settings.PrivateKey != "" {
		reality["private_key"] = settings.PrivateKey
	}

	switch v := settings.ShortID.(type) {
	case string:
		reality["short_id"] = []string{v}
	case []any:
		ids := make([]string, 0, len(v))
		for _, item := range v {
			ids = append(ids, fmt.Sprintf("%v", item))
		}
		reality["short_id"] = ids
	case []string:
		reality["short_id"] = v
	}

	dest := settings.Dest
	if dest == "" {
		dest = settings.ServerName
	}

	if dest != "" {
		handshake := M{"server": dest, "server_port": 443}
		if parts := strings.SplitN(dest, ":", 2); len(parts) == 2 {
			handshake["server"] = parts[0]
			if p, err := strconv.Atoi(parts[1]); err == nil {
				handshake["server_port"] = p
			}
		} else if settings.ServerPort > 0 {
			handshake["server_port"] = settings.ServerPort
		}
		reality["handshake"] = handshake
	}

	if settings.ServerName != "" {
		tls["server_name"] = settings.ServerName
	}

	tls["reality"] = reality
	return tls
}

func applyMultiplex(base M, nc *model.NodeSpec) {
	if nc.Multiplex == nil || !nc.Multiplex.Enabled {
		return
	}

	mux := M{
		"enabled": true,
	}
	if nc.Multiplex.Padding {
		mux["padding"] = true
	}

	if nc.Multiplex.Brutal != nil && nc.Multiplex.Brutal.Enabled {
		brutal := M{
			"enabled": true,
		}
		if nc.Multiplex.Brutal.UpMbps > 0 {
			brutal["up_mbps"] = nc.Multiplex.Brutal.UpMbps
		}
		if nc.Multiplex.Brutal.DownMbps > 0 {
			brutal["down_mbps"] = nc.Multiplex.Brutal.DownMbps
		}
		mux["brutal"] = brutal
	}

	base["multiplex"] = mux
}

// applyProxyProtocol enables PROXY protocol acceptance on the
// inbound when the panel/node config asks for it (F-N-13-34: this
// used to be a commented-out no-op, so the panel setting was
// silently ignored and deployments behind a PROXY-protocol front
// saw the front's address instead of the real client address).
func applyProxyProtocol(base M, nc *model.NodeSpec) {
	if nc.GetProxyProtocol() {
		base["proxy_protocol"] = true
	}
}

// hasTraversalSegment reports whether p contains a ".." path segment.
func hasTraversalSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

// extractECHInbound extracts ECH config for sing-box server (inbound).
// sing-box InboundECHOptions needs: enabled, key (PEM array), key_path.
func extractECHInbound(tlsSettings map[string]interface{}) M {
	echRaw, ok := tlsSettings["ech"]
	if !ok {
		return nil
	}
	echMap, ok := echRaw.(map[string]interface{})
	if !ok {
		return nil
	}
	enabled, _ := echMap["enabled"].(bool)
	if !enabled {
		return nil
	}
	ech := M{"enabled": true}
	hasSource := false
	if key, _ := echMap["key"].(string); key != "" {
		ech["key"] = []string{key} // sing-box expects PEM as-is
		hasSource = true
	}
	if keyPath, _ := echMap["key_path"].(string); keyPath != "" {
		// F-N-13-35: key_path is panel-supplied but read by sing-box
		// from the NODE's filesystem. Reject path traversal (".."
		// segments) so the panel cannot steer the read outside an
		// intended location by walking the tree; a plain absolute or
		// relative path without traversal is the operator's ECH key
		// location. (Residual, logged for the record: an absolute
		// path without ".." is still panel-chosen; confining it to a
		// base directory needs the kernel config dir plumbed into
		// this builder — cross-cutting change, not done here.)
		if hasTraversalSegment(keyPath) {
			nlog.Core().Warn("ECH key_path contains path traversal, ignoring key_path", "key_path", keyPath)
		} else {
			ech["key_path"] = keyPath
			hasSource = true
		}
	}
	if !hasSource {
		nlog.Core().Warn("ECH enabled but no key or key_path provided")
	}
	return ech // let sing-box report a clear error if key is missing
}
