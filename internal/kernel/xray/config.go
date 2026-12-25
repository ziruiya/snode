package xray

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

// M is a shorthand for building JSON-like maps
type M = map[string]interface{}

func buildConfig(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	var outbounds []M
	tags := make(map[string]bool)

	// Panel-defined custom outbounds (structured, converted to Xray native)
	for _, co := range nc.CustomOutbounds {
		outbounds = append(outbounds, outboundConfigToXray(co))
		tags[strings.ToLower(co.Tag)] = true
	}

	// Static outbounds from local config file
	for _, co := range kcfg.CustomOutbound {
		tag, _ := co["tag"].(string)
		if tag != "" {
			tags[strings.ToLower(tag)] = true
		}
		outbounds = append(outbounds, M(co))
	}

	// F-N-14-19: the private-network routing rule points at a
	// blackhole outbound. If a custom outbound claimed the tag
	// "block" with anything other than blackhole, pointing the rule
	// at "block" would forward private traffic instead of blocking
	// it. Keep the custom outbound untouched and give the guard
	// blackhole its own tag, which the routing rule then uses.
	blockTag := "block"
	for _, ob := range outbounds {
		tag, _ := ob["tag"].(string)
		proto, _ := ob["protocol"].(string)
		if strings.EqualFold(tag, "block") && !strings.EqualFold(proto, "blackhole") {
			nlog.Core().Warn("xray: custom outbound tag 'block' is not blackhole; private-network guard uses tag 'block-guard'", "protocol", proto)
			blockTag = "block-guard"
			delete(tags, "block")
		}
	}

	// Add default outbounds only if not already defined (Issue #1: Panel priority)
	if !tags["direct"] {
		outbounds = append([]M{{"protocol": "freedom", "tag": "direct"}}, outbounds...)
	}
	if !tags["block"] {
		// block is often added after direct but before others for safety
		outbounds = append(outbounds, M{"protocol": "blackhole", "tag": blockTag})
	}

	cfg := M{
		"log": M{
			"loglevel": xrayLogLevel(kcfg.LogLevel),
			"error":    "",
			"access":   "",
		},
		"stats": M{},
		"policy": M{
			"levels": M{
				"0": M{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": M{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"outbounds": outbounds,
	}

	inbound := buildInbound(nc, users, tc)
	if inbound != nil {
		cfg["inbounds"] = []M{inbound}
	} else {
		nlog.Core().Warn("xray: unsupported protocol, no inbound configured — node will not accept connections",
			"protocol", nc.Protocol,
			"supported", "vmess, vless, trojan, shadowsocks, hysteria, socks, http")
	}

	// FIX2-N1: route sources stay separate — only the local static
	// routes (kcfg.CustomRoute) keep precedence over the private-range
	// block; everything panel-issued (nc.CustomRoutes raw and
	// nc.CustomRouteRules structured) is emitted after the block.
	cfg["routing"] = buildRoutingWithBlockTag(nc.Routes, nc.CustomRouteRules, kcfg.CustomRoute, nc.CustomRoutes, blockTag)

	mergeCustomXray(cfg, kcfg)
	return cfg
}

// outboundConfigToXray converts a structured OutboundConfig (from the panel)
// into an Xray outbound object. Xray uses a nested layout where protocol-
// specific fields go inside a "settings" key, and chain proxying uses "proxySettings".
func outboundConfigToXray(oc model.OutboundConfig) M {
	m := M{
		"protocol": oc.Protocol,
		"tag":      oc.Tag,
	}
	if len(oc.Settings) > 0 {
		m["settings"] = oc.Settings
	}
	if oc.ProxyTag != "" {
		m["proxySettings"] = M{"tag": oc.ProxyTag}
	}
	return m
}

// mergeCustomXray deep-merges a custom Xray config file into the generated config.
// Merge strategy:
//   - dns: custom replaces auto-generated
//   - outbounds: custom entries appended
//   - routing.rules: custom rules prepended (matched first)
//   - policy: NOT merged — it is in the protected set below and a custom
//     policy is silently skipped (F-N-16-31: this comment previously
//     claimed policy deep-merges, which was never true)
//   - api and other unprotected top-level keys: custom overrides
//   - inbounds: NOT merged (panel-managed, authoritative)
func mergeCustomXray(cfg M, kcfg config.KernelConfig) {
	custom, err := kernel.LoadCustomConfig(kcfg.CustomConfig)
	if err != nil {
		nlog.Core().Error("failed to load custom xray config", "error", err)
		return
	}
	if custom == nil {
		return
	}

	// dns — custom replaces the auto-generated section
	if v, ok := custom["dns"]; ok {
		cfg["dns"] = v
	}

	// outbounds — append custom entries
	if v, ok := custom["outbounds"]; ok {
		if existing, ok := cfg["outbounds"].([]M); ok {
			cfg["outbounds"] = kernel.MergeAppendList(existing, v)
		}
	}

	// routing — merge sub-fields
	if customRouting, ok := custom["routing"]; ok {
		if customRoutingMap, ok := customRouting.(map[string]any); ok {
			mergeCustomXrayRouting(cfg, customRoutingMap)
		}
	}

	// other top-level keys (policy, api, transport, etc.) — custom overrides,
	// but we protect auto-generated inbounds, stats, log, routing, outbounds
	protected := map[string]bool{
		"inbounds": true, "outbounds": true, "routing": true,
		"dns": true, "log": true, "stats": true, "policy": true,
	}
	for k, v := range custom {
		if !protected[k] {
			cfg[k] = v
		}
	}
}

func mergeCustomXrayRouting(cfg M, customRouting map[string]any) {
	routing, ok := cfg["routing"].(M)
	if !ok {
		routing = M{}
		cfg["routing"] = routing
	}

	// rules — custom rules prepended (so they match before panel rules)
	//
	// FROZEN (F-N-16-28): prepending also puts local custom rules ahead
	// of the generated private-range SSRF block. That precedence is the
	// documented local-operator escape hatch — buildRoutingWithBlockTag
	// likewise keeps ONLY local file routes ahead of the block, on the
	// basis that the local config file is operator-trusted. Moving the
	// block ahead of local rules is a routing-precedence contract
	// change affecting every deployed node and must be decided with
	// the panel/deployment side, not in a single-file fix batch.
	if v, ok := customRouting["rules"]; ok {
		if existing, ok := routing["rules"].([]M); ok {
			routing["rules"] = kernel.MergePrependList(existing, v)
		}
	}

	// domainStrategy, balancers, etc. — custom overrides
	for k, v := range customRouting {
		if k == "rules" {
			continue
		}
		routing[k] = v
	}
}

func xrayLogLevel(singboxLevel string) string {
	switch singboxLevel {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "warn":
		return "warning"
	case "error":
		return "error"
	case "fatal", "panic":
		return "error"
	default:
		return "warning"
	}
}

func buildInbound(nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	listenAddr := "::"
	if nc.ListenIP != "" {
		listenAddr = nc.ListenIP
	}
	base := M{
		"tag":      nc.Protocol + "-in",
		"listen":   listenAddr,
		"port":     nc.ServerPort,
		"protocol": nc.Protocol,
		"streamSettings": M{
			"sockopt": M{
				"reusePort": true,
			},
		},
	}

	switch nc.Protocol {
	case "vmess":
		return buildVMess(base, nc, users, tc)
	case "vless":
		return buildVLESS(base, nc, users, tc)
	case "trojan":
		return buildTrojan(base, nc, users, tc)
	case "shadowsocks":
		return buildShadowsocks(base, nc, users)
	case "socks":
		return buildSocks(base, users)
	case "http":
		return buildHTTP(base, nc, users, tc)
	case "hysteria":
		return buildHysteria(base, nc, users, tc)
	default:
		return nil
	}
}

// userEmail returns the stats-tracking email for a user.
// Format: "user@<id>" so we can parse back the user ID from stats counters.
func userEmail(userID int) string {
	return fmt.Sprintf("user@%d", userID)
}

func buildVMess(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"id":      u.UUID,
			"alterId": 0,
			"email":   userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildVLESS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		client := M{
			"id":    u.UUID,
			"email": userEmail(u.ID),
		}
		if nc.Flow != "" {
			client["flow"] = nc.Flow
		}
		clients = append(clients, client)
	}
	decryption := "none"
	if nc.Decryption != "" {
		decryption = nc.Decryption
	}
	base["settings"] = M{
		"clients":    clients,
		"decryption": decryption,
	}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildTrojan(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	// F-N-16-24: work on a copy — the force-TLS path below writes
	// nc.TLS, and mutating the caller's shared NodeSpec leaked that
	// state into later builds (and raced with concurrent builders).
	spec := *nc
	nc = &spec
	clients := make([]M, len(users))
	for i := range users {
		u := &users[i]
		clients[i] = M{
			"password": u.UUID,
			"email":    userEmail(u.ID),
		}
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)

	// Trojan requires TLS or Reality to be enabled.
	// If the panel didn't explicitly set TLS=1 or TLS=2, but we have certs,
	// we should enable a default TLS config to ensure the inbound can start.
	ss, _ := base["streamSettings"].(M)
	if security, ok := ss["security"].(string); !ok || (security != "tls" && security != "reality") {
		// F-N-16-24: force TLS on a copy - writing nc.TLS=1 into the
		// caller's shared NodeSpec polluted later builds/reloads and
		// raced concurrent builders using the same spec.
		forced := *nc
		forced.TLS = 1
		applyStreamSettings(base, &forced, tc)
	}

	return base
}

// ss2022Config carries only the raw key size: the method string is the
// map key itself (F-N-16-32: a duplicated method field existed and was
// never read).
type ss2022Config struct {
	size int
}

var ss2022Methods = map[string]ss2022Config{
	"2022-blake3-aes-128-gcm":       {16},
	"2022-blake3-aes-256-gcm":       {32},
	"2022-blake3-chacha20-poly1305": {32},
}

func buildShadowsocks(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	// F-N-16-39: validate locally so a bad combination is diagnosable
	// here instead of only failing when xray starts. The generated
	// config is still emitted (panel-supplied values are authoritative
	// and existing deployments carry non-canonical server keys), but
	// every invalid combination is named in the log at build time.
	if nc.Cipher == "" {
		nlog.Core().Warn("xray: shadowsocks cipher is empty, xray will reject this inbound")
	}
	ss2022, isSS2022 := ss2022Methods[nc.Cipher]
	if isSS2022 {
		if raw, err := base64.StdEncoding.DecodeString(nc.ServerKey); err != nil || len(raw) != ss2022.size {
			nlog.Core().Warn("xray: SS2022 server key is not base64 of the method's raw key size, xray will reject this inbound",
				"method", nc.Cipher, "want_raw_bytes", ss2022.size)
		}
	}

	clients := make([]M, 0, len(users))

	if isSS2022 {
		// SS2022: server key at top level, per-user key must be Base64 of fixed-length raw bytes.
		// Only blake3-aes-* supports multi-user in Xray; chacha20 variant is single-user only.
		if strings.Contains(nc.Cipher, "chacha20") && len(users) > 1 {
			// F-N-14-28: generating a client per user produces a config
			// Xray rejects for this method — keep only the first user
			// instead of emitting an unsupported multi-user config.
			nlog.Core().Warn("xray: SS2022 chacha20 variant is single-user only, dropping additional users", "users", len(users))
			users = users[:1]
		}
		rawBuf := make([]byte, ss2022.size)
		for i := range users {
			u := &users[i]
			for j := range rawBuf {
				rawBuf[j] = 0
			}
			// SS2022 dual-side derivation (F-N-16-25, linked to
			// F-N-13-30): userKey = base64(SHA-256(ServerKey + ":" +
			// UUID) truncated to the method key size) — byte-identical
			// to the sing-box derivation in this repo and to the
			// formula the panel must ship in the same deployment
			// window (see the wave7-t2c deployment gate). Never deploy
			// this kernel with a panel still deriving by raw UUID
			// truncation.
			sum := sha256.Sum256([]byte(nc.ServerKey + ":" + u.UUID))
			copy(rawBuf, sum[:])
			clients = append(clients, M{
				"password": base64.StdEncoding.EncodeToString(rawBuf),
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":   nc.Cipher,
			"password": nc.ServerKey,
			"clients":  clients,
			"network":  "tcp,udp",
		}
	} else {
		// Traditional ciphers: multi-user via clients array.
		// Each entry must carry its own "method" field for Xray to parse correctly.
		for i := range users {
			u := &users[i]
			clients = append(clients, M{
				"method":   nc.Cipher,
				"password": u.UUID,
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":  nc.Cipher,
			"clients": clients,
			"network": "tcp,udp",
		}
	}
	return base
}

func buildSocks(base M, users []model.UserSpec) M {
	// FROZEN (F-N-16-34): account user and pass are both the user's
	// UUID. That is the credential contract the panel issues and
	// clients authenticate with; changing either side unilaterally
	// breaks every existing client. A split user/pass scheme must be
	// decided and rolled out with the panel and clients together.
	base["protocol"] = "socks"
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"auth":     "password",
		"accounts": accounts,
		"udp":      true,
	}
	return base
}

func buildHTTP(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if len(users) == 0 {
		// F-N-14-30: an HTTP inbound with an empty accounts list has
		// no credentials to authenticate against — fail closed (no
		// inbound) instead of risking an unauthenticated listener.
		nlog.Core().Warn("xray: http inbound skipped, no users (would listen without accounts)")
		return nil
	}
	// FROZEN (F-N-16-35): same UUID-as-user-and-pass credential
	// contract as buildSocks — see the note there.
	base["protocol"] = "http"
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"accounts": accounts,
	}

	if nc.TLS == 1 {
		applyStreamSettings(base, nc, tc)
	}
	return base
}

// buildHysteria creates a Hysteria v2 inbound for xray-core.
func buildHysteria(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if nc.Version != 2 {
		nlog.Core().Warn("xray: only supports hysteria v2, skipping v1 inbound")
		return nil
	}

	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"auth":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	ss := M{
		"network": "hysteria",
		"hysteriaSettings": M{
			"version":        nc.Version,
			"udpIdleTimeout": 60,
		},
	}

	if nc.UpMbps > 0 || nc.DownMbps > 0 {
		quicParams := M{}
		if nc.UpMbps > 0 {
			quicParams["brutalUp"] = fmt.Sprintf("%d mbps", nc.UpMbps)
		}
		if nc.DownMbps > 0 {
			quicParams["brutalDown"] = fmt.Sprintf("%d mbps", nc.DownMbps)
		}
		ss["finalMask"] = M{
			"quicParams": quicParams,
		}
	}

	if tc.HasCert() {
		ss["security"] = "tls"
		tlsCert := M{
			"certificate": []string{string(tc.CertPEM)},
			"key":         []string{string(tc.KeyPEM)},
		}
		ss["tlsSettings"] = M{
			"certificates": []M{tlsCert},
			"alpn":         []string{"h3"},
		}
	} else {
		// F-N-16-36: fail closed like buildHTTP's empty-user path —
		// a hysteria inbound without TLS settings either fails xray
		// startup or listens with an incomplete TLS config.
		nlog.Core().Warn("xray: hysteria inbound skipped, no TLS certificate (configure cert_mode: self, file, http, dns, or content)")
		return nil
	}

	sockopt := M{}
	if prev, ok := base["streamSettings"].(M); ok {
		// F-N-16-30: carry over the sockopt buildInbound pre-set
		// (reusePort) instead of dropping it with the wholesale
		// streamSettings replacement below.
		if prevSock, ok := prev["sockopt"].(M); ok {
			for k, v := range prevSock {
				sockopt[k] = v
			}
		}
	}
	if nc.GetProxyProtocol() {
		sockopt["acceptProxyProtocol"] = true
	}
	if len(sockopt) > 0 {
		ss["sockopt"] = sockopt
	}

	base["streamSettings"] = ss
	return base
}

func applyStreamSettings(base M, nc *model.NodeSpec, tc kernel.TLSCert) {
	ss := M{}

	// Network / transport
	network := nc.Network
	if network == "" {
		network = "tcp"
	}
	ss["network"] = network

	switch network {
	case "ws":
		wsSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				wsSettings["path"] = v
			}
			headers := M{}
			if v, ok := nc.NetworkSettings["headers"]; ok {
				if headersMap, ok := v.(map[string]interface{}); ok {
					for k, val := range headersMap {
						headers[k] = val
					}
				}
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				headers["Host"] = v
			}
			if len(headers) > 0 {
				wsSettings["headers"] = headers
			}
		}
		ss["wsSettings"] = wsSettings

	case "grpc":
		grpcSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["serviceName"]; ok {
				grpcSettings["serviceName"] = v
			} else if v, ok := nc.NetworkSettings["service_name"]; ok {
				grpcSettings["serviceName"] = v
			}
		}
		ss["grpcSettings"] = grpcSettings

	case "httpupgrade":
		huSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				huSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				huSettings["host"] = v
			}
		}
		ss["httpupgradeSettings"] = huSettings

	case "h2", "http":
		ss["network"] = "h2"
		h2Settings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				h2Settings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				h2Settings["host"] = []interface{}{v}
			}
		}
		ss["httpSettings"] = h2Settings

	case "xhttp", "splithttp":
		ss["network"] = "xhttp"
		xhttpSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				xhttpSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				xhttpSettings["host"] = v
			}
			if v, ok := nc.NetworkSettings["mode"]; ok {
				xhttpSettings["mode"] = v
			}
			if v, ok := nc.NetworkSettings["extra"]; ok {
				// PHP sends empty arrays [] instead of {} for empty objects;
				// xray rejects [] for fields that expect objects (e.g. sockopt, tlsSettings).
				// Recursively strip empty arrays from the extra map before passing to xray.
				if m, ok := v.(map[string]interface{}); ok && len(m) > 0 {
					sanitizeEmptyArrays(m)
					xhttpSettings["extra"] = m
				}
			}
		}
		ss["xhttpSettings"] = xhttpSettings

	case "tcp":
		// default, no extra settings
	}

	// TLS
	if nc.TLS == 1 {
		tlsSettings := M{}
		serverName := nc.ServerName
		if serverName == "" && nc.Host != "" {
			serverName = nc.Host
		}
		if serverName != "" {
			tlsSettings["serverName"] = serverName
		}
		if nc.TLSSettings != nil {
			if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
				tlsSettings["serverName"] = sn
			}
			// ECH server-side: extract key from tls_settings.ech
			if echKeys := extractECHServerKeys(nc.TLSSettings); echKeys != "" {
				tlsSettings["echServerKeys"] = echKeys
			}
		}
		if tc.HasCert() {
			tlsCert := M{
				"certificate": []string{string(tc.CertPEM)},
				"key":         []string{string(tc.KeyPEM)},
			}
			tlsSettings["certificates"] = []M{tlsCert}
		} else {
			// Fallback placeholder for auto-TLS environments.
			// Xray allows empty certificates array in more cases than sing-box,
			// but providing a placeholder helps documentation.
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = tlsSettings
	} else if nc.TLS == 2 {
		ss["security"] = "reality"
		ss["realitySettings"] = buildRealitySettings(nc)
	}

	// Sockopt: start from the streamSettings buildInbound pre-set on
	// base (reusePort) — F-N-16-29: rebuilding ss from scratch used to
	// drop it silently for every protocol except proxy-protocol ones.
	sockopt := M{}
	if prev, ok := base["streamSettings"].(M); ok {
		if prevSock, ok := prev["sockopt"].(M); ok {
			for k, v := range prevSock {
				sockopt[k] = v
			}
		}
	}

	// Proxy Protocol
	if nc.GetProxyProtocol() {
		sockopt["acceptProxyProtocol"] = true
	}
	if len(sockopt) > 0 {
		ss["sockopt"] = sockopt
	}

	base["streamSettings"] = ss
}

func buildRealitySettings(nc *model.NodeSpec) M {
	reality := M{"show": false}

	if nc.TLSSettings == nil {
		// F-N-16-37: without tls_settings there is no private key or
		// dest, and xray rejects the resulting reality config — say
		// so here instead of failing silently at xray start.
		nlog.Core().Warn("xray: reality requested (TLS=2) but tls_settings is missing; xray will reject this inbound")
		return reality
	}

	if pk, ok := nc.TLSSettings["private_key"]; ok && pk != "" {
		reality["privateKey"] = pk
	} else {
		nlog.Core().Warn("xray: reality requested (TLS=2) but tls_settings.private_key is missing; xray will reject this inbound")
	}
	if sid, ok := nc.TLSSettings["short_id"]; ok {
		switch v := sid.(type) {
		case string:
			reality["shortIds"] = []string{v}
		case []interface{}:
			ids := make([]string, 0, len(v))
			for _, item := range v {
				ids = append(ids, fmt.Sprintf("%v", item))
			}
			reality["shortIds"] = ids
		}
	}

	if dest, ok := nc.TLSSettings["dest"]; ok {
		destStr := fmt.Sprintf("%v", dest)
		reality["dest"] = destStr
	}
	if sn, ok := nc.TLSSettings["server_name"]; ok {
		reality["serverNames"] = []string{fmt.Sprintf("%v", sn)}
		if _, exists := reality["dest"]; !exists {
			reality["dest"] = fmt.Sprintf("%v:443", sn)
		}
	}

	return reality
}

// buildRouting is the default-block-tag wrapper over
// buildRoutingWithBlockTag. It has no production caller (buildConfig
// calls the WithBlockTag form directly) but is the entry point the
// routing test suites in this package are written against, so it is
// kept deliberately — removing it is a test-harness decision, not a
// dead-code cleanup (F-N-16-33).
func buildRouting(rules []model.RouteRule, customRouteRules []model.CustomRouteRule, localCustom []map[string]any, panelCustom []map[string]any) M {
	return buildRoutingWithBlockTag(rules, customRouteRules, localCustom, panelCustom, "block")
}

// buildRoutingWithBlockTag assembles the Xray routing rules in
// evaluation order:
//
//  1. localCustom: raw routes from the LOCAL node config file only
//     (kcfg.CustomRoute) — the operator's deliberate escape hatch,
//     and the only custom routes that keep precedence over the
//     private-range block below;
//  2. the private-range block rule (SSRF guard);
//  3. panel-issued rules, keeping their original relative order:
//     structured customRouteRules first, then raw panelCustom
//     (nc.CustomRoutes), then the panel route rules. FIX2-N1: the
//     panel sources used to be merged with the local ones
//     (mergeRouteList) and emitted before the block, so the panel
//     could shadow the SSRF guard; they now sit behind it.
func buildRoutingWithBlockTag(rules []model.RouteRule, customRouteRules []model.CustomRouteRule, localCustom []map[string]any, panelCustom []map[string]any, blockTag string) M {
	var xrayRules []M

	// Local raw routes are the operator escape hatch and keep their
	// precedence over the private block below.
	for _, cr := range localCustom {
		xrayRules = append(xrayRules, M(cr))
	}

	xrayRules = append(xrayRules, M{
		"type": "field",
		"ip": []string{
			"10.0.0.0/8",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"172.16.0.0/12",
			"192.0.0.0/24",
			"192.168.0.0/16",
			"198.18.0.0/15",
			// F-N-16-23: ranges the hand-enumerated list missed -
			// 0.0.0.0/8 reaches local services on Linux, 240/4 is
			// reserved, the /24s are documentation ranges, ::/128 is
			// the IPv6 unspecified address.
			"0.0.0.0/8",
			"240.0.0.0/4",
			"192.0.2.0/24",
			"198.51.100.0/24",
			"203.0.113.0/24",
			"fc00::/7",
			"fe80::/10",
			"::1/128",
			"::/128",
		},
		"outboundTag": blockTag,
	})

	// Structured custom routes are the highest-priority panel-managed
	// overrides for non-private traffic, but no longer precede the
	// private block above.
	for _, rule := range customRouteRules {
		if rule.Disabled {
			continue
		}
		xrayRules = append(xrayRules, compileCustomRouteRule(rule)...)
	}

	// Raw panel routes follow the structured panel rules (their
	// original relative order), behind the private block.
	for _, cr := range panelCustom {
		xrayRules = append(xrayRules, M(cr))
	}

	for _, rule := range rules {
		xrayRules = append(xrayRules, compilePanelRouteRule(rule)...)
	}

	// F-N-16-22: domainStrategy is IPIfNonMatch, not AsIs. With
	// AsIs the router never resolves domain targets, so the
	// ip-only private-range block above could never match a
	// domain that resolves to a private/loopback address, and
	// the freedom outbound resolved it straight into the
	// internal network (SSRF guard bypass). IPIfNonMatch keeps
	// the first pass identical to AsIs — every existing domain
	// rule decides exactly as before — and only when NO rule
	// matches the domain as-is does Xray resolve it and re-run
	// the whole rule list against the resolved IPs, where the
	// private-range block (emitted ahead of all panel rules)
	// catches private resolutions. IPOnDemand was rejected: it
	// would force a DNS lookup at the first ip rule for EVERY
	// domain target and change first-pass domain-rule
	// behaviour for all traffic, not just unmatched domains.
	return M{
		"domainStrategy": "IPIfNonMatch",
		"rules":          xrayRules,
	}
}

func compilePanelRouteRule(rule model.RouteRule) []M {
	if len(rule.Match) == 0 {
		return nil
	}
	match := model.RouteMatch{}
	for _, item := range rule.Match {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "geoip:") || strings.Contains(item, "/") {
			match.IPCIDRs = append(match.IPCIDRs, item)
			continue
		}
		if strings.HasPrefix(item, "geosite:") {
			match.Domains = append(match.Domains, item)
			continue
		}
		match.DomainSuffixes = append(match.DomainSuffixes, strings.TrimPrefix(item, "*."))
	}
	action := model.RouteAction{Type: "block"}
	switch rule.Action {
	case "direct":
		action.Type = "direct"
	case "proxy":
		action.Type = "route"
		action.Target = rule.ActionValue
	}
	return compileCustomRouteRule(model.CustomRouteRule{Match: match, Action: action})
}

func compileCustomRouteRule(rule model.CustomRouteRule) []M {
	outbound := xrayOutboundForAction(rule.Action)

	// F-N-16-26: every dimension of one rule is a conjunct (AND) -
	// a field rule matches only when all of its present conditions
	// match. The previous implementation emitted one field rule per
	// dimension, silently turning the conjunction into a union (OR):
	// e.g. a domain+port rule routed ALL traffic on that port.
	combined := M{
		"type":        "field",
		"outboundTag": outbound,
	}

	if len(rule.Match.Domains) > 0 || len(rule.Match.DomainSuffixes) > 0 {
		domains := make([]string, 0, len(rule.Match.Domains)+len(rule.Match.DomainSuffixes))
		for _, value := range rule.Match.Domains {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			domains = append(domains, value)
		}
		for _, value := range rule.Match.DomainSuffixes {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			domains = append(domains, "domain:"+value)
		}
		if len(domains) > 0 {
			combined["domain"] = domains
		}
	}
	if len(rule.Match.IPCIDRs) > 0 {
		combined["ip"] = copyStrings(rule.Match.IPCIDRs)
	}
	if len(rule.Match.Ports) > 0 {
		combined["port"] = strings.Join(rule.Match.Ports, ",")
	}
	if len(rule.Match.Networks) > 0 {
		combined["network"] = strings.Join(rule.Match.Networks, ",")
	}
	if len(rule.Match.SourceCIDRs) > 0 {
		combined["source"] = copyStrings(rule.Match.SourceCIDRs)
	}
	if len(rule.Match.SourcePorts) > 0 {
		combined["sourcePort"] = strings.Join(rule.Match.SourcePorts, ",")
	}
	if len(combined) <= 2 {
		return nil
	}
	return []M{combined}
}

func xrayOutboundForAction(action model.RouteAction) string {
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

func copyStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// sanitizeEmptyArrays recursively removes empty slices from a map.
// PHP encodes empty objects as [] instead of {}; xray-core rejects []
// for fields that expect struct types (e.g. sockopt, tlsSettings).
func sanitizeEmptyArrays(m map[string]interface{}) {
	for k, v := range m {
		switch val := v.(type) {
		case []interface{}:
			if len(val) == 0 {
				delete(m, k)
			}
		case map[string]interface{}:
			sanitizeEmptyArrays(val)
		}
	}
}

// extractECHServerKeys extracts the ECH private key from tls_settings.ech
// and converts it from PEM to base64 for xray-core's echServerKeys field.
func extractECHServerKeys(tlsSettings map[string]interface{}) string {
	echRaw, ok := tlsSettings["ech"]
	if !ok {
		return ""
	}
	echMap, ok := echRaw.(map[string]interface{})
	if !ok {
		return ""
	}
	enabled, _ := echMap["enabled"].(bool)
	if !enabled {
		return ""
	}

	// F-N-16-27: only the inline key is honoured. key_path comes from
	// panel-supplied tls_settings; reading it turned the panel into
	// an arbitrary local-file read whose contents were copied into
	// the generated config. Refuse it fail-closed instead.
	if key, _ := echMap["key"].(string); key != "" {
		return echPEMToBase64([]byte(key))
	}
	if keyPath, _ := echMap["key_path"].(string); keyPath != "" {
		nlog.Core().Warn("ECH key_path is not honoured by the xray kernel; provide the key inline")
		return ""
	}
	nlog.Core().Warn("ECH enabled but no key provided")
	return ""
}

// echPEMToBase64 parses an "ECH KEYS" PEM block and returns base64 of the raw bytes.
// If the input is not valid PEM or has the wrong type, it returns empty string.
func echPEMToBase64(data []byte) string {
	trimmed := strings.TrimSpace(string(data))
	if !strings.Contains(trimmed, "-----") {
		// F-N-16-27: non-PEM input used to be copied verbatim into
		// echServerKeys. Accept it only when it is canonical base64
		// (decodes and re-encodes to itself); anything else is
		// rejected rather than injected into the config.
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil || len(decoded) == 0 || base64.StdEncoding.EncodeToString(decoded) != trimmed {
			nlog.Core().Warn("ECH key: non-PEM input is not canonical base64")
			return ""
		}
		return trimmed
	}
	block, _ := pem.Decode(data)
	if block == nil {
		nlog.Core().Warn("ECH key: invalid PEM data")
		return ""
	}
	if block.Type != "ECH KEYS" {
		nlog.Core().Warn("ECH key: unexpected PEM type", "expected", "ECH KEYS", "got", block.Type)
		return ""
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}
