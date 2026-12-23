package singbox

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/panel"
)

var testUsersPanel = []panel.User{
	{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444", SpeedLimit: 0, DeviceLimit: 0},
	{ID: 2, UUID: "bbbbbbbb-5555-6666-7777-888888888888", SpeedLimit: 3, DeviceLimit: 2},
}

// --- Shadowsocks ---

var testUsers = model.UserSpecsFromPanel(testUsersPanel)

func testNodeSpec(nc *panel.NodeConfig) *model.NodeSpec { return model.NodeSpecFromPanel(nc) }

func testRouteRules(r []panel.RouteRule) []model.RouteRule {
	if r == nil {
		return nil
	}
	return model.NodeSpecFromPanel(&panel.NodeConfig{Routes: r}).Routes
}

func TestBuildInbound_Shadowsocks(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "shadowsocks")
	assertMapValue(t, inbound, "method", "aes-128-gcm")
	assertMapValue(t, inbound, "listen_port", 111)

	users := mustMapSlice(t, inbound, "users")
	if len(users) != 2 {
		t.Fatalf("users: got %d, want 2", len(users))
	}
	assertMapValue(t, mustAt(t, users, 0), "name", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, mustAt(t, users, 0), "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_Shadowsocks2022(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 222,
		Cipher:     "2022-blake3-aes-128-gcm",
		ServerKey:  "base64serverkey==",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "method", "2022-blake3-aes-128-gcm")
	assertMapValue(t, inbound, "password", "base64serverkey==")
}

// --- VMess ---

func TestBuildInbound_VMess(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "vmess")
	assertMapValue(t, inbound, "tag", "vmess-in")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "uuid", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, mustAt(t, users, 0), "alterId", 0)
}

func TestBuildInbound_VMess_WithTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	tls := mustChildMap(t, inbound, "tls")
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "example.com")
	assertMapValue(t, tls, "certificate", []string{"CERT"})
	assertMapValue(t, tls, "key", []string{"KEY"})
}

// Panel tls=1 with cert_mode none (no paths): inbound must be plain — TLS terminated at nginx/CDN.
func TestBuildInbound_VMess_TLS_PanelOn_NoCertFiles(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8888,
		Network:    "ws",
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, exists := inbound["tls"]; exists {
		t.Fatal("expected no tls block when cert/key paths are empty (nginx offload)")
	}
}

func TestBuildInbound_VMess_NoTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 80,
		TLS:        0,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, exists := inbound["tls"]; exists {
		t.Error("should not have TLS when tls=0")
	}
}

func TestBuildInbound_VMess_WithWebSocket(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 80,
		Network:    "ws",
		NetworkSettings: map[string]interface{}{
			"path": "/ws",
			"headers": map[string]interface{}{
				"Host": "example.com",
			},
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := mustChildMap(t, inbound, "transport")
	assertMapValue(t, transport, "type", "ws")
	assertMapValue(t, transport, "path", "/ws")
}

func TestBuildInbound_VMess_WithGRPC(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "grpc",
		NetworkSettings: map[string]interface{}{
			"serviceName": "mygrpc",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := mustChildMap(t, inbound, "transport")
	assertMapValue(t, transport, "type", "grpc")
	assertMapValue(t, transport, "service_name", "mygrpc")
}

func TestBuildInbound_VMess_WithGRPCSnakeCaseServiceName(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "grpc",
		NetworkSettings: map[string]interface{}{
			"service_name": "mygrpc-snake",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := mustChildMap(t, inbound, "transport")
	assertMapValue(t, transport, "type", "grpc")
	assertMapValue(t, transport, "service_name", "mygrpc-snake")
}

func TestBuildInbound_VMess_WithH2(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "h2",
		NetworkSettings: map[string]interface{}{
			"path": "/h2path",
			"host": "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := mustChildMap(t, inbound, "transport")
	assertMapValue(t, transport, "type", "http")
	assertMapValue(t, transport, "path", "/h2path")
}

func TestBuildInbound_VMess_WithHTTPUpgrade(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "httpupgrade",
		NetworkSettings: map[string]interface{}{
			"path": "/upgrade",
			"host": "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := mustChildMap(t, inbound, "transport")
	assertMapValue(t, transport, "type", "httpupgrade")
	assertMapValue(t, transport, "path", "/upgrade")
	assertMapValue(t, transport, "host", "example.com")
}

// --- VLESS ---

func TestBuildInbound_VLESS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "vless")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "uuid", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_VLESS_WithFlow(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Flow:       "xtls-rprx-vision",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "flow", "xtls-rprx-vision")
}

func TestBuildInbound_VLESS_Reality(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "test-private-key",
			"short_id":    "abc123",
			"dest":        "www.example.com:443",
			"server_name": "www.example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	tls := mustChildMap(t, inbound, "tls")
	assertMapValue(t, tls, "enabled", true)

	reality := mustChildMap(t, tls, "reality")
	assertMapValue(t, reality, "enabled", true)
	assertMapValue(t, reality, "private_key", "test-private-key")

	handshake := mustChildMap(t, reality, "handshake")
	assertMapValue(t, handshake, "server", "www.example.com")
	assertMapValue(t, handshake, "server_port", 443)
}

func TestBuildInbound_VLESS_Reality_ShortIDArray(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "pk",
			"short_id":    []interface{}{"id1", "id2"},
			"dest":        "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	reality := mustChildMap(t, mustChildMap(t, inbound, "tls"), "reality")
	ids := mustStringSlice(t, reality, "short_id")
	if len(ids) != 2 {
		t.Fatalf("short_id: got %d entries, want 2", len(ids))
	}
	if mustAt(t, ids, 0) != "id1" || mustAt(t, ids, 1) != "id2" {
		t.Errorf("short_id values: got %v, want [id1 id2]", ids)
	}
}

// --- Trojan ---

func TestBuildInbound_Trojan_Reality(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "test-private-key",
			"dest":        "gateway.example.com:8443",
			"server_name": "cdn.example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	tls := mustChildMap(t, inbound, "tls")
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "cdn.example.com")

	reality := mustChildMap(t, tls, "reality")
	assertMapValue(t, reality, "enabled", true)
	assertMapValue(t, reality, "private_key", "test-private-key")

	handshake := mustChildMap(t, reality, "handshake")
	assertMapValue(t, handshake, "server", "gateway.example.com")
	assertMapValue(t, handshake, "server_port", 8443)
}

func TestBuildInbound_Trojan_NoTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 80,
		TLS:        0,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	// Without certificate paths there is no TLS layer; sing-box trojan needs certs or Reality.
	if _, exists := inbound["tls"]; exists {
		t.Fatal("expected no tls when cert paths are empty and tls=0")
	}
}

func TestBuildInbound_Trojan_WithTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	tls := mustChildMap(t, inbound, "tls")
	assertMapValue(t, tls, "enabled", true)
}

// --- Hysteria ---

func TestBuildInbound_Hysteria2(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "hysteria",
		ServerPort: 444,
		Version:    2,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "hysteria2")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "password", "aaaaaaaa-1111-2222-3333-444444444444")

	tls := mustChildMap(t, inbound, "tls")
	assertMapValue(t, tls, "enabled", true)
}

func TestBuildInbound_Hysteria2_WithObfs(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:     "hysteria",
		ServerPort:   444,
		Version:      2,
		Obfs:         "salamander",
		ObfsPassword: "secret",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	obfs := mustChildMap(t, inbound, "obfs")
	assertMapValue(t, obfs, "type", "salamander")
	assertMapValue(t, obfs, "password", "secret")
}

func TestBuildInbound_Hysteria1(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "hysteria",
		ServerPort: 444,
		Version:    0,
		UpMbps:     100,
		DownMbps:   200,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "hysteria")
	assertMapValue(t, inbound, "up_mbps", 100)
	assertMapValue(t, inbound, "down_mbps", 200)

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "auth_str", "aaaaaaaa-1111-2222-3333-444444444444")
}

// --- TUIC ---

func TestBuildInbound_TUIC(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:          "tuic",
		ServerPort:        555,
		CongestionControl: "bbr",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "tuic")
	assertMapValue(t, inbound, "congestion_control", "bbr")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "uuid", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, mustAt(t, users, 0), "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

// --- AnyTLS ---

func TestBuildInbound_AnyTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:      "anytls",
		ServerPort:    443,
		PaddingScheme: "stop=8\n0=30-30",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "anytls")
	assertMapValue(t, inbound, "padding_scheme", "stop=8\n0=30-30")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_AnyTLS_NoPaddingScheme(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "anytls",
		ServerPort: 443,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if _, exists := inbound["padding_scheme"]; exists {
		t.Error("should not have padding_scheme when empty")
	}
}

// --- Naive ---

func TestBuildInbound_Naive(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "naive",
		ServerPort: 443,
		TLS:        1,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "naive")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "username", "1")
	assertMapValue(t, mustAt(t, users, 0), "password", "aaaaaaaa-1111-2222-3333-444444444444")

	tls := mustChildMap(t, inbound, "tls")
	assertMapValue(t, tls, "enabled", true)
}

// --- Socks ---

func TestBuildInbound_Socks(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "socks",
		ServerPort: 1080,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "socks")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "username", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, mustAt(t, users, 0), "password", "aaaaaaaa-1111-2222-3333-444444444444")

	if _, exists := inbound["tls"]; exists {
		t.Error("socks should not have TLS")
	}
}

// --- HTTP ---

func TestBuildInbound_HTTP(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "http",
		ServerPort: 8080,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "http")

	users := mustMapSlice(t, inbound, "users")
	assertMapValue(t, mustAt(t, users, 0), "username", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_HTTP_WithTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "http",
		ServerPort: 443,
		TLS:        1,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	tls := mustChildMap(t, inbound, "tls")
	assertMapValue(t, tls, "enabled", true)
}

// --- Unknown protocol ---

func TestBuildInbound_Unknown(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "unknown-proto",
		ServerPort: 999,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if inbound != nil {
		t.Errorf("unknown protocol should return nil, got %v", inbound)
	}
}

// --- buildConfig ---

func TestBuildConfig(t *testing.T) {
	kcfg := config.KernelConfig{LogLevel: "info"}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{}, true)

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if len(data) == 0 {
		t.Error("empty JSON output")
	}

	logCfg := mustChildMap(t, cfg, "log")
	assertMapValue(t, logCfg, "level", "info")
	assertMapValue(t, logCfg, "timestamp", true)

	outbounds := mustMapSlice(t, cfg, "outbounds")
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}
	assertMapValue(t, mustAt(t, outbounds, 0), "type", "direct")
	assertMapValue(t, mustAt(t, outbounds, 1), "type", "block")

	inbounds := mustMapSlice(t, cfg, "inbounds")
	if len(inbounds) != 1 {
		t.Fatalf("inbounds: got %d, want 1", len(inbounds))
	}
	assertMapValue(t, mustAt(t, inbounds, 0), "type", "shadowsocks")
}

func TestBuildConfig_OutboundPriority(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "info",
		CustomOutbound: []map[string]any{
			{"tag": "block", "type": "dns"}, // Local static override
		},
	}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "direct", Protocol: "socks", Settings: map[string]any{"address": "1.2.3.4"}}, // Panel override
		},
	}

	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{}, true)
	outbounds := mustMapSlice(t, cfg, "outbounds")

	// We have 2 overrides in input, so we should have exactly 2 outbounds total
	// (no auto-generated defaults for these tags)
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}

	foundDirect := false
	foundBlock := false

	for _, o := range outbounds {
		tag := mustStringValue(t, o, "tag")
		if tag == "direct" {
			foundDirect = true
			if o["type"] != "socks" {
				t.Errorf("expected 'direct' outbound to be type 'socks' (panel priority), got %v", o["type"])
			}
		}
		if tag == "block" {
			foundBlock = true
			if o["type"] != "dns" {
				t.Errorf("expected 'block' outbound to be type 'dns' (static config priority), got %v", o["type"])
			}
		}
	}

	if !foundDirect || !foundBlock {
		t.Errorf("missing outbounds: direct=%v, block=%v", foundDirect, foundBlock)
	}
}

func TestBuildConfig_AllProtocols_ValidJSON(t *testing.T) {
	protocols := []struct {
		name string
		nc   *panel.NodeConfig
		// wantType is the sing-box inbound type buildInbound must emit
		// for this protocol (F-N-14-01: a protocol silently dropped by
		// buildInbound — nil inbound — must fail this test, not pass on
		// JSON round-trip alone).
		wantType string
	}{
		{"shadowsocks", &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}, "shadowsocks"},
		{"vmess", &panel.NodeConfig{Protocol: "vmess", ServerPort: 443}, "vmess"},
		{"vless", &panel.NodeConfig{Protocol: "vless", ServerPort: 443}, "vless"},
		{"trojan", &panel.NodeConfig{Protocol: "trojan", ServerPort: 443}, "trojan"},
		{"hysteria2", &panel.NodeConfig{Protocol: "hysteria", ServerPort: 444, Version: 2}, "hysteria2"},
		{"hysteria1", &panel.NodeConfig{Protocol: "hysteria", ServerPort: 444, Version: 1}, "hysteria"},
		{"tuic", &panel.NodeConfig{Protocol: "tuic", ServerPort: 555}, "tuic"},
		{"anytls", &panel.NodeConfig{Protocol: "anytls", ServerPort: 443}, "anytls"},
		{"naive", &panel.NodeConfig{Protocol: "naive", ServerPort: 443}, "naive"},
		{"socks", &panel.NodeConfig{Protocol: "socks", ServerPort: 1080}, "socks"},
		{"http", &panel.NodeConfig{Protocol: "http", ServerPort: 8080}, "http"},
	}

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, testNodeSpec(tc.nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}, true)
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal %s: %v", tc.name, err)
			}
			var parsed map[string]interface{}
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("round-trip %s: %v", tc.name, err)
			}

			inbounds, ok := parsed["inbounds"].([]interface{})
			if !ok || len(inbounds) != 1 {
				t.Fatalf("%s: expected exactly 1 inbound, got %v", tc.name, parsed["inbounds"])
			}
			inbound, ok := inbounds[0].(map[string]interface{})
			if !ok {
				t.Fatalf("%s: inbound is %T, want JSON object", tc.name, inbounds[0])
			}
			if got := inbound["type"]; got != tc.wantType {
				t.Errorf("%s: inbound type = %v, want %q", tc.name, got, tc.wantType)
			}
			if want := tc.nc.Protocol + "-in"; inbound["tag"] != want {
				t.Errorf("%s: inbound tag = %v, want %q", tc.name, inbound["tag"], want)
			}
			if got := inbound["listen_port"]; got != float64(tc.nc.ServerPort) {
				t.Errorf("%s: inbound listen_port = %v, want %d", tc.name, got, tc.nc.ServerPort)
			}
		})
	}
}

// --- Routes ---

func TestBuildRoutes_Default(t *testing.T) {
	route := buildRoutes(nil, nil, nil, nil)
	assertMapValue(t, route, "final", "direct")

	rules := mustMapSlice(t, route, "rules")
	if len(rules) < 2 {
		t.Fatalf("expected at least 2 default rules, got %d", len(rules))
	}
	assertMapValue(t, mustAt(t, rules, 0), "outbound", "block")
	assertMapValue(t, mustAt(t, rules, 1), "outbound", "block")
}

func TestBuildRoutes_WithCustomRules(t *testing.T) {
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"blocked.com"}, Action: "block"},
		{ID: 2, Match: []string{"10.0.0.0/8"}, Action: "block"},
		{ID: 3, Match: []string{"allowed.com"}, Action: "direct"},
	}
	route := buildRoutes(testRouteRules(rules), nil, nil, nil)
	allRules := mustMapSlice(t, route, "rules")

	if len(allRules) != 5 {
		t.Fatalf("rules count: got %d, want 5", len(allRules))
	}

	assertMapValue(t, mustAt(t, allRules, 2), "outbound", "block")
	if _, ok := mustAt(t, allRules, 2)["domain_suffix"]; !ok {
		t.Error("domain rule should use domain_suffix")
	}

	assertMapValue(t, mustAt(t, allRules, 3), "outbound", "block")
	if _, ok := mustAt(t, allRules, 3)["ip_cidr"]; !ok {
		t.Error("IP rule should use ip_cidr")
	}
}

func TestBuildRoutes_MultiMatch(t *testing.T) {
	// A single route with mixed domain + CIDR matches should produce separate rules
	// Wildcard *.evil.com should become evil.com for domain_suffix
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"*.evil.com", "bad.org", "192.168.1.0/24"}, Action: "block"},
		{ID: 2, Match: []string{"*.bypass.com"}, Action: "direct"},
	}
	route := buildRoutes(testRouteRules(rules), nil, nil, nil)
	allRules := mustMapSlice(t, route, "rules")

	// 2 default private-IP rules + 1 domain rule + 1 CIDR rule + 1 domain rule = 5
	if len(allRules) != 5 {
		t.Fatalf("rules count: got %d, want 5", len(allRules))
	}

	// Rule #2 (index 2): domains from first route (wildcards stripped)
	domains := mustStringSlice(t, mustAt(t, allRules, 2), "domain_suffix")
	if len(domains) != 2 || mustAt(t, domains, 0) != "evil.com" || mustAt(t, domains, 1) != "bad.org" {
		t.Errorf("domain_suffix: got %v, want [evil.com bad.org]", domains)
	}
	assertMapValue(t, mustAt(t, allRules, 2), "outbound", "block")

	// Rule #3 (index 3): CIDRs from first route
	cidrs := mustStringSlice(t, mustAt(t, allRules, 3), "ip_cidr")
	if len(cidrs) != 1 || mustAt(t, cidrs, 0) != "192.168.1.0/24" {
		t.Errorf("ip_cidr: got %v, want [192.168.1.0/24]", cidrs)
	}
	assertMapValue(t, mustAt(t, allRules, 3), "outbound", "block")

	// Rule #4 (index 4): direct rule (wildcard stripped)
	directDomains := mustStringSlice(t, mustAt(t, allRules, 4), "domain_suffix")
	if len(directDomains) != 1 || mustAt(t, directDomains, 0) != "bypass.com" {
		t.Errorf("direct domain_suffix: got %v, want [bypass.com]", directDomains)
	}
	assertMapValue(t, mustAt(t, allRules, 4), "outbound", "direct")
}

func TestBuildRoutes_WithCustomRouteRules(t *testing.T) {
	customRules := []model.CustomRouteRule{
		{
			Name: "direct-mixed",
			Match: model.RouteMatch{
				Domains:        []string{"full.example.com"},
				DomainSuffixes: []string{"example.org"},
				IPCIDRs:        []string{"1.1.1.0/24"},
				Ports:          []string{"53", "1000-1002"},
				Networks:       []string{"tcp"},
				SourceCIDRs:    []string{"10.10.0.0/16"},
				SourcePorts:    []string{"2000-2001"},
			},
			Action: model.RouteAction{Type: "direct"},
		},
	}
	route := buildRoutes(nil, customRules, nil, nil)
	allRules := mustMapSlice(t, route, "rules")
	// 2 private-range block rules first, then ONE
	// combined custom rule (was: 7 split rules placed before the blocks).
	if len(allRules) != 3 {
		t.Fatalf("rules count: got %d, want 3", len(allRules))
	}
	assertMapValue(t, mustAt(t, allRules, 0), "outbound", "block")
	assertMapValue(t, mustAt(t, allRules, 1), "outbound", "block")
	combined := mustAt(t, allRules, 2)
	assertMapValue(t, combined, "outbound", "direct")
	if mustAt(t, mustStringSlice(t, combined, "domain"), 0) != "full.example.com" {
		t.Fatalf("unexpected exact domain in combined rule: %v", combined)
	}
	if mustAt(t, mustStringSlice(t, combined, "domain_suffix"), 0) != "example.org" {
		t.Fatalf("unexpected domain suffix in combined rule: %v", combined)
	}
	if mustAt(t, mustStringSlice(t, combined, "ip_cidr"), 0) != "1.1.1.0/24" {
		t.Fatalf("unexpected ip cidr in combined rule: %v", combined)
	}
	if mustAt(t, mustIntSlice(t, combined, "port"), 0) != 53 {
		t.Fatalf("unexpected port in combined rule: %v", combined)
	}
	if mustAt(t, mustStringSlice(t, combined, "port_range"), 0) != "1000:1002" {
		t.Fatalf("unexpected port range in combined rule: %v", combined)
	}
	if mustAt(t, mustStringSlice(t, combined, "network"), 0) != "tcp" {
		t.Fatalf("unexpected network in combined rule: %v", combined)
	}
	if mustAt(t, mustStringSlice(t, combined, "source_ip_cidr"), 0) != "10.10.0.0/16" {
		t.Fatalf("unexpected source cidr in combined rule: %v", combined)
	}
	if mustAt(t, mustStringSlice(t, combined, "source_port_range"), 0) != "2000:2001" {
		t.Fatalf("unexpected source port range in combined rule: %v", combined)
	}
}

func TestBuildRoutes_RawEscapeHatchThenBlocksThenStructured(t *testing.T) {
	raw := []map[string]any{{"domain": []string{"raw.example.com"}, "outbound": "raw-tag"}}
	custom := []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"structured.example"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutes(nil, custom, raw, nil)
	allRules := mustMapSlice(t, route, "rules")
	// Raw custom routes keep their escape-hatch
	// precedence, the private blocks follow, and structured custom
	// rules now come after the blocks so they cannot shadow them.
	if len(allRules) != 4 {
		t.Fatalf("rules count: got %d, want 4", len(allRules))
	}
	if mustAt(t, allRules, 0)["outbound"] != "raw-tag" {
		t.Fatalf("expected raw custom route first, got %v", mustAt(t, allRules, 0)["outbound"])
	}
	assertMapValue(t, mustAt(t, allRules, 1), "outbound", "block")
	assertMapValue(t, mustAt(t, allRules, 2), "outbound", "block")
	if mustAt(t, allRules, 3)["outbound"] != "direct" {
		t.Fatalf("expected structured route after private blocks, got %v", mustAt(t, allRules, 3)["outbound"])
	}
}

func TestBuildConfigPrependsObserveOnlySniffAndResolveActions(t *testing.T) {
	spec := &model.NodeSpec{
		Protocol:   "socks",
		ServerPort: 1080,
		CustomRoutes: []map[string]any{{
			"domain":   []string{"custom.example"},
			"outbound": "direct",
		}},
	}
	cfg := buildConfig(config.KernelConfig{}, spec, testUsers, kernel.TLSCert{}, true)
	route := mustChildMap(t, cfg, "route")
	rules := mustMapSlice(t, route, "rules")
	if len(rules) < 3 {
		t.Fatalf("generated route rules: got %d, want at least 3", len(rules))
	}
	if !reflect.DeepEqual(mustAt(t, rules, 0), M{"action": "sniff"}) {
		t.Fatalf("first rule = %v, want observe-only sniff action", mustAt(t, rules, 0))
	}
	if !reflect.DeepEqual(mustAt(t, rules, 1), M{"action": "resolve"}) {
		t.Fatalf("second rule = %v, want resolve action", mustAt(t, rules, 1))
	}
	// The spec's CustomRoutes are panel-issued, so they now
	// sit behind the two private-range block rules (indices 2-3 after
	// the prepended actions); the panel rule itself is preserved.
	if mustStringSlice(t, mustAt(t, rules, 4), "domain")[0] != "custom.example" {
		t.Fatalf("custom route was not preserved after actions: %v", mustAt(t, rules, 4))
	}
	inbound := mustAt(t, mustMapSlice(t, cfg, "inbounds"), 0)
	if _, exists := inbound["sniff"]; exists {
		t.Fatal("legacy inbound sniff key must not be emitted")
	}
	if _, exists := inbound["sniff_override_destination"]; exists {
		t.Fatal("legacy inbound sniff override key must not be emitted")
	}
}

func TestPrependLog3RouteActionsPreservesInterfaceRules(t *testing.T) {
	first := M{"domain": []string{"custom.example"}, "outbound": "block"}
	second := "untouched-rule"
	cfg := M{"route": M{"rules": []interface{}{first, second}}}

	prependLog3RouteActions(cfg)

	rules := mustChildValue(t, mustChildMap(t, cfg, "route"), "rules")
	if len(rules) != 4 ||
		!reflect.DeepEqual(mustAt(t, rules, 0), M{"action": "sniff"}) ||
		!reflect.DeepEqual(mustAt(t, rules, 1), M{"action": "resolve"}) ||
		!reflect.DeepEqual(mustAt(t, rules, 2), first) ||
		!reflect.DeepEqual(mustAt(t, rules, 3), second) {
		t.Fatalf("rules after prepend = %#v; custom elements were not preserved", rules)
	}
}

func TestBuildConfigDisabledLog3AddsNoRouteActions(t *testing.T) {
	spec := &model.NodeSpec{
		Protocol:   "socks",
		ServerPort: 1080,
		CustomRoutes: []map[string]any{{
			"domain":   []string{"custom.example"},
			"outbound": "direct",
		}},
	}
	s := New(config.KernelConfig{})
	s.ConfigureLog3(true, "", 1, "token", 1)
	cfg := buildConfig(s.cfg, spec, testUsers, kernel.TLSCert{}, s.log3Enabled)
	rules := mustMapSlice(t, mustChildMap(t, cfg, "route"), "rules")
	for _, rule := range rules {
		if rule["action"] == "sniff" || rule["action"] == "resolve" {
			t.Fatalf("disabled LOG-3 emitted route action: %v", rule)
		}
	}
	expected := mustMapSlice(t, buildRoutes(spec.Routes, spec.CustomRouteRules, nil, spec.CustomRoutes), "rules")
	if !reflect.DeepEqual(rules, expected) {
		t.Fatalf("disabled LOG-3 route rules differ from pre-LOG-3 output: got=%v want=%v", rules, expected)
	}
}

func TestPrependLog3RouteActionsLeavesNonSliceRulesUntouched(t *testing.T) {
	cfg := M{"route": M{"rules": "invalid-but-preserved", "final": "direct"}}
	before := jsonMarshalForTest(t, cfg)

	prependLog3RouteActions(cfg)

	after := jsonMarshalForTest(t, cfg)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("config changed for non-slice rules: before=%s after=%s", before, after)
	}
}

func jsonMarshalForTest(t *testing.T, value interface{}) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// --- TLS Config ---

func TestBuildTLSConfig_WithCert(t *testing.T) {
	nc := &panel.NodeConfig{ServerName: "example.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "example.com")
	assertMapValue(t, tls, "certificate", []string{"CERT"})
	assertMapValue(t, tls, "key", []string{"KEY"})
}

func TestBuildTLSConfig_NoCert(t *testing.T) {
	nc := &panel.NodeConfig{ServerName: "example.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{})
	if tls != nil {
		t.Fatalf("expected nil tls config when cert paths are empty, got %+v", tls)
	}
}

func TestBuildTLSConfig_FallbackToHost(t *testing.T) {
	nc := &panel.NodeConfig{Host: "fallback.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "server_name", "fallback.com")
}

func TestBuildTLSConfig_TLSSettingsOverride(t *testing.T) {
	nc := &panel.NodeConfig{
		ServerName: "original.com",
		TLSSettings: map[string]interface{}{
			"server_name": "override.com",
		},
	}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "server_name", "override.com")
}

// --- Transport ---

func TestApplyTransport_TCP(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{Network: "tcp"}
	applyTransport(base, testNodeSpec(nc))
	if _, exists := base["transport"]; exists {
		t.Error("tcp should not add transport")
	}
}

func TestApplyTransport_Empty(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{Network: ""}
	applyTransport(base, testNodeSpec(nc))
	if _, exists := base["transport"]; exists {
		t.Error("empty network should not add transport")
	}
}

func TestApplyTransport_WS_MaxEarlyData(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{
		Network: "ws",
		NetworkSettings: map[string]interface{}{
			"path":                   "/ws",
			"max_early_data":         2048,
			"early_data_header_name": "Sec-WebSocket-Protocol",
		},
	}
	applyTransport(base, testNodeSpec(nc))
	transport := mustChildMap(t, base, "transport")
	assertMapValue(t, transport, "max_early_data", 2048)
	assertMapValue(t, transport, "early_data_header_name", "Sec-WebSocket-Protocol")
}

// Safe-access helpers: a structural change in the built config must
// fail the test with a readable message at the exact access site, not
// panic on an unchecked type assertion or index (which masks the real
// failure point).

func mustChildMap(t *testing.T, m M, key string) M {
	t.Helper()
	v, ok := m[key].(M)
	if !ok {
		t.Fatalf("key %q: got %T, want map", key, m[key])
	}
	return v
}

func mustMapSlice(t *testing.T, m M, key string) []M {
	t.Helper()
	v, ok := m[key].([]M)
	if !ok {
		t.Fatalf("key %q: got %T, want []map", key, m[key])
	}
	return v
}

func mustStringSlice(t *testing.T, m M, key string) []string {
	t.Helper()
	v, ok := m[key].([]string)
	if !ok {
		t.Fatalf("key %q: got %T, want []string", key, m[key])
	}
	return v
}

func mustIntSlice(t *testing.T, m M, key string) []int {
	t.Helper()
	v, ok := m[key].([]int)
	if !ok {
		t.Fatalf("key %q: got %T, want []int", key, m[key])
	}
	return v
}

func mustStringValue(t *testing.T, m M, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	if !ok {
		t.Fatalf("key %q: got %T, want string", key, m[key])
	}
	return v
}

func mustChildValue(t *testing.T, m M, key string) []interface{} {
	t.Helper()
	v, ok := m[key].([]interface{})
	if !ok {
		t.Fatalf("key %q: got %T, want []interface{}", key, m[key])
	}
	return v
}

func mustAt[T any](t *testing.T, s []T, i int) T {
	t.Helper()
	if i < 0 || i >= len(s) {
		t.Fatalf("index %d out of range (len %d)", i, len(s))
	}
	return s[i]
}

// --- helpers ---

func assertMapValue(t *testing.T, m M, key string, expected interface{}) {
	t.Helper()
	val, ok := m[key]
	if !ok {
		t.Errorf("key %q not found in map", key)
		return
	}
	switch e := expected.(type) {
	case int:
		switch v := val.(type) {
		case int:
			if v != e {
				t.Errorf("%s: got %d, want %d", key, v, e)
			}
		case float64:
			if int(v) != e {
				t.Errorf("%s: got %v, want %d", key, v, e)
			}
		default:
			t.Errorf("%s: got %v (type %T), want %d", key, val, val, e)
		}
	default:
		if !reflect.DeepEqual(val, expected) {
			t.Errorf("%s: got %v, want %v", key, val, expected)
		}
	}
}

func TestExtractECHInbound(t *testing.T) {
	tests := []struct {
		name      string
		tls       map[string]interface{}
		expectNil bool
		expectKey []string
	}{
		{"no ech", map[string]interface{}{}, true, nil},
		{"disabled", map[string]interface{}{"ech": map[string]interface{}{"enabled": false}}, true, nil},
		{"enabled with key", map[string]interface{}{"ech": map[string]interface{}{
			"enabled": true,
			"key":     "-----BEGIN ECH KEYS-----\nABCD\n-----END ECH KEYS-----\n",
		}}, false, []string{"-----BEGIN ECH KEYS-----\nABCD\n-----END ECH KEYS-----\n"}},
		{"enabled with key_path", map[string]interface{}{"ech": map[string]interface{}{
			"enabled":  true,
			"key_path": "/etc/ech/keys.pem",
		}}, false, nil},
		{"enabled no key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true}}, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractECHInbound(tt.tls)
			if tt.expectNil {
				if result != nil {
					t.Errorf("expected nil, got %v", result)
				}
				return
			}
			if result == nil {
				t.Fatal("expected non-nil result")
			}
			if result["enabled"] != true {
				t.Errorf("expected enabled=true, got %v", result["enabled"])
			}
			if tt.expectKey != nil {
				if !reflect.DeepEqual(result["key"], tt.expectKey) {
					t.Errorf("key: got %v, want %v", result["key"], tt.expectKey)
				}
			}
		})
	}
}
