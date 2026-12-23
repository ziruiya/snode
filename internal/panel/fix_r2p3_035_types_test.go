package panel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// F-N-24-27: formatted configs never contain secret values.
func TestFix035ConfigFormattingRedactsSecrets(t *testing.T) {
	cfg := NodeConfig{
		Protocol:     "hysteria",
		ServerPort:   443,
		ServerKey:    "SERVERKEY-SECRET",
		ObfsPassword: "OBFS-SECRET",
		CertConfig: &CertConfig{
			CertMode:   "dns",
			Domain:     "node.example.com",
			DNSEnv:     map[string]string{"CF_API_TOKEN": "CF-SECRET"},
			KeyContent: "PRIVATE-KEY-SECRET",
		},
	}
	for _, rendered := range []string{
		fmt.Sprintf("%v", cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg),
		fmt.Sprintf("%v", cfg.CertConfig), fmt.Sprintf("%#v", cfg.CertConfig),
	} {
		for _, secret := range []string{"SERVERKEY-SECRET", "OBFS-SECRET", "CF-SECRET", "PRIVATE-KEY-SECRET"} {
			if strings.Contains(rendered, secret) {
				t.Fatalf("secret %q leaked in %q", secret, rendered)
			}
		}
		if !strings.Contains(rendered, "[redacted]") {
			t.Fatalf("redaction marker missing in %q", rendered)
		}
	}
	if got := fmt.Sprintf("%v", cfg.CertConfig); !strings.Contains(got, "CF_API_TOKEN") {
		t.Fatalf("DNSEnv key names (non-secret) should be listed: %q", got)
	}
	var nilCert *CertConfig
	if got := fmt.Sprintf("%v", nilCert); got != "CertConfig{nil}" {
		t.Fatalf("nil cert format: %q", got)
	}
}

// F-N-24-28: the StringOrArray error never echoes raw input.
func TestFix035StringOrArrayErrorIsSanitized(t *testing.T) {
	var s StringOrArray
	err := json.Unmarshal([]byte(`12345`), &s)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "12345") {
		t.Fatalf("raw input echoed in error: %v", err)
	}
	err = json.Unmarshal([]byte("{\"k\":\"line1\nline2\"}"), &s)
	if err == nil {
		t.Fatal("expected error for object input")
	}
	if strings.Contains(err.Error(), "line1") || strings.Contains(err.Error(), "\n") {
		t.Fatalf("input content leaked into error: %q", err.Error())
	}
}

// F-N-24-29: GetProxyProtocol accepts bool, string and numeric encodings.
func TestFix035GetProxyProtocolEncodings(t *testing.T) {
	cases := []struct {
		name string
		val  interface{}
		want bool
	}{
		{"bool true", true, true},
		{"bool false", false, false},
		{"string true", "true", true},
		{"string TRUE", "TRUE", true},
		{"string false", "false", false},
		{"float one", float64(1), true},
		{"float zero", float64(0), false},
		{"json number one", json.Number("1"), true},
		{"bogus string", "yes-please", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nc := &NodeConfig{NetworkSettings: map[string]interface{}{"acceptProxyProtocol": tc.val}}
			if got := nc.GetProxyProtocol(); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	top := &NodeConfig{AcceptProxyProtocol: true}
	if !top.GetProxyProtocol() {
		t.Fatal("top-level flag lost")
	}
	none := &NodeConfig{}
	if none.GetProxyProtocol() {
		t.Fatal("absent flag must be false")
	}
}

// F-N-24-30: both cert field generations decode; CertConfig presence is
// the precedence signal (documented on the fields, implemented by the
// service layer).
func TestFix035DeprecatedCertFieldsDecodeAlongsideCertConfig(t *testing.T) {
	var nc NodeConfig
	err := json.Unmarshal([]byte(`{
		"protocol":"vless","server_port":443,
		"auto_tls":true,"domain":"legacy.example.com",
		"cert_config":{"cert_mode":"dns","domain":"modern.example.com"}
	}`), &nc)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if nc.CertConfig == nil || nc.CertConfig.Domain != "modern.example.com" {
		t.Fatalf("cert_config: %+v", nc.CertConfig)
	}
	if !nc.AutoTLS || nc.Domain != "legacy.example.com" {
		t.Fatalf("deprecated fields: auto_tls=%v domain=%q", nc.AutoTLS, nc.Domain)
	}
}

// F-N-24-31: CertConfig dual-name mode fallback.
func TestFix035CertConfigModeFallback(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"cert_mode only", `{"cert_mode":"http"}`, "http"},
		{"mode fallback", `{"mode":"dns"}`, "dns"},
		{"cert_mode wins", `{"cert_mode":"self","mode":"dns"}`, "self"},
		{"neither", `{"domain":"x.example.com"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c CertConfig
			if err := json.Unmarshal([]byte(tc.body), &c); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if c.CertMode != tc.want {
				t.Fatalf("mode: got %q, want %q", c.CertMode, tc.want)
			}
		})
	}
}

// F-N-24-31: HandshakeResponse settings=[] special case and object form.
func TestFix035HandshakeSettingsForms(t *testing.T) {
	var empty HandshakeResponse
	if err := json.Unmarshal([]byte(`{"websocket":{"enabled":true},"settings":[]}`), &empty); err != nil {
		t.Fatalf("settings=[]: %v", err)
	}
	if empty.Settings.PushInterval != 0 || empty.Settings.PullInterval != 0 {
		t.Fatalf("settings=[] must leave zero settings: %+v", empty.Settings)
	}
	var obj HandshakeResponse
	if err := json.Unmarshal([]byte(`{"websocket":{"enabled":true},"settings":{"push_interval":11,"pull_interval":22}}`), &obj); err != nil {
		t.Fatalf("settings object: %v", err)
	}
	if obj.Settings.PushInterval != 11 || obj.Settings.PullInterval != 22 {
		t.Fatalf("settings object: %+v", obj.Settings)
	}
}
