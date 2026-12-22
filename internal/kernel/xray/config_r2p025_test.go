package xray

import (
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// R2-P2-025 / F-N-16-23: the private-range block must cover the ranges
// the audit found missing.
func TestR2P025PrivateBlockCoversMissingRanges(t *testing.T) {
	routing := buildRoutingWithBlockTag(nil, nil, nil, nil, "block")
	rules := routing["rules"].([]M)
	if len(rules) == 0 {
		t.Fatal("no routing rules")
	}
	ips, _ := rules[0]["ip"].([]string)
	want := []string{
		"0.0.0.0/8",
		"240.0.0.0/4",
		"192.0.2.0/24",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"::/128",
	}
	have := map[string]bool{}
	for _, ip := range ips {
		have[ip] = true
	}
	for _, w := range want {
		if !have[w] {
			t.Errorf("private block missing %s (have %v)", w, ips)
		}
	}
}

// R2-P2-025 / F-N-16-24: buildTrojan must not mutate the caller's
// shared NodeSpec when it forces TLS on.
func TestR2P025BuildTrojanDoesNotMutateNodeSpec(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "trojan", TLS: 0}
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	base := M{"tag": "trojan-in", "port": 443, "listen": "0.0.0.0"}
	out := buildTrojan(base, nc, users, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if nc.TLS != 0 {
		t.Fatalf("buildTrojan mutated caller NodeSpec: TLS=%d, want 0", nc.TLS)
	}
	ss, _ := out["streamSettings"].(M)
	if ss == nil || ss["security"] != "tls" {
		t.Fatalf("expected forced TLS stream settings, got %v", out["streamSettings"])
	}
}

// R2-P2-025 / F-N-16-26: all match dimensions of one custom route rule
// must land in a single field rule (AND), not be split into
// independent rules (OR).
func TestR2P025CompileCustomRouteRuleIsConjunction(t *testing.T) {
	rule := model.CustomRouteRule{
		Name: "and-rule",
		Match: model.RouteMatch{
			Domains:     []string{"full.example.com"},
			Ports:       []string{"443"},
			Networks:    []string{"tcp"},
			SourceCIDRs: []string{"192.168.1.0/24"},
			SourcePorts: []string{"1000-1002"},
			IPCIDRs:     []string{"203.0.113.0/24"},
		},
		Action: model.RouteAction{Type: "route", Target: "warp-jp"},
	}
	compiled := compileCustomRouteRule(rule)
	if len(compiled) != 1 {
		t.Fatalf("expected exactly 1 combined field rule, got %d: %v", len(compiled), compiled)
	}
	r := compiled[0]
	if r["outboundTag"] != "warp-jp" {
		t.Errorf("outboundTag = %v", r["outboundTag"])
	}
	if _, ok := r["domain"]; !ok {
		t.Error("combined rule missing domain dimension")
	}
	if _, ok := r["ip"]; !ok {
		t.Error("combined rule missing ip dimension")
	}
	if r["port"] != "443" {
		t.Errorf("port = %v", r["port"])
	}
	if r["network"] != "tcp" {
		t.Errorf("network = %v", r["network"])
	}
	if _, ok := r["source"]; !ok {
		t.Error("combined rule missing source dimension")
	}
	if r["sourcePort"] != "1000-1002" {
		t.Errorf("sourcePort = %v", r["sourcePort"])
	}
}

// R2-P2-025 / F-N-16-27: a panel-supplied key_path must never cause
// the node to read a local file into echServerKeys, and non-PEM /
// non-base64 content must never be passed through verbatim.
func TestR2P025ECHKeyPathNotReadAndGarbageNotPassedThrough(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret.txt")
	content := "TOP-SECRET-FILE-CONTENT-not-base64!!"
	if err := os.WriteFile(secret, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tls := map[string]interface{}{
		"ech": map[string]interface{}{"enabled": true, "key_path": secret},
	}
	if got := extractECHServerKeys(tls); got != "" {
		t.Fatalf("key_path must not be read into echServerKeys, got %q", got)
	}
	if got := echPEMToBase64([]byte(content)); got != "" {
		t.Fatalf("non-PEM non-base64 content must not pass through, got %q", got)
	}
	// Canonical base64 and proper PEM still work.
	raw := "AAQDQKDIAAMD"
	if got := echPEMToBase64([]byte(raw)); got != raw {
		t.Errorf("canonical base64 passthrough broken: got %q", got)
	}
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: rawBytes}))
	if got := echPEMToBase64([]byte(pemStr)); got != base64.StdEncoding.EncodeToString(rawBytes) {
		t.Errorf("PEM path broken: got %q", got)
	}
	if strings.Contains(content, "SECRET") != true {
		t.Fatal("test fixture broken")
	}
}
