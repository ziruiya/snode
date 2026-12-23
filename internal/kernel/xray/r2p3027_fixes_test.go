package xray

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

func r2p3027Base() M {
	return M{
		"tag":      "vmess-in",
		"listen":   "::",
		"port":     443,
		"protocol": "vmess",
		"streamSettings": M{
			"sockopt": M{"reusePort": true},
		},
	}
}

// F-N-16-24: buildTrojan must not mutate the caller shared NodeSpec.
func TestR2P3027TrojanDoesNotMutateNodeSpec(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "trojan", TLS: 0}
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	buildTrojan(r2p3027Base(), nc, users, kernel.TLSCert{})
	if nc.TLS != 0 {
		t.Fatalf("buildTrojan mutated caller NodeSpec: TLS = %d, want 0", nc.TLS)
	}
}

// F-N-16-29: applyStreamSettings must keep the reusePort sockopt that
// buildInbound pre-set on the base streamSettings.
func TestR2P3027StreamSettingsKeepReusePort(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "vmess", Network: "tcp"}
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	out := buildVMess(r2p3027Base(), nc, users, kernel.TLSCert{})
	ss, _ := out["streamSettings"].(M)
	sock, _ := ss["sockopt"].(M)
	if sock["reusePort"] != true {
		t.Fatalf("reusePort lost in streamSettings: %v", ss)
	}
}

// F-N-16-30 / F-N-16-36: buildHysteria keeps the pre-set reusePort
// sockopt when a cert exists, and fails closed (nil) without one.
func TestR2P3027HysteriaSockoptAndCertGate(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "hysteria", Version: 2}
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	cert := kernel.TLSCert{CertPEM: []byte("cert"), KeyPEM: []byte("key")}
	out := buildHysteria(r2p3027Base(), nc, users, cert)
	if out == nil {
		t.Fatal("hysteria inbound with cert unexpectedly nil")
	}
	ss, _ := out["streamSettings"].(M)
	sock, _ := ss["sockopt"].(M)
	if sock["reusePort"] != true {
		t.Fatalf("reusePort lost in hysteria streamSettings: %v", ss)
	}
	if got := buildHysteria(r2p3027Base(), nc, users, kernel.TLSCert{}); got != nil {
		t.Fatalf("hysteria without cert = %v, want nil (fail closed)", got)
	}
}
