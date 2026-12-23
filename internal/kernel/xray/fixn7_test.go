package xray

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/panel"
)

// F-N-14-65 regression: UDP sessions count toward the device limit.
// F-N-17-24: this previously called checkDeviceLimit directly with an
// isTCP=false argument the implementation never read, so the real
// identifyAndCheck path (session context in, destination network
// considered) was untested. It now drives identifyAndCheck with a UDP
// destination and a session inbound, i.e. the production entry point.
func TestLimitDispatcher_UDPCountsTowardDeviceLimit(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})
	dest := net.UDPDestination(net.ParseAddress("8.8.8.8"), 53)
	ctxFrom := func(ip string) context.Context {
		return session.ContextWithInbound(context.Background(), &session.Inbound{
			Source: net.TCPDestination(net.ParseAddress(ip), 12345),
			User:   &protocol.MemoryUser{Email: email},
		})
	}
	if _, _, err := ld.identifyAndCheck(ctxFrom("1.1.1.1"), dest); err != nil {
		t.Fatalf("first UDP IP should be allowed, got %v", err)
	}
	if _, _, err := ld.identifyAndCheck(ctxFrom("2.2.2.2"), dest); err == nil {
		t.Fatal("second UDP IP should be rejected at limit 1")
	}
	ld.delConn(email, "1.1.1.1")
	if _, _, err := ld.identifyAndCheck(ctxFrom("2.2.2.2"), dest); err != nil {
		t.Fatalf("after delConn the second UDP IP should be allowed, got %v", err)
	}
}

// F-N-14-58 regression: gaining a limit migrates live unlimited
// connections into the limited table.
func TestLimitDispatcher_UpdateLimitsMigratesLiveConns(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil)
	if ld.checkDeviceLimit(email, "1.1.1.1") {
		t.Fatal("unlimited conn should be allowed")
	}
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})
	if !ld.checkDeviceLimit(email, "2.2.2.2") {
		t.Fatal("migrated live conn must count against the new limit of 1")
	}
	// Losing the limit migrates back.
	ld.UpdateLimits(map[string]int{email: 1}, nil)
	if ld.checkDeviceLimit(email, "2.2.2.2") {
		t.Fatal("unlimited again: should be allowed")
	}
}

// F-N-14-19 regression: a non-blackhole outbound squatting on "block"
// must not receive the private-network rule.
func TestBuildConfig_BlockGuardTag(t *testing.T) {
	kcfg := config.KernelConfig{LogLevel: "info", CustomOutbound: []map[string]any{{"tag": "block", "protocol": "freedom"}}}
	nc := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	routing := cfg["routing"].(M)
	rules := routing["rules"].([]M)
	found := false
	for _, r := range rules {
		if _, isIP := r["ip"]; isIP && r["outboundTag"] == "block-guard" {
			found = true
		}
		if _, isIP := r["ip"]; isIP && r["outboundTag"] == "block" {
			t.Fatal("private-network rule still points at the squatted block tag")
		}
	}
	if !found {
		t.Fatal("private-network rule should use block-guard when block is squatted")
	}
}

// F-N-14-28 regression: SS2022 chacha20 keeps a single client.
func TestBuildShadowsocks_SS2022ChachaSingleUser(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: "2022-blake3-chacha20-poly1305", ServerKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
	base := M{}
	buildShadowsocks(base, nc, testUsers)
	settings := base["settings"].(M)
	clients := settings["clients"].([]M)
	if len(clients) != 1 {
		t.Fatalf("chacha20 SS2022 clients = %d, want 1", len(clients))
	}
}

// F-N-14-30 regression: HTTP inbound with no users is not built.
func TestBuildHTTP_NoUsersFailsClosed(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "http"}
	if got := buildHTTP(M{}, nc, nil, kernel.TLSCert{}); got != nil {
		t.Fatalf("buildHTTP with no users = %v, want nil (no inbound)", got)
	}
}
