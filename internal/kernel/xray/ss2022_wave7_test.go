package xray

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// Wave7-T2C SS2022 dual-side derivation (F-N-16-25, linked to
// F-N-13-30): the xray per-user password must use the identical
// formula as sing-box — base64(SHA-256(ServerKey + ":" + UUID)
// truncated to the method key size) — so the two kernels on one node
// never diverge, and neither uses raw UUID truncation.

func TestWave7SS2022DerivedUserKey(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol:  "shadowsocks",
		Cipher:    "2022-blake3-aes-128-gcm",
		ServerKey: "base64serverkey==",
	}
	users := []model.UserSpec{{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}}
	inbound := buildInbound(nc, users, kernel.TLSCert{})
	settings, ok := inbound["settings"].(M)
	if !ok {
		t.Fatalf("settings missing: %v", inbound)
	}
	clients, ok := settings["clients"].([]M)
	if !ok || len(clients) != 1 {
		t.Fatalf("clients missing: %v", settings["clients"])
	}
	got := clients[0]["password"]

	sum := sha256.Sum256([]byte("base64serverkey==:aaaaaaaa-1111-2222-3333-444444444444"))
	want := base64.StdEncoding.EncodeToString(sum[:16])
	if got != want {
		t.Fatalf("derived user key = %v, want %v (must equal sing-box derivation)", got, want)
	}
	raw := make([]byte, 16)
	copy(raw, "aaaaaaaa-1111-2222-3333-444444444444")
	if got == base64.StdEncoding.EncodeToString(raw) {
		t.Fatal("password still derived from raw UUID bytes")
	}
}

func TestWave7SS2022NoTailCollision(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol:  "shadowsocks",
		Cipher:    "2022-blake3-aes-128-gcm",
		ServerKey: "base64serverkey==",
	}
	users := []model.UserSpec{
		{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"},
		{ID: 2, UUID: "aaaaaaaa-1111-2222-9999-999999999999"},
	}
	inbound := buildInbound(nc, users, kernel.TLSCert{})
	settings := inbound["settings"].(M)
	clients := settings["clients"].([]M)
	if len(clients) != 2 {
		t.Fatalf("clients = %d, want 2", len(clients))
	}
	if clients[0]["password"] == clients[1]["password"] {
		t.Fatalf("tail-differing UUIDs collide: %v", clients[0]["password"])
	}
}
