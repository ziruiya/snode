package singbox

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// Wave7-T2C SS2022 dual-side derivation (F-N-13-30): the per-user
// password must be base64(SHA-256(ServerKey + ":" + UUID)[:keySize]),
// never the raw UUID bytes truncated/zero-padded (the baseline
// behaviour this test discriminates against).

func wave7SS2022Users(t *testing.T, inbound M) []M {
	t.Helper()
	users, ok := inbound["users"].([]M)
	if !ok || len(users) == 0 {
		t.Fatalf("users missing: %v", inbound["users"])
	}
	return users
}

func TestWave7SS2022DerivedUserKey(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol:  "shadowsocks",
		Cipher:    "2022-blake3-aes-128-gcm",
		ServerKey: "base64serverkey==",
	}
	users := []model.UserSpec{{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}}
	inbound := buildInbound(nc, users, kernel.TLSCert{})
	got := wave7SS2022Users(t, inbound)[0]["password"]

	sum := sha256.Sum256([]byte("base64serverkey==:aaaaaaaa-1111-2222-3333-444444444444"))
	want := base64.StdEncoding.EncodeToString(sum[:16])
	if got != want {
		t.Fatalf("derived user key = %v, want %v", got, want)
	}
	// Baseline (raw UUID truncation) value must NOT be produced.
	raw := make([]byte, 16)
	copy(raw, "aaaaaaaa-1111-2222-3333-444444444444")
	if got == base64.StdEncoding.EncodeToString(raw) {
		t.Fatal("password still derived from raw UUID bytes")
	}
}

func TestWave7SS2022NoTailCollision(t *testing.T) {
	// Two UUIDs identical in the first 16 bytes but differing after
	// them collided under raw truncation; the hash derivation must
	// keep them distinct.
	nc := &model.NodeSpec{
		Protocol:  "shadowsocks",
		Cipher:    "2022-blake3-aes-128-gcm",
		ServerKey: "base64serverkey==",
	}
	users := []model.UserSpec{
		{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"},
		{ID: 2, UUID: "aaaaaaaa-1111-2222-9999-999999999999"},
	}
	got := wave7SS2022Users(t, buildInbound(nc, users, kernel.TLSCert{}))
	if got[0]["password"] == got[1]["password"] {
		t.Fatalf("tail-differing UUIDs collide: %v", got[0]["password"])
	}
}
