package service

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/model"
)

// SB-GOV G1: a governance-only change (speed_limit_bps appears or is
// released) must change the user hash so the new spec is re-applied
// instead of being treated as unchanged.
func TestComputeUserHashIncludesSpeedLimitBps(t *testing.T) {
	base := []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 100}}
	governed := []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 100, SpeedLimitBps: 102400}}
	if computeUserHash(base) == computeUserHash(governed) {
		t.Error("user hash must change when speed_limit_bps is added")
	}
	released := []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 100, SpeedLimitBps: 0}}
	if computeUserHash(governed) == computeUserHash(released) {
		t.Error("user hash must change when speed_limit_bps is released")
	}
}

// F-N-29-07: the hash must also be deterministic for identical input,
// independent of user order, and sensitive to every hashed field —
// otherwise a regression in any of those properties ships silently.
func TestComputeUserHashDeterministicAndOrderIndependent(t *testing.T) {
	users := []model.UserSpec{
		{ID: 2, UUID: "u2", SpeedLimit: 50, DeviceLimit: 3},
		{ID: 1, UUID: "u1", SpeedLimit: 100, DeviceLimit: 1, SpeedLimitBps: 2048},
	}
	first := computeUserHash(users)
	for i := 0; i < 5; i++ {
		if got := computeUserHash(users); got != first {
			t.Fatalf("hash not deterministic: %q vs %q", got, first)
		}
	}
	reordered := []model.UserSpec{users[1], users[0]}
	if got := computeUserHash(reordered); got != first {
		t.Fatalf("hash depends on user order: %q vs %q", got, first)
	}
}

func TestComputeUserHashSensitiveToEveryField(t *testing.T) {
	base := []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 100, DeviceLimit: 2, SpeedLimitBps: 1024}}
	baseHash := computeUserHash(base)
	variants := map[string][]model.UserSpec{
		"ID":            {{ID: 2, UUID: "u1", SpeedLimit: 100, DeviceLimit: 2, SpeedLimitBps: 1024}},
		"UUID":          {{ID: 1, UUID: "u2", SpeedLimit: 100, DeviceLimit: 2, SpeedLimitBps: 1024}},
		"SpeedLimit":    {{ID: 1, UUID: "u1", SpeedLimit: 101, DeviceLimit: 2, SpeedLimitBps: 1024}},
		"DeviceLimit":   {{ID: 1, UUID: "u1", SpeedLimit: 100, DeviceLimit: 3, SpeedLimitBps: 1024}},
		"SpeedLimitBps": {{ID: 1, UUID: "u1", SpeedLimit: 100, DeviceLimit: 2, SpeedLimitBps: 2048}},
		"added user":    {{ID: 1, UUID: "u1", SpeedLimit: 100, DeviceLimit: 2, SpeedLimitBps: 1024}, {ID: 9, UUID: "u9"}},
		"removed user":  {},
	}
	for field, v := range variants {
		if got := computeUserHash(v); got == baseHash {
			t.Errorf("hash unchanged when %s changed", field)
		}
	}
}
