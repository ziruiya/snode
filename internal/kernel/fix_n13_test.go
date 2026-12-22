package kernel

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-13-13: ComputeHash must be stable for identical input and
// distinct for differing node configs and user sets.
func TestComputeHashStableAndDistinct(t *testing.T) {
	nc := &model.NodeSpec{ServerPort: 443, Protocol: "vless"}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-1"}, {ID: 2, UUID: "uuid-2"}}

	h1 := ComputeHash(nc, users)
	if h1 == "" {
		t.Fatal("ComputeHash returned empty hash")
	}
	if h2 := ComputeHash(nc, users); h2 != h1 {
		t.Fatalf("ComputeHash not stable: %q vs %q", h1, h2)
	}
	// User order must not matter (users are sorted before hashing).
	if h := ComputeHash(nc, []model.UserSpec{users[1], users[0]}); h != h1 {
		t.Fatalf("ComputeHash changed with user order: %q vs %q", h, h1)
	}
	other := &model.NodeSpec{ServerPort: 8443, Protocol: "vless"}
	if h := ComputeHash(other, users); h == h1 {
		t.Fatalf("ComputeHash identical for different node config: %q", h)
	}
	if h := ComputeHash(nc, []model.UserSpec{{ID: 1, UUID: "uuid-1"}}); h == h1 {
		t.Fatalf("ComputeHash identical for different user set: %q", h)
	}
	if h := ComputeHash(nil, nil); h == h1 {
		t.Fatalf("ComputeHash identical for nil input: %q", h)
	}
}
