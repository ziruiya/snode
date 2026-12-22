package singbox

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/model"
)

// R2-P2-025 / F-N-16-02: AddUsers must honour a credential rotation —
// same user ID with a new UUID replaces the old credential instead of
// being silently skipped as a duplicate.
func TestR2P025AddUsersHonoursUUIDRotation(t *testing.T) {
	s, _ := batch5RunningSingBox(t)

	oldUser := model.UserSpec{ID: 7, UUID: "11111111-1111-1111-1111-111111111111"}
	if n, err := s.AddUsers([]model.UserSpec{oldUser}); err != nil || n != 1 {
		t.Fatalf("initial AddUsers = (%d, %v), want (1, nil)", n, err)
	}

	newUser := model.UserSpec{ID: 7, UUID: "22222222-2222-2222-2222-222222222222"}
	n, err := s.AddUsers([]model.UserSpec{newUser})
	if err != nil {
		t.Fatalf("rotation AddUsers err = %v", err)
	}
	if n != 1 {
		t.Fatalf("rotation AddUsers = %d, want 1 (rotated user applied)", n)
	}
	if len(s.users) != 1 || s.users[0].UUID != newUser.UUID {
		t.Fatalf("snapshot after rotation = %+v, want single user with new UUID", s.users)
	}

	// Re-adding the identical credential is a genuine duplicate.
	if n, err := s.AddUsers([]model.UserSpec{newUser}); err != nil || n != 0 {
		t.Fatalf("duplicate AddUsers = (%d, %v), want (0, nil)", n, err)
	}
}
