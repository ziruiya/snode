package limiter

import (
	"testing"

	"github.com/ziruiya/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

// F-N-18-17: duplicate IDs / UUIDs in one UpdateUsers call — the
// first occurrence wins and the duplicate must not silently
// overwrite the UUID→device-limit index.
func TestR2P3029UpdateUsersDuplicateUUIDFirstWins(t *testing.T) {
	l := New()
	l.UpdateUsers([]model.UserSpec{
		{ID: 1, UUID: "dup-uuid", DeviceLimit: 3},
		{ID: 2, UUID: "dup-uuid", DeviceLimit: 9},
	})
	limit, ok := l.GetDeviceLimitByUUID("dup-uuid")
	if !ok || limit != 3 {
		t.Fatalf("GetDeviceLimitByUUID(dup-uuid) = %d, %v; want 3, true (first occurrence wins)", limit, ok)
	}

	l2 := New()
	l2.UpdateUsers([]model.UserSpec{
		{ID: 1, UUID: "a", DeviceLimit: 3},
		{ID: 1, UUID: "b", DeviceLimit: 9},
	})
	limit, ok = l2.GetDeviceLimitByUUID("a")
	if !ok || limit != 3 {
		t.Fatalf("duplicate ID: GetDeviceLimitByUUID(a) = %d, %v; want 3, true", limit, ok)
	}
	if _, ok := l2.GetDeviceLimitByUUID("b"); ok {
		t.Fatal("duplicate ID: second occurrence's UUID must not enter the index")
	}
}

// F-N-18-19: HasLimits reflects the configured specs even before
// any bucket has been lazily created.
func TestR2P3029HasLimitsBeforeLazyBucketCreation(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimitBps: 102400}})
	st.UpdateBuckets()
	if !st.HasLimits() {
		t.Fatal("HasLimits = false for a limited user with no bucket yet")
	}
	if got := st.LimitedUserCount(); got != 0 {
		t.Fatalf("LimitedUserCount = %d, want 0 (no bucket created yet)", got)
	}
	// And once the limit is removed, the flag must clear again.
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1"}})
	st.UpdateBuckets()
	if st.HasLimits() {
		t.Fatal("HasLimits = true after the only limit was removed")
	}
}

// F-N-18-20: burst scales with the rate at every magnitude — a
// 1024 B/s user gets a 1024-byte burst (one second), not 64KiB
// (~64 seconds of traffic).
func TestR2P3029BucketBurstScalesWithRate(t *testing.T) {
	if got := bucketBurst(1024); got != 1024 {
		t.Fatalf("bucketBurst(1024) = %d, want 1024", got)
	}
	if got := bucketBurst(102400); got != 102400 {
		t.Fatalf("bucketBurst(102400) = %d, want 102400", got)
	}
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "slow", SpeedLimitBps: 1024}})
	st.UpdateBuckets()
	lim := st.GetLimiter("slow")
	if lim == nil {
		t.Fatal("GetLimiter(slow) = nil, want limiter")
	}
	if lim.Burst() != 1024 {
		t.Fatalf("slow user burst = %d, want 1024", lim.Burst())
	}
}

// F-N-18-21: StableLimiter resolves against the limiter's current
// user set, not the uuidMap snapshot from the last UpdateBuckets.
func TestR2P3029StableLimiterIgnoresStaleUUIDMap(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimitBps: 102400}})
	// Deliberately NO UpdateBuckets: uuidMap is still empty/stale.
	h := st.StableLimiter("u1")
	if h == nil {
		t.Fatal("StableLimiter(u1) = nil for a current user (stale uuidMap must not gate this)")
	}
	if h.Limit() != rate.Limit(102400) {
		t.Fatalf("handle limit = %v, want 102400", h.Limit())
	}
	// Remove the user, again without UpdateBuckets: no handle may
	// be minted for the removed user from the stale map.
	l.UpdateUsers([]model.UserSpec{})
	st2 := NewSpeedTracker(l)
	if got := st2.StableLimiter("u1"); got != nil {
		t.Fatal("StableLimiter(u1) returned a handle for a removed user")
	}
}

// F-N-18-22: when a user is removed, a handle captured by a live
// connection keeps the last governed rate — it must NOT be flipped
// to Inf while the connection survives.
func TestR2P3029RemovedUserHandleKeepsLastLimit(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimitBps: 102400}})
	st.UpdateBuckets()
	h := st.StableLimiter("u1")
	if h == nil || h.Limit() != rate.Limit(102400) {
		t.Fatalf("precondition: handle = %v", h)
	}
	l.UpdateUsers([]model.UserSpec{})
	st.UpdateBuckets()
	if h.Limit() == rate.Inf {
		t.Fatal("removed user's captured handle was set to Inf (unlimited) while its connection may still be live")
	}
	if h.Limit() != rate.Limit(102400) {
		t.Fatalf("removed user's handle limit = %v, want last governed rate 102400", h.Limit())
	}
}

// F-N-18-23: a nil *Limiter must not turn into a later panic.
func TestR2P3029NewSpeedTrackerNilLimiter(t *testing.T) {
	st := NewSpeedTracker(nil)
	st.UpdateBuckets() // must not panic
	if got := st.GetLimiter("nobody"); got != nil {
		t.Fatalf("GetLimiter = %v, want nil", got)
	}
	if got := st.StableLimiter("nobody"); got != nil {
		t.Fatalf("StableLimiter = %v, want nil", got)
	}
	if st.HasLimits() {
		t.Fatal("HasLimits = true for an empty substitute limiter")
	}
}
