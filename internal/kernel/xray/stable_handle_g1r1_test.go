package xray

import (
	"testing"

	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/ziruiya/xboard-node/internal/limiter"
	"github.com/ziruiya/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

// G1-R1 P0-01 (xray leg): the patched dispatcher's
// applyBandwidthLimit captures the *rate.Limiter pointer ONCE per
// connection (at dispatch) and wraps the connection's writer with it.
// This test reproduces that capture against the real bandwidth
// manager from the vendored Xray-core fork: the pointer obtained
// while the user is unlimited must itself start enforcing 102400 B/s
// when governance activates, follow a release to the plan rate, and
// return to unlimited on full release — all without the manager ever
// being handed a different pointer.
func TestStableHandle_DispatcherCaptureFollowsGovernance(t *testing.T) {
	l := limiter.New()
	st := limiter.NewSpeedTracker(l)
	bm := featurebandwidth.New()
	email := userEmail(7)

	setUsers := func(users []model.UserSpec) {
		l.UpdateUsers(users)
		st.UpdateBuckets()
		// F-N-17-27: this mirrors exactly ONE line of the real
		// Xray.updateBandwidthLimits (xray.go, stableFn branch):
		// bm.SetUserLimiter(email, stableFn(u.UUID)). The real
		// function needs a running core instance (it pulls the
		// bandwidth feature from it), so it cannot be driven from
		// this unit test; the mirror surface is confined to that
		// single registration call, and everything asserted below —
		// pointer stability and Limit() following governance — runs
		// against the real limiter, tracker and bandwidth manager.
		bm.SetUserLimiter(email, st.StableLimiter("u-7"))
	}

	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})
	captured := bm.GetUserLimiter(email) // what a dispatch-time wrap would hold
	if captured == nil {
		t.Fatal("stable mode must register a handle even while unlimited")
	}
	if captured.Limit() != rate.Inf {
		t.Fatalf("unlimited: captured limit = %v, want +Inf", captured.Limit())
	}

	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimitBps: 102400}})
	if bm.GetUserLimiter(email) != captured {
		t.Fatal("manager pointer changed across governance activation")
	}
	if got := int64(captured.Limit()); got != 102400 {
		t.Errorf("governed: captured limit = %d, want 102400 (existing connections must throttle)", got)
	}

	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimit: 100}})
	if got := int64(captured.Limit()); got != 12_500_000 {
		t.Errorf("released-to-plan: captured limit = %d, want 12500000", got)
	}

	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})
	if captured.Limit() != rate.Inf {
		t.Errorf("fully released: captured limit = %v, want +Inf (existing connections must stop throttling)", captured.Limit())
	}
}
