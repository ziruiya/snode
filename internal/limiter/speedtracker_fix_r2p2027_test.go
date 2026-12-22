package limiter

// Regression test for fix-round2 batch R2-P2-027 (audit batch N-18),
// F-N-18-18: SetLogCallback raced with UpdateBuckets' read of the
// callback. Meaningful under -race: the pre-fix code reports a data
// race on logFunc; the guarded code is clean. The callback also
// calls back into the tracker, pinning that it is invoked without
// the callback lock held.

import (
	"sync"
	"testing"

	"github.com/ziruiya/xboard-node/internal/model"
)

func TestSpeedTrackerSetLogCallbackConcurrentWithUpdateBuckets(t *testing.T) {
	l := New()
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimitBps: 102400}})
	st := NewSpeedTracker(l)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				st.SetLogCallback(func(string) { _ = st.LimitedUserCount() })
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				st.UpdateBuckets()
			}
		}()
	}
	wg.Wait()

	// The tracker must still be functional after the churn.
	st.SetLogCallback(nil)
	st.UpdateBuckets()
	if got := st.BpsLimitedUserCount(); got != 1 {
		t.Fatalf("BpsLimitedUserCount = %d, want 1", got)
	}
}
