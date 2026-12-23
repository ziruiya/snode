package xray

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/ziruiya/xboard-node/internal/limiter"
	"github.com/ziruiya/xboard-node/internal/model"
)

type countingBufWriter struct{ bytes int64 }

func (w *countingBufWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.bytes += int64(mb.Len())
	buf.ReleaseMulti(mb)
	return nil
}

// G1-R2 P0-01-R1 (xray leg, real consumer path): GPT's R1 residual
// asked for evidence against the REAL patched dispatcher writer, not
// just the manager's pointer.
//
// F-N-17-25: applyBandwidthLimit itself lives in the xray-core fork
// (app/dispatcher/default.go) and is unexported, so this test cannot
// call it; what it mirrors is exactly the fork's three-line wrap —
// fetch the limiter from the bandwidth manager once, construct a
// dispatcher.RateLimitWriter around the sink — and nothing else. The
// fork's own in-module test (app/dispatcher/ratelimit_test.go) covers
// applyBandwidthLimit itself; everything asserted below runs against
// the real manager, the real stable handle and the real fork writer
// type, so governance behaviour is not mirrored, only the wrap is.
//
// F-N-17-26: the old version classified throttling by wall-clock
// thresholds (300ms/700ms), which shared-CPU jitter flips either way.
// Throttling is now classified by context deadline instead: a governed
// write that needs ~1s of token wait is given a 200ms-deadline
// context and MUST fail with the context error (classification, not
// magnitude — a 5x margin, insensitive to load), while unthrottled
// writes simply must succeed. No elapsed-time assertions remain.
func TestRateLimitWriter_RealDispatcherPathFollowsGovernance(t *testing.T) {
	l := limiter.New()
	st := limiter.NewSpeedTracker(l)
	bm := featurebandwidth.New()
	email := userEmail(7)
	sink := &countingBufWriter{}

	setUsers := func(users []model.UserSpec) {
		l.UpdateUsers(users)
		st.UpdateBuckets()
		bm.SetUserLimiter(email, st.StableLimiter("u-7"))
	}
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})

	// Dispatch-time wrap, exactly as the fork's applyBandwidthLimit
	// does it: a nil limiter would leave the writer unwrapped; the
	// stable handle is non-nil, so the connection IS wrapped from
	// birth.
	lim := bm.GetUserLimiter(email)
	if lim == nil {
		t.Fatal("stable mode must yield a limiter at dispatch even while unlimited")
	}
	writer := &dispatcher.RateLimitWriter{Writer: sink, Limiter: lim, Context: context.Background()}

	makeMB := func(n int) buf.MultiBuffer {
		var mb buf.MultiBuffer
		for remaining := n; remaining > 0; {
			chunk := remaining
			if chunk > 8192 {
				chunk = 8192
			}
			b := buf.New()
			if _, err := b.Write(make([]byte, chunk)); err != nil {
				t.Fatalf("buffer write: %v", err)
			}
			mb = append(mb, b)
			remaining -= chunk
		}
		return mb
	}
	// write performs one write under the given context and reports
	// the error, if any.
	write := func(ctx context.Context, n int) error {
		writer.Context = ctx
		return writer.WriteMultiBuffer(makeMB(n))
	}

	// Unlimited: the write succeeds outright.
	if err := write(context.Background(), 65536); err != nil {
		t.Fatalf("unlimited write: %v", err)
	}

	// Governance activates at 102400 B/s: the first 102400 bytes ride
	// the burst and succeed; a second 102400 bytes need ~1s of token
	// wait, so under a 200ms deadline they must be refused with a
	// context error, and nothing may reach the sink.
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimitBps: 102400}})
	if err := write(context.Background(), 102400); err != nil {
		t.Fatalf("governed burst write: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	err := write(ctx, 102400)
	cancel()
	if err == nil {
		t.Fatal("governed write beyond burst succeeded under a 200ms deadline — existing writer not throttled")
	}

	// Release to the plan rate, then full release: writes succeed
	// outright again on the SAME writer object.
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimit: 100}})
	if err := write(context.Background(), 102400); err != nil {
		t.Fatalf("plan-rate write: %v", err)
	}
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})
	if err := write(context.Background(), 102400); err != nil {
		t.Fatalf("released write: %v", err)
	}

	// The deadline-refused write delivered nothing; every other write
	// delivered every byte.
	want := int64(65536 + 102400*3)
	if sink.bytes != want {
		t.Errorf("sink received %d bytes, want %d (no byte may be lost to pacing)", sink.bytes, want)
	}
}
