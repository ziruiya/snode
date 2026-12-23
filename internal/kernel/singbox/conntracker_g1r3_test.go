package singbox

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// G1-R3 P0-04-R2: GPT's deterministic scenario — WaitN refuses a
// wait that would exceed the context deadline and errors
// IMMEDIATELY, while ctx.Err() is still nil. Retrying cannot fix
// that condition, so waitForTokens returns the error after its
// no-progress retries and paceCounted must treat the chunk's
// pacing as NOT completed: the convergence callback fires (the
// production callback closes the connection). Logging alone would
// leave the connection transmitting unpaced.
func TestPaceCounted_NonCancellationFailureConverges(t *testing.T) {
	// One token per minute, burst 1: after the single initial
	// token, every further byte needs a 60s wait — far beyond the
	// 5s context deadline, so WaitN fails at once with ctx.Err()
	// still nil.
	// F-N-15-11: the previous shape (1 byte/s, 200ms deadline) let
	// scheduling delay carry the no-progress retries across the
	// deadline, flipping the failure classification to
	// cancellation. With a 60s required wait against a 5s deadline
	// the refusal is immediate and the classification cannot flip
	// unless the test goroutine stalls for seconds.
	lim := rate.NewLimiter(rate.Every(time.Minute), 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// paceCounted runs synchronously in this goroutine, so plain
	// captures are race-free.
	var calls int
	var callbackErr error
	var ctxErrAtCallback error
	start := time.Now()
	paceCounted(ctx, lim, 4096, 7, func(err error) {
		calls++
		callbackErr = err
		ctxErrAtCallback = ctx.Err()
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("paceCounted took %v — the failure must be immediate, not paced", elapsed)
	}
	if calls != 1 {
		t.Fatalf("convergence callback fired %d times, want exactly 1", calls)
	}
	if callbackErr == nil {
		t.Fatal("convergence callback received a nil error")
	}
	if ctxErrAtCallback != nil {
		t.Fatalf("ctx.Err() at callback = %v, want nil (GPT's would-exceed-deadline scenario)", ctxErrAtCallback)
	}
}

// G1-R3 P0-04-R2: ordinary context cancellation (connection
// teardown) still ends the wait quietly — no convergence callback,
// no abnormal close.
func TestPaceCounted_CancellationDoesNotConverge(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(1), 1)
	if !lim.Allow() {
		t.Fatal("drain: initial token unavailable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var calls atomic.Int64
	paceCounted(ctx, lim, 4096, 7, func(error) { calls.Add(1) })
	if calls.Load() != 0 {
		t.Fatalf("convergence callback fired %d times on cancellation, want 0", calls.Load())
	}
}

// G1-R3 P0-04-R2: a chunk that paces successfully never converges.
func TestPaceCounted_SuccessDoesNotConverge(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(1_000_000_000), 1<<20)
	var calls atomic.Int64
	paceCounted(context.Background(), lim, 4096, 7, func(error) { calls.Add(1) })
	if calls.Load() != 0 {
		t.Fatalf("convergence callback fired %d times on success, want 0", calls.Load())
	}
}

// G1-R3 P0-04-R2, CountFunc level: with the production wiring, an
// unrecoverable non-cancellation pacing failure closes the owning
// connection — while counting still completes in full (the bytes
// were already transferred by the zero-copy path; what must not
// happen is the connection carrying on unpaced).
func TestCountFunc_PacingFailureClosesConnection(t *testing.T) {
	tracker := NewConnTracker()
	// F-N-15-12: same deterministic shape as F-N-15-11 — a 60s
	// required wait against a 5s deadline fails immediately as a
	// non-cancellation error; scheduling delay before the count
	// cannot flip it onto the cancellation path (which would
	// leave the connection open and flake the assertion below).
	lim := rate.NewLimiter(rate.Every(time.Minute), 1)
	tracker.SetSpeedLimitFunc(func(string) *rate.Limiter { return lim })

	base := &testConn{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn := &trackedConn{
		Conn:    base,
		tracker: tracker,
		uuid:    "u-7",
		userID:  7,
		ctx:     ctx,
	}
	var counted atomic.Int64
	countFn := conn.makeCountFunc(&counted, true)
	countFn(4096)

	if counted.Load() != 4096 {
		t.Errorf("counted = %d, want 4096 (counting must stay complete)", counted.Load())
	}
	if !base.closed {
		t.Error("connection was not closed after an unrecoverable pacing failure")
	}
}

// G1-R3 P0-04-R2, CountFunc level: successful pacing leaves the
// connection open.
func TestCountFunc_SuccessKeepsConnectionOpen(t *testing.T) {
	tracker := NewConnTracker()
	lim := rate.NewLimiter(rate.Limit(1_000_000_000), 1<<20)
	tracker.SetSpeedLimitFunc(func(string) *rate.Limiter { return lim })

	base := &testConn{}
	conn := &trackedConn{
		Conn:    base,
		tracker: tracker,
		uuid:    "u-7",
		userID:  7,
		ctx:     context.Background(),
	}
	var counted atomic.Int64
	conn.makeCountFunc(&counted, true)(4096)
	if counted.Load() != 4096 {
		t.Errorf("counted = %d, want 4096", counted.Load())
	}
	if base.closed {
		t.Error("connection closed after successful pacing")
	}
}
