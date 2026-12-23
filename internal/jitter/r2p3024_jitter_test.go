package jitter

import (
	"math"
	"testing"
	"time"
)

// F-N-13-02: RandomizedCap near the Duration ceiling must stay within
// [0.75*max, MaxInt64] and never go negative (old code: max*3 overflowed).
func TestR2P3024RandomizedCapHugeNoOverflow(t *testing.T) {
	for _, max := range []time.Duration{time.Duration(math.MaxInt64), time.Duration(math.MaxInt64) - 1, 1 << 62} {
		lo := max - max/4
		for i := 0; i < 200; i++ {
			got := RandomizedCap(max)
			if got < lo || got < 0 {
				t.Fatalf("RandomizedCap(%d) = %d, below lo %d", max, got, lo)
			}
		}
	}
	// Normal range sanity: [45s, 75s] for 60s.
	for i := 0; i < 200; i++ {
		got := RandomizedCap(60 * time.Second)
		if got < 45*time.Second || got > 75*time.Second {
			t.Fatalf("RandomizedCap(60s) = %v out of [45s,75s]", got)
		}
	}
}

// F-N-13-03: NewTicker with a non-positive interval must not busy-spin
// (old code: Periodic passed d<=0 through, NewTimer fired immediately
// in a hot loop). With the clamp, no tick arrives within 100ms.
func TestR2P3024NewTickerNonPositiveDoesNotSpin(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		tk := NewTicker(d)
		select {
		case <-tk.C:
			t.Fatalf("NewTicker(%v) ticked within 100ms (busy-spin)", d)
		case <-time.After(100 * time.Millisecond):
		}
		tk.Stop()
	}
}
