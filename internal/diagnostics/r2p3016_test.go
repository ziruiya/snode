package diagnostics

import (
	"math"
	"testing"
	"time"
)

// F-N-05-23: classify must not evaluate its shape heuristics on
// overflow-wrapped products/sums.
func TestR2P3016ClassifyOverflow(t *testing.T) {
	// p2p: udp*4 and small*4 overflow in plain arithmetic. With
	// saturation the ratios still hold, so the shape must classify.
	s := shape{udp: true, up: 1, down: 1, packets: math.MaxUint64, small: math.MaxUint64, in: 4, out: 4}
	if got := classify(other, s, time.Minute, 16, math.MaxInt, math.MaxInt); got != p2pShape {
		t.Fatalf("expected p2pShape for saturated p2p counts, got %v", got)
	}
	// gaming: up+down wraps to a tiny number in plain uint64 arithmetic,
	// which would fake "low total traffic". Saturated, the sum is huge
	// and the gaming shape must not trigger.
	g := shape{udp: true, up: math.MaxUint64, down: 1, regular: 3, gaps: 1}
	if got := classify(other, g, time.Minute, 4, 1, 4); got == gaming {
		t.Fatal("gaming shape triggered on wrapped up+down sum")
	}
	// Ordinary values are unaffected.
	plain := shape{udp: true, up: 100, down: 100, packets: 100, small: 90, in: 5, out: 5}
	if got := classify(other, plain, time.Minute, 20, 90, 100); got != p2pShape {
		t.Fatalf("expected p2pShape for ordinary counts, got %v", got)
	}
}
