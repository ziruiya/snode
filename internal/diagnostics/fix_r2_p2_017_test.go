package diagnostics

import (
	"net/netip"
	"testing"
	"time"
)

// Regression tests for audit round-2 batch R2-P2-017 (findings
// F-N-08-19, F-N-08-20, F-N-08-23, F-N-08-25). F-N-08-11/F-N-08-12 live
// in channel_m06_test.go (TestR3BlockedPersistCancelDoesNotSecondPersist).

var (
	r2p2017Src = netip.MustParseAddr("192.0.2.1")
	r2p2017Dst = netip.MustParseAddr("198.51.100.1")
)

func r2p2017RetiredCount(c *Collector) int {
	n := 0
	for st := c.forensicRetiredSessions; st != nil; st = st.retiredNext {
		n++
	}
	return n
}

// F-N-08-19: a rolled-back (smaller) generation must be rejected: no
// seal, no reset, no churn-baseline clear, live sessions untouched. A
// newer generation must still advance the lifecycle.
func TestR2P2017SetGenerationRollbackRejected(t *testing.T) {
	c, _ := testCollector(t) // generation 7, window pinned at testBase
	s := c.open(testBase, 1001, r2p2017Src, r2p2017Dst, false, 443)
	if s == nil {
		t.Fatal("open returned nil")
	}
	lower := uint64(3)
	c.SetGeneration(&lower)
	c.mu.Lock()
	generation, enabled, start := c.generation, c.enabled, c.start
	_, activeOK := c.active[s]
	c.mu.Unlock()
	if generation != 7 {
		t.Fatalf("generation=%d, want 7 (rollback rejected)", generation)
	}
	if !enabled {
		t.Fatal("collector disabled by rejected rollback")
	}
	if !start.Equal(testBase) {
		t.Fatalf("window start=%v, want %v (no seal+reset on rollback)", start, testBase)
	}
	if !activeOK {
		t.Fatal("active session lost on rejected rollback")
	}
	higher := uint64(8)
	c.SetGeneration(&higher)
	c.mu.Lock()
	generation = c.generation
	c.mu.Unlock()
	if generation != 8 {
		t.Fatalf("generation=%d, want 8 (forward generation must still apply)", generation)
	}
}

// F-N-08-23 (tracked open counts) and F-N-08-20 (carried session counts
// once in the new window): the forensic denominator is
// opened-plus-carried by contract.
func TestR2P2017ForensicObservedCountsOpenedAndCarried(t *testing.T) {
	c, _ := testCollector(t)
	s := c.open(testBase, 1001, r2p2017Src, r2p2017Dst, false, 443)
	if s == nil {
		t.Fatal("open returned nil")
	}
	c.mu.Lock()
	opened := c.forensicObserved
	c.mu.Unlock()
	if opened != 1 {
		t.Fatalf("forensicObserved after tracked open=%d, want 1", opened)
	}
	// Roll into the next window with the session still active: it is
	// carried, and must count once toward the new window's forensic
	// denominator (F-N-08-20).
	c.mu.Lock()
	c.reset(testBase.Add(windowSize), testBase.Add(windowSize))
	carried := c.forensicObserved
	c.mu.Unlock()
	if carried != 1 {
		t.Fatalf("forensicObserved after carry=%d, want 1 (opened-plus-carried)", carried)
	}
}

// F-N-08-23 (negative side): an open that is not admitted to forensic
// tracking (collecting disabled here; the overflow path shares the same
// forensic==nil branch) must not dilute the forensic denominator, while
// M1 counting is unchanged.
func TestR2P2017ForensicObservedIgnoresUntrackedOpen(t *testing.T) {
	c, _ := testCollector(t)
	c.SetForensicEnabled(false)
	s := c.open(testBase, 1001, r2p2017Src, r2p2017Dst, false, 443)
	if s == nil {
		t.Fatal("open returned nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.forensicObserved != 0 {
		t.Fatalf("forensicObserved=%d, want 0 for a non-collecting open", c.forensicObserved)
	}
	if c.observed != 1 {
		t.Fatalf("M1 observed=%d, want 1 (M1 counting unchanged)", c.observed)
	}
}

// F-N-08-25: closing a session that is not in the active set (duplicate
// Close / never opened) must not release its forensic session or mutate
// its target; a genuine close releases exactly once, and a second close
// does not release again.
func TestR2P2017CloseOfInactiveSessionDoesNotReleaseForensic(t *testing.T) {
	c, _ := testCollector(t)
	s := c.open(testBase, 1001, r2p2017Src, r2p2017Dst, false, 443)
	if s == nil {
		t.Fatal("open returned nil")
	}
	// Manufacture the duplicate-close state the finding describes: the
	// session is already out of the active set while its forensic state
	// is still registered.
	c.mu.Lock()
	delete(c.active, s)
	c.mu.Unlock()
	s.close(testBase.Add(time.Second), false)
	c.mu.Lock()
	if n := r2p2017RetiredCount(c); n != 0 {
		t.Fatalf("retired forensic sessions=%d, want 0 after inactive close", n)
	}
	if _, ok := c.forensicSessions.Get(s); !ok {
		t.Fatal("forensic session state was released by an inactive close")
	}
	if !s.targetValid || s.target != r2p2017Dst {
		t.Fatal("inactive close mutated session target")
	}
	c.mu.Unlock()

	s2 := c.open(testBase, 1002, r2p2017Src, r2p2017Dst, false, 443)
	if s2 == nil {
		t.Fatal("second open returned nil")
	}
	s2.close(testBase.Add(2*time.Second), false)
	s2.close(testBase.Add(3*time.Second), false)
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := r2p2017RetiredCount(c); n != 1 {
		t.Fatalf("retired forensic sessions=%d, want exactly 1 after double close", n)
	}
}
