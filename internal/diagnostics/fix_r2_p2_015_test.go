package diagnostics

import "testing"

// R2-P2-015 / F-N-06-01: intOpenTable.Repack must validate nextCapacity
// against the budget ceiling BEFORE allocating. An anomalous capacity
// must neither panic (makeslice) nor allocate beyond the global
// forensic budget, and must never lose live entries.
func TestR2P2015IntRepackHugeCapacityClampedToBudget(t *testing.T) {
	it := newIntOpenTable[int](16)
	for i := 0; i < 10; i++ {
		it.Set(i, i*2)
	}
	const huge = int(^uint(0) >> 2)
	out := it.Repack(huge) // must not panic / OOM
	if out == nil {
		t.Fatal("Repack returned nil")
	}
	if out.Len() != 10 {
		t.Fatalf("Repack Len=%d, want 10 (entries lost)", out.Len())
	}
	for i := 0; i < 10; i++ {
		if v, ok := out.Get(i); !ok || v != i*2 {
			t.Fatalf("Repack lost key %d", i)
		}
	}
	if out.Capacity() >= huge {
		t.Fatalf("Repack capacity %d was not clamped", out.Capacity())
	}
	if cost := out.Cost(); cost > ForensicMemoryBudget {
		t.Fatalf("Repack allocated Cost=%d over budget %d", cost, ForensicMemoryBudget)
	}
	if want := maxIntOpenTableCapacity[int](); out.Capacity() != want {
		t.Fatalf("Repack capacity=%d, want budget ceiling %d", out.Capacity(), want)
	}
}

// R2-P2-015 / F-N-06-01: the ceiling is cost-based, so a large value
// type lowers the maximum capacity accordingly.
func TestR2P2015IntRepackCeilingUsesValueCost(t *testing.T) {
	type bigValue struct{ blob [512]byte }
	it := newIntOpenTable[bigValue](4)
	it.Set(1, bigValue{})
	out := it.Repack(int(^uint(0) >> 2))
	if cost := out.Cost(); cost > ForensicMemoryBudget {
		t.Fatalf("big-value Repack Cost=%d over budget %d", cost, ForensicMemoryBudget)
	}
	if _, ok := out.Get(1); !ok {
		t.Fatal("big-value Repack lost entry")
	}
	if maxIntOpenTableCapacity[bigValue]() >= maxIntOpenTableCapacity[int]() {
		t.Fatal("larger value type must lower the capacity ceiling")
	}
}

// R2-P2-015 / F-N-06-01: in-budget targets are honored exactly and the
// no-loss floor still applies.
func TestR2P2015IntRepackInBudgetHonored(t *testing.T) {
	it := newIntOpenTable[int](16)
	for i := 0; i < 10; i++ {
		it.Set(i, i)
	}
	if got := it.Repack(64).Capacity(); got != 64 {
		t.Fatalf("Repack(64) capacity=%d, want 64", got)
	}
	if got := it.Repack(4); got.Len() != 10 || got.Capacity() < 10 {
		t.Fatalf("Repack(4) Len=%d cap=%d, want all 10 entries kept", got.Len(), got.Capacity())
	}
}

// R2-P2-015 / F-N-06-02: sessionOpenTable.Repack has the same defect
// in independent code and gets the same pre-allocation ceiling check.
func TestR2P2015SessionRepackHugeCapacityClampedToBudget(t *testing.T) {
	st := newSessionOpenTable[int](16)
	sessions := make([]*Session, 10)
	for i := range sessions {
		sessions[i] = &Session{}
		st.Set(sessions[i], i)
	}
	const huge = int(^uint(0) >> 2)
	out := st.Repack(huge) // must not panic / OOM
	if out == nil {
		t.Fatal("session Repack returned nil")
	}
	if out.Len() != 10 {
		t.Fatalf("session Repack Len=%d, want 10 (entries lost)", out.Len())
	}
	for i, sess := range sessions {
		if v, ok := out.Get(sess); !ok || v != i {
			t.Fatalf("session Repack lost session %d", i)
		}
	}
	if out.Capacity() >= huge {
		t.Fatalf("session Repack capacity %d was not clamped", out.Capacity())
	}
	if cost := out.Cost(); cost > ForensicMemoryBudget {
		t.Fatalf("session Repack allocated Cost=%d over budget %d", cost, ForensicMemoryBudget)
	}
	if want := maxSessionOpenTableCapacity[int](); out.Capacity() != want {
		t.Fatalf("session Repack capacity=%d, want budget ceiling %d", out.Capacity(), want)
	}
}

// R2-P2-015 / F-N-06-02: in-budget session targets honored, floor kept.
func TestR2P2015SessionRepackInBudgetHonored(t *testing.T) {
	st := newSessionOpenTable[int](16)
	sessions := make([]*Session, 10)
	for i := range sessions {
		sessions[i] = &Session{}
		st.Set(sessions[i], i)
	}
	if got := st.Repack(64).Capacity(); got != 64 {
		t.Fatalf("session Repack(64) capacity=%d, want 64", got)
	}
	if got := st.Repack(4); got.Len() != 10 || got.Capacity() < 10 {
		t.Fatalf("session Repack(4) Len=%d cap=%d, want all 10 entries kept", got.Len(), got.Capacity())
	}
}
