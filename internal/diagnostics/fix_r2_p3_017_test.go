package diagnostics

import (
	"testing"
	"unsafe"
)

// R2-P3-017 (cluster N-06) regression tests for bounded_containers.go.
// Each test names the finding it pins; the mutation log for this batch
// records which of these fail when the corresponding fix is reverted.

// F-N-06-03: arithmetic key sequences whose stride equals the capacity
// must not all land on one start slot.
func TestR2P3017IntKeyHashSpreadsArithmeticKeys(t *testing.T) {
	const capacity = 64
	seen := make(map[int]int)
	for i := 0; i < capacity; i++ {
		seen[intKeyHash(i*capacity, capacity)]++
	}
	if len(seen) < capacity/2 {
		t.Fatalf("stride==capacity keys spread over only %d/%d start slots", len(seen), capacity)
	}
	// Functional side: a table full of stride keys stays fully usable.
	tab := newIntOpenTable[int](capacity)
	for i := 0; i < capacity; i++ {
		if !tab.Set(i*capacity, i) {
			t.Fatalf("Set stride key %d failed", i*capacity)
		}
	}
	for i := 0; i < capacity; i++ {
		if v, ok := tab.Get(i * capacity); !ok || v != i {
			t.Fatalf("Get stride key %d = %d,%v", i*capacity, v, ok)
		}
	}
	// Negative keys hash and round-trip too.
	if h := intKeyHash(-12345, capacity); h < 0 || h >= capacity {
		t.Fatalf("intKeyHash(-12345) = %d out of range", h)
	}
	neg := newIntOpenTable[int](16)
	for _, k := range []int{-1, -16, -32, -4096} {
		if !neg.Set(k, k) {
			t.Fatalf("Set negative key %d failed", k)
		}
		if v, ok := neg.Get(k); !ok || v != k {
			t.Fatalf("Get negative key %d = %d,%v", k, v, ok)
		}
	}
	if intKeyHash(7, 0) != 0 || intKeyHash(7, -2) != 0 {
		t.Fatal("intKeyHash must return 0 for non-positive capacity")
	}
}

// F-N-06-04 / F-N-06-05: Range(nil) on a non-empty table must be a no-op,
// not a nil-function-call panic.
func TestR2P3017RangeNilCallback(t *testing.T) {
	it := newIntOpenTable[int](8)
	it.Set(1, 10)
	it.Range(nil) // must not panic

	st := newSessionOpenTable[int](8)
	st.Set(&Session{}, 10)
	st.Range(nil) // must not panic
}

// F-N-06-08: saturatingCost must never return a negative charge, nor a
// positive charge fabricated from two negative inputs.
func TestR2P3017SaturatingCostNegativeInputs(t *testing.T) {
	for _, tc := range [][2]int{{-5, 10}, {5, -10}, {-5, -10}, {0, 10}, {10, 0}, {-1, -1}} {
		if got := saturatingCost(tc[0], tc[1]); got != 0 {
			t.Fatalf("saturatingCost(%d,%d) = %d, want 0", tc[0], tc[1], got)
		}
	}
	if got := saturatingCost(3, 4); got != 12 {
		t.Fatalf("saturatingCost(3,4) = %d, want 12", got)
	}
	const maxInt = int(^uint(0) >> 1)
	if got := saturatingCost(maxInt, 2); got != maxInt {
		t.Fatalf("saturatingCost(maxInt,2) = %d, want saturation at maxInt", got)
	}
}

// F-N-06-09 / F-N-06-10: Repack must not silently drop entries even when
// the recorded length understates the occupied slots (the state the old
// code's clamp trusted blindly).
func TestR2P3017RepackRecoversWhenLengthUnderstates(t *testing.T) {
	it := newIntOpenTable[int](16)
	for i := 0; i < 10; i++ {
		it.Set(i, i*2)
	}
	it.length = 1 // corrupted bookkeeping: 10 occupied slots, length says 1
	got := it.Repack(4)
	if got.Len() != 10 {
		t.Fatalf("int Repack Len = %d, want 10 (entries silently lost)", got.Len())
	}
	for i := 0; i < 10; i++ {
		if v, ok := got.Get(i); !ok || v != i*2 {
			t.Fatalf("int Repack lost key %d", i)
		}
	}

	st := newSessionOpenTable[int](16)
	sessions := make([]*Session, 10)
	for i := range sessions {
		sessions[i] = &Session{}
		st.Set(sessions[i], i)
	}
	st.length = 1
	gotS := st.Repack(4)
	if gotS.Len() != 10 {
		t.Fatalf("session Repack Len = %d, want 10 (entries silently lost)", gotS.Len())
	}
	for i, sess := range sessions {
		if v, ok := gotS.Get(sess); !ok || v != i {
			t.Fatalf("session Repack lost session %d", i)
		}
	}
}

// F-N-06-11: a nil *Session key is rejected by Set and never found or
// deleted; Range therefore never hands a nil key to a callback.
func TestR2P3017SessionNilKeyRejected(t *testing.T) {
	st := newSessionOpenTable[int](8)
	if st.Set(nil, 1) {
		t.Fatal("Set(nil) succeeded")
	}
	if _, ok := st.Get(nil); ok {
		t.Fatal("Get(nil) found a key")
	}
	if st.Delete(nil) {
		t.Fatal("Delete(nil) succeeded")
	}
	if st.Len() != 0 {
		t.Fatalf("Len = %d after nil-key attempts, want 0", st.Len())
	}
	real := &Session{}
	if !st.Set(real, 7) {
		t.Fatal("Set(real session) failed")
	}
	st.Range(func(key *Session, _ int) bool {
		if key == nil {
			t.Fatal("Range handed a nil key to the callback")
		}
		return true
	})
}

// F-N-06-12 (semantic pin): Cost charges slot storage only — the value
// header per slot — even when V is a reference-shaped type like string.
// Referenced heap bytes are deliberately out of scope (owners layer
// per-entry charges); this test locks the documented formula.
func TestR2P3017CostCountsSlotStorageOnly(t *testing.T) {
	const capacity = 4
	want := capacity * (int(unsafe.Sizeof(int(0))) + int(unsafe.Sizeof("")) + 2)
	if got := intOpenTableCost[string](capacity); got != want {
		t.Fatalf("intOpenTableCost[string](%d) = %d, want slot-only %d", capacity, got, want)
	}
	tab := newIntOpenTable[string](capacity)
	tab.Set(1, "a string whose bytes live on the heap and are not charged")
	if got := tab.Cost(); got != want {
		t.Fatalf("intOpenTable[string].Cost() = %d, want slot-only %d", got, want)
	}
}
