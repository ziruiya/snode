package diagnostics

import (
	"time"
	"unsafe"
)

// intOpenTable is a fixed-capacity open-addressing table.  Capacity is the
// public length of its backing arrays and deletion never changes it.
//
// intOpenTable is NOT safe for concurrent use: no method takes a lock and
// Set/Delete perform compound writes across the four backing slices and
// the length field.  Every owner serialises access externally — the
// Collector under its mu for the forensic tables, the channel queue under
// q.mu for the node/position tables — and audit helpers state the same
// requirement (see auditCollectorMemoryByClass).  Never share a table
// across goroutines without equivalent external serialisation.
type intOpenTable[V any] struct {
	keys     []int
	values   []V
	occupied []bool
	deleted  []bool
	length   int
}

func newIntOpenTable[V any](capacity int) *intOpenTable[V] {
	if capacity < 1 {
		capacity = 1
	}
	return &intOpenTable[V]{keys: make([]int, capacity), values: make([]V, capacity), occupied: make([]bool, capacity), deleted: make([]bool, capacity)}
}

// saturatingCost multiplies a per-slot size by a capacity, saturating at
// maxInt instead of overflowing: budget reservations take caller-supplied
// capacities and a wrapped (negative) charge would defeat the ceiling.
// Non-positive inputs charge zero: a negative capacity or per-slot size
// has no allocation meaning, and returning a negative product would hand
// the budget a credit instead of a charge (two negatives would even
// fabricate a positive charge for an allocation that cannot exist).
func saturatingCost(capacity, perSlot int) int {
	const maxInt = int(^uint(0) >> 1)
	if capacity <= 0 || perSlot <= 0 {
		return 0
	}
	if capacity > maxInt/perSlot {
		return maxInt
	}
	return capacity * perSlot
}

// intOpenTableCost computes Cost() for a table of the given capacity
// without allocating it, so callers can RESERVE before allocating.
//
// The charge is SLOT STORAGE ONLY: per slot it counts the key, the value
// header (unsafe.Sizeof of V) and the two flag bytes.  Heap memory that a
// value merely references — string/slice/map bodies, pointees of pointer
// values — is NOT included and cannot be derived from V alone; owners
// that need it layer per-entry charges on top (the forensic budget does:
// forensicSessionCharge/forensicCountsCharge per live entry, and
// auditCollectorMemoryByClass adds pointee sizes explicitly).
func intOpenTableCost[V any](capacity int) int {
	if capacity < 1 {
		capacity = 1
	}
	perSlot := int(unsafe.Sizeof(int(0))) + int(unsafe.Sizeof(*new(V))) + 2
	return saturatingCost(capacity, perSlot)
}

// sessionOpenTableCost is the no-allocation Cost() counterpart, with the
// same slot-storage-only accounting scope as intOpenTableCost.
func sessionOpenTableCost[V any](capacity int) int {
	if capacity < 1 {
		capacity = 1
	}
	perSlot := int(unsafe.Sizeof((*Session)(nil))) + int(unsafe.Sizeof(*new(V))) + 2
	return saturatingCost(capacity, perSlot)
}

// maxIntOpenTableCapacity is the largest intOpenTable capacity whose
// Cost fits inside the global forensic memory budget. Repack validates
// a caller-supplied target against this ceiling BEFORE allocating
// (F-N-06-01): previously Repack only clamped the target from below and
// handed an arbitrary nextCapacity straight to make, so an anomalous
// capacity could panic makeslice or OOM the process, bypassing the
// reserve-before-allocate discipline the Cost helpers exist for.
func maxIntOpenTableCapacity[V any]() int {
	perSlot := int(unsafe.Sizeof(int(0))) + int(unsafe.Sizeof(*new(V))) + 2
	if perSlot <= 0 {
		return 1
	}
	if maxCap := ForensicMemoryBudget / perSlot; maxCap >= 1 {
		return maxCap
	}
	return 1
}

// maxSessionOpenTableCapacity is the sessionOpenTable counterpart
// (F-N-06-02).
func maxSessionOpenTableCapacity[V any]() int {
	perSlot := int(unsafe.Sizeof((*Session)(nil))) + int(unsafe.Sizeof(*new(V))) + 2
	if perSlot <= 0 {
		return 1
	}
	if maxCap := ForensicMemoryBudget / perSlot; maxCap >= 1 {
		return maxCap
	}
	return 1
}

func (t *intOpenTable[V]) Len() int {
	if t == nil {
		return 0
	}
	return t.length
}

func (t *intOpenTable[V]) Capacity() int {
	if t == nil {
		return 0
	}
	return len(t.keys)
}

// Cost returns the table's slot-storage charge; see intOpenTableCost for
// the accounting scope (referenced heap memory is not included).
func (t *intOpenTable[V]) Cost() int {
	if t == nil {
		return 0
	}
	return len(t.keys)*int(unsafe.Sizeof(int(0))) +
		len(t.values)*int(unsafe.Sizeof(*new(V))) +
		len(t.occupied) + len(t.deleted)
}

// intKeyHash mixes an int key before reducing it modulo the capacity.
// A bare uint(key)%capacity start index collapses every arithmetic key
// sequence whose stride is a multiple of the capacity onto one start
// slot, degrading linear probing to O(n^2); the xor-shift/multiply mix
// (the same construction as pointerHash) spreads such sequences across
// the table.  Get/Set/Delete must all use this one function.
func intKeyHash(key, capacity int) int {
	if capacity <= 0 {
		return 0
	}
	h := uint64(uint(key))
	h ^= h >> 16
	h *= 0x9E3779B97F4A7C15
	h ^= h >> 29
	return int(h % uint64(capacity))
}

func (t *intOpenTable[V]) Get(key int) (V, bool) {
	var zero V
	if t == nil || len(t.keys) == 0 {
		return zero, false
	}
	i := intKeyHash(key, len(t.keys))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return zero, false
		}
		if t.keys[j] == key {
			return t.values[j], true
		}
	}
	return zero, false
}

func (t *intOpenTable[V]) Set(key int, value V) bool {
	if t == nil || len(t.keys) == 0 {
		return false
	}
	i := intKeyHash(key, len(t.keys))
	firstDeleted := -1
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			if firstDeleted < 0 {
				firstDeleted = j
			}
			continue
		}
		if !t.occupied[j] {
			slot := j
			if firstDeleted >= 0 {
				slot = firstDeleted
			}
			t.keys[slot], t.values[slot], t.occupied[slot], t.deleted[slot] = key, value, true, false
			t.length++
			return true
		}
		if t.keys[j] == key {
			t.values[j] = value
			return true
		}
	}
	if firstDeleted >= 0 {
		t.keys[firstDeleted], t.values[firstDeleted], t.occupied[firstDeleted], t.deleted[firstDeleted] = key, value, true, false
		t.length++
		return true
	}
	return false
}

func (t *intOpenTable[V]) Delete(key int) bool {
	if t == nil || len(t.keys) == 0 {
		return false
	}
	i := intKeyHash(key, len(t.keys))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return false
		}
		if t.keys[j] == key {
			var zero V
			t.keys[j], t.values[j], t.occupied[j] = 0, zero, false
			t.deleted[j] = true
			t.length--
			return true
		}
	}
	return false
}

// Range visits every occupied slot in slot order until fn returns false.
// A nil fn is a no-op.  fn must NOT call Set or Delete on the same table:
// Range reads the shared backing arrays directly, so mutating the table
// from inside the callback makes visitation unpredictable (entries may
// be skipped, repeated, or read after deletion).  Callers that need to
// mutate collect the entries first and apply the changes afterwards —
// the pattern the channel queue pruning already follows.
func (t *intOpenTable[V]) Range(fn func(int, V) bool) {
	if t == nil || fn == nil {
		return
	}
	for i, occupied := range t.occupied {
		if occupied && !fn(t.keys[i], t.values[i]) {
			return
		}
	}
}

func (t *intOpenTable[V]) Repack(nextCapacity int) *intOpenTable[V] {
	// F-N-06-01: validate the target against the budget ceiling before
	// allocating. Growth beyond the largest capacity whose Cost fits
	// the global forensic budget is clamped to that ceiling; callers
	// that need a bigger table must fail at their own reserve step
	// (as compactForensicSessions does) instead of allocating here.
	if maxCap := maxIntOpenTableCapacity[V](); nextCapacity > maxCap {
		nextCapacity = maxCap
	}
	// Repack must never lose entries: a target capacity below the live
	// length would make Set fail silently for the overflow. The live
	// length wins over the ceiling: entries already held were charged
	// when their table was installed, and dropping them is worse than
	// re-allocating exactly their number.
	if t != nil && nextCapacity < t.length {
		nextCapacity = t.length
	}
	for {
		next := newIntOpenTable[V](nextCapacity)
		complete := true
		t.Range(func(key int, value V) bool {
			if !next.Set(key, value) {
				complete = false
			}
			return true
		})
		if complete {
			return next
		}
		// A Set failed even though the target was sized to the recorded
		// length, so the length field must understate the occupied
		// slots.  Grow past the source's slot count — beyond it every
		// distinct live key provably fits — and retry from scratch
		// rather than silently drop the overflow entries.
		nextCapacity = next.Capacity()*2 + 1
	}
}

// sessionOpenTable has the same explicit-capacity semantics for *Session keys.
//
// Like intOpenTable it is NOT safe for concurrent use: Set/Delete perform
// compound writes across the backing slices and the length field with no
// locking.  The sole owner (the Collector's forensic session table)
// serialises every access under the Collector's mu; do not share a table
// across goroutines without equivalent external serialisation.
type sessionOpenTable[V any] struct {
	keys     []*Session
	values   []V
	occupied []bool
	deleted  []bool
	length   int
}

func newSessionOpenTable[V any](capacity int) *sessionOpenTable[V] {
	if capacity < 1 {
		capacity = 1
	}
	return &sessionOpenTable[V]{keys: make([]*Session, capacity), values: make([]V, capacity), occupied: make([]bool, capacity), deleted: make([]bool, capacity)}
}

func (t *sessionOpenTable[V]) Capacity() int {
	if t == nil {
		return 0
	}
	return len(t.keys)
}
func (t *sessionOpenTable[V]) Len() int {
	if t == nil {
		return 0
	}
	return t.length
}

// Cost returns the table's slot-storage charge; see intOpenTableCost for
// the accounting scope (referenced heap memory is not included).
func (t *sessionOpenTable[V]) Cost() int {
	if t == nil {
		return 0
	}
	return len(t.keys)*int(unsafe.Sizeof((*Session)(nil))) +
		len(t.values)*int(unsafe.Sizeof(*new(V))) + len(t.occupied) + len(t.deleted)
}
func (t *sessionOpenTable[V]) Get(key *Session) (V, bool) {
	var zero V
	if t == nil || key == nil || len(t.keys) == 0 {
		return zero, false
	}
	i := pointerHash(key, len(t.keys))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return zero, false
		}
		if t.keys[j] == key {
			return t.values[j], true
		}
	}
	return zero, false
}

// Set rejects a nil key: a nil *Session has no identity to key on, and
// storing one would hand a nil key to Range callbacks that dereference
// it.  (pointerHash maps nil to slot 0 for Get/Delete probing safety;
// Set is where admission is decided.)
func (t *sessionOpenTable[V]) Set(key *Session, value V) bool {
	if t == nil || key == nil || len(t.keys) == 0 {
		return false
	}
	i := pointerHash(key, len(t.keys))
	firstDeleted := -1
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			if firstDeleted < 0 {
				firstDeleted = j
			}
			continue
		}
		if !t.occupied[j] {
			slot := j
			if firstDeleted >= 0 {
				slot = firstDeleted
			}
			t.keys[slot], t.values[slot], t.occupied[slot], t.deleted[slot] = key, value, true, false
			t.length++
			return true
		}
		if t.keys[j] == key {
			t.values[j] = value
			return true
		}
	}
	if firstDeleted >= 0 {
		t.keys[firstDeleted], t.values[firstDeleted], t.occupied[firstDeleted], t.deleted[firstDeleted] = key, value, true, false
		t.length++
		return true
	}
	return false
}
func (t *sessionOpenTable[V]) Delete(key *Session) bool {
	if t == nil || key == nil || len(t.keys) == 0 {
		return false
	}
	i := pointerHash(key, len(t.keys))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return false
		}
		if t.keys[j] == key {
			var zero V
			t.keys[j], t.values[j], t.occupied[j] = nil, zero, false
			t.deleted[j] = true
			t.length--
			return true
		}
	}
	return false
}

// Range visits every occupied slot in slot order until fn returns false.
// A nil fn is a no-op, and fn must NOT call Set or Delete on the same
// table (Range reads the shared backing arrays directly; see the
// intOpenTable.Range contract).
func (t *sessionOpenTable[V]) Range(fn func(*Session, V) bool) {
	if t == nil || fn == nil {
		return
	}
	for i, occupied := range t.occupied {
		if occupied && !fn(t.keys[i], t.values[i]) {
			return
		}
	}
}
func (t *sessionOpenTable[V]) Repack(next int) *sessionOpenTable[V] {
	// F-N-06-02: same pre-allocation budget-ceiling validation as
	// intOpenTable.Repack, via the session table cost basis.
	if maxCap := maxSessionOpenTableCapacity[V](); next > maxCap {
		next = maxCap
	}
	// Same no-loss guarantee as intOpenTable.Repack.
	if t != nil && next < t.length {
		next = t.length
	}
	for {
		nextTable := newSessionOpenTable[V](next)
		complete := true
		t.Range(func(key *Session, value V) bool {
			if !nextTable.Set(key, value) {
				complete = false
			}
			return true
		})
		if complete {
			return nextTable
		}
		// Same grow-and-retry as intOpenTable.Repack: never drop an
		// entry because the recorded length understated the table.
		next = nextTable.Capacity()*2 + 1
	}
}

func pointerHash(key *Session, capacity int) int {
	if key == nil || capacity <= 0 {
		return 0
	}
	// Heap pointers are at least 16-byte aligned, so the raw address
	// modulo a small capacity clusters every key into a few slots.
	// Mix the high bits down before reducing.
	h := uint64(uintptr(unsafe.Pointer(key)))
	h ^= h >> 16
	h *= 0x9E3779B97F4A7C15
	h ^= h >> 29
	return int(h % uint64(capacity))
}

func intTimeCost(t *intOpenTable[time.Time]) int {
	if t == nil {
		return 0
	}
	return t.Cost()
}
