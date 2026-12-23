package limiter

import (
	"sync"
	"sync/atomic"

	"github.com/ziruiya/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

// SpeedTrackerLogCallback is called when bucket updates occur.
type SpeedTrackerLogCallback func(msg string)

// SpeedTracker manages per-user token-bucket rate limiters.
// It does NOT wrap connections itself — instead, ConnTracker consults it
// via GetLimiter to embed rate limiting in the same tracked connection
// wrapper that does byte counting.
type SpeedTracker struct {
	limiter  *Limiter
	mu       sync.RWMutex
	buckets  map[int]*rate.Limiter // userID → shared rate limiter
	handles  map[int]*rate.Limiter // userID → stable handle (never replaced; limit mirrors current spec, Inf = unlimited)
	uuidMap  map[string]int        // UUID → userID
	bpsUsers map[int]struct{}      // userIDs governed via speed_limit_bps

	// Fast-path flag: true while at least one current user spec
	// carries a speed limit. Maintained from the specs themselves
	// (UpdateBuckets) and by GetLimiter when it creates a bucket —
	// NOT from the bucket count, since buckets are built lazily and
	// a limited user may not have one yet.
	hasLimits atomic.Bool

	// Optional callback for logging. Guarded by logMu: SetLogCallback
	// writes it while UpdateBuckets reads it (F-N-18-18).
	logMu   sync.RWMutex
	logFunc SpeedTrackerLogCallback
}

// NewSpeedTracker creates a bucket manager for per-user bandwidth
// throttling. A nil Limiter is replaced with an empty one: every
// method dereferences the limiter, so accepting nil here would
// only defer the failure to a panic inside UpdateBuckets,
// GetLimiter or StableLimiter.
func NewSpeedTracker(l *Limiter) *SpeedTracker {
	if l == nil {
		l = New()
	}
	return &SpeedTracker{
		limiter:  l,
		buckets:  make(map[int]*rate.Limiter),
		handles:  make(map[int]*rate.Limiter),
		uuidMap:  make(map[string]int),
		bpsUsers: make(map[int]struct{}),
	}
}

// SetLogCallback sets the logging callback.
func (t *SpeedTracker) SetLogCallback(f SpeedTrackerLogCallback) {
	t.logMu.Lock()
	defer t.logMu.Unlock()
	t.logFunc = f
}

// UpdateBuckets updates the UUID→userID mapping and syncs existing limiters.
func (t *SpeedTracker) UpdateBuckets() {
	currentUsers := make([]model.UserSpec, 0, 32)
	t.limiter.mu.RLock()
	for _, u := range t.limiter.users {
		currentUsers = append(currentUsers, u)
	}
	t.limiter.mu.RUnlock()

	func() {
		t.mu.Lock()
		defer t.mu.Unlock()

		newUUIDMap := make(map[string]int, len(currentUsers))
		activeIDs := make(map[int]struct{}, len(currentUsers))
		newBpsUsers := make(map[int]struct{})

		for _, user := range currentUsers {
			activeIDs[user.ID] = struct{}{}
			if user.UUID != "" {
				newUUIDMap[user.UUID] = user.ID
			}

			// Update existing limiter if speed changed. The
			// governance bps field wins over the Mbps field
			// (EffectiveSpeedBps); the bucket itself is reused,
			// never rebuilt.
			if lim, ok := t.buckets[user.ID]; ok {
				if bytesPerSec := user.EffectiveSpeedBps(); bytesPerSec > 0 {
					lim.SetLimit(rate.Limit(bytesPerSec))
					lim.SetBurst(bucketBurst(bytesPerSec))
				} else {
					delete(t.buckets, user.ID)
				}
			}
			// Stable handles mirror the current spec on the SAME
			// object, so pointer-capturing consumers (xray
			// dispatcher) observe governance transitions —
			// including unlimited → limited and back — on
			// already-established connections (G1-R1 P0-01).
			if h, ok := t.handles[user.ID]; ok {
				applyHandleLimit(h, user.EffectiveSpeedBps())
			}
			if user.SpeedLimitBps > 0 {
				newBpsUsers[user.ID] = struct{}{}
			}
		}

		// Clean up buckets for removed users
		for id := range t.buckets {
			if _, ok := activeIDs[id]; !ok {
				delete(t.buckets, id)
			}
		}
		// Removed users' handles are dropped WITHOUT being set
		// unlimited: a handle captured by a still-live connection
		// keeps the user's last governed rate for the remainder of
		// that connection. Setting it to Inf first (the previous
		// behaviour) un-throttled exactly the connections of a user
		// who had just been removed, for as long as they survived.
		for id := range t.handles {
			if _, ok := activeIDs[id]; !ok {
				delete(t.handles, id)
			}
		}

		t.uuidMap = newUUIDMap
		t.bpsUsers = newBpsUsers
		// hasLimits mirrors the current SPECS: a user whose limit
		// exists but whose bucket has not been lazily created yet
		// still counts. Deriving it from len(buckets) reported
		// false for exactly those users.
		anyLimited := false
		for _, user := range currentUsers {
			if user.EffectiveSpeedBps() > 0 {
				anyLimited = true
				break
			}
		}
		t.hasLimits.Store(anyLimited)
	}()

	// Read the callback under its lock, invoke it after release:
	// callbacks may call back into the tracker (e.g.
	// LimitedUserCount) and must never observe a torn value
	// (F-N-18-18).
	t.logMu.RLock()
	logFunc := t.logFunc
	t.logMu.RUnlock()
	if logFunc != nil {
		logFunc("buckets updated")
	}
}

// bucketBurst is the single burst rule for governance/plan buckets:
// exactly one second of traffic at the governed rate. A fixed
// minimum burst (the previous 64KiB floor) contradicts the cap for
// slow users — at 1024 B/s it allowed roughly 64 seconds of traffic
// in a single burst — so the burst now scales with the rate at
// every magnitude and never exceeds four seconds of traffic.
func bucketBurst(bytesPerSec int64) int {
	if bytesPerSec <= 0 {
		return 1
	}
	return int(bytesPerSec)
}

// GetLimiter returns the rate limiter for the given user UUID, or nil if
// no limit applies. Creates limiter on-demand if not exists.
// Thread-safe.
//
// G1-R1 P1-01: the spec read, bucket creation and map insertion happen
// under ONE hold of t.mu. A concurrent UpdateBuckets either published
// its spec before this call reads it (the bucket is then created at the
// new rate) or runs after the insertion (and corrects the bucket via
// SetLimit). A bucket created from a stale spec can therefore never be
// registered after the new state has been committed.
func (t *SpeedTracker) GetLimiter(user string) *rate.Limiter {
	// Fast path: no current user spec carries a speed limit.
	if !t.hasLimits.Load() {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	uid, exists := t.uuidMap[user]
	if !exists {
		return nil
	}
	if lim, ok := t.buckets[uid]; ok {
		return lim
	}

	// Read the CURRENT spec while holding the bucket lock.
	t.limiter.mu.RLock()
	u, userExists := t.limiter.users[uid]
	t.limiter.mu.RUnlock()
	if !userExists {
		return nil
	}
	bytesPerSec := u.EffectiveSpeedBps()
	if bytesPerSec <= 0 {
		return nil
	}

	lim := rate.NewLimiter(rate.Limit(bytesPerSec), bucketBurst(bytesPerSec))
	t.buckets[uid] = lim
	t.hasLimits.Store(true)
	return lim
}

// applyHandleLimit drives a stable handle to the given effective rate;
// 0 means unlimited (rate.Inf — token checks always pass immediately).
// The unlimited burst is a large finite constant: converting rate.Inf
// to int is undefined, and an Inf limiter never waits regardless.
func applyHandleLimit(h *rate.Limiter, bytesPerSec int64) {
	if bytesPerSec > 0 {
		h.SetLimit(rate.Limit(bytesPerSec))
		h.SetBurst(bucketBurst(bytesPerSec))
		return
	}
	h.SetLimit(rate.Inf)
	h.SetBurst(1 << 30)
}

// StableLimiter returns a persistent per-user limiter handle whose
// limit always mirrors the user's CURRENT effective speed (rate.Inf
// while unlimited). The handle object is created once per user and
// never replaced or deleted while the user exists, so a consumer that
// captures the pointer a single time — the xray dispatcher wraps each
// connection's writer with the limiter current at dispatch — still
// observes every later governance transition (unlimited → limited →
// plan → unlimited) on that same object (G1-R1 P0-01, xray leg).
// Returns nil for unknown users.
func (t *SpeedTracker) StableLimiter(user string) *rate.Limiter {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Resolve against the limiter's CURRENT user set, not uuidMap:
	// uuidMap is only refreshed by UpdateBuckets, so in the window
	// between Limiter.UpdateUsers and the next UpdateBuckets a
	// removed or re-credentialed user could still obtain a handle
	// (at Inf or at the old rate) from the stale map, and that
	// handle would then be cached.
	t.limiter.mu.RLock()
	var (
		uid        int
		u          model.UserSpec
		userExists bool
	)
	for _, cand := range t.limiter.users {
		if cand.UUID == user && user != "" {
			uid, u, userExists = cand.ID, cand, true
			break
		}
	}
	t.limiter.mu.RUnlock()
	if !userExists {
		return nil
	}
	if h, ok := t.handles[uid]; ok {
		return h
	}
	h := rate.NewLimiter(rate.Inf, 1<<30)
	applyHandleLimit(h, u.EffectiveSpeedBps())
	t.handles[uid] = h
	return h
}

// HasLimits returns true if any user currently has a speed limit configured.
func (t *SpeedTracker) HasLimits() bool {
	return t.hasLimits.Load()
}

// BpsLimitedUserCount returns the number of users whose current spec
// carries a governance speed_limit_bps value (SB-GOV G1 capability
// signal reported to the panel via node metrics).
func (t *SpeedTracker) BpsLimitedUserCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.bpsUsers)
}

// LimitedUserCount returns the number of users with active speed limits.
func (t *SpeedTracker) LimitedUserCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.buckets)
}
