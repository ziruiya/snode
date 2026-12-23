package limiter

import (
	"sync"

	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

// Limiter enforces per-user device limits and detects removed users.
type Limiter struct {
	mu    sync.RWMutex
	users map[int]model.UserSpec

	// uuidDeviceLimit provides O(1) UUID→device-limit lookup for the
	// kernel gate-keeping hot path (called per new connection).
	uuidDeviceLimit map[string]int
}

func New() *Limiter {
	return &Limiter{
		users:           make(map[int]model.UserSpec),
		uuidDeviceLimit: make(map[string]int),
	}
}

// UpdateUsers refreshes the user limit configuration and returns
// the IDs of users that were present before but are now removed.
func (l *Limiter) UpdateUsers(users []model.UserSpec) []int {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Duplicate IDs or duplicate UUIDs in one update are a caller
	// bug: silently overwriting would drop one user's device limit
	// from the UUID index with no trace. The first occurrence wins
	// and every duplicate is logged.
	newUsers := make(map[int]model.UserSpec, len(users))
	seenUUIDs := make(map[string]int, len(users))
	for _, u := range users {
		if _, dup := newUsers[u.ID]; dup {
			nlog.Core().Warn("limiter: UpdateUsers duplicate user ID ignored (first occurrence wins)", "id", u.ID)
			continue
		}
		if u.UUID != "" {
			if otherID, dup := seenUUIDs[u.UUID]; dup && otherID != u.ID {
				nlog.Core().Warn("limiter: UpdateUsers duplicate UUID ignored (first occurrence wins)", "uuid", u.UUID, "kept_id", otherID, "dropped_id", u.ID)
				continue
			}
			seenUUIDs[u.UUID] = u.ID
		}
		newUsers[u.ID] = u
	}

	// Find removed users
	var removed []int
	for id := range l.users {
		if _, ok := newUsers[id]; !ok {
			removed = append(removed, id)
		}
	}

	l.users = newUsers

	// Rebuild UUID→device-limit index for O(1) lookups.
	idx := make(map[string]int, len(newUsers))
	for _, u := range newUsers {
		if u.DeviceLimit > 0 {
			idx[u.UUID] = u.DeviceLimit
		}
	}
	l.uuidDeviceLimit = idx

	return removed
}

// Note: there is deliberately no device-limit-event counter here.
// Rejections happen inside the kernels (e.g. the xray dispatcher's
// device-limit check, which logs each rejection); this package never
// observes them, and the counter that used to be reported from here
// was never incremented — a permanently-zero metric is worse than
// none, so it was removed rather than left to mislead.

// GetDeviceLimitByUUID returns the device limit for a user identified by UUID.
// Returns (limit, true) if a device limit is set, (0, false) otherwise.
// This is designed to be passed as a function reference to kernel.SetDeviceLimitFunc.
func (l *Limiter) GetDeviceLimitByUUID(uuid string) (int, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	limit, ok := l.uuidDeviceLimit[uuid]
	return limit, ok
}
