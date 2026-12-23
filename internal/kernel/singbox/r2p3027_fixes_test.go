package singbox

import (
	"sync"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-16-13: a duplicate UUID across two user IDs keeps the first
// attribution instead of silently re-attributing to the later user.
func TestR2P3027BuildUserMapDuplicateUUIDKeepsFirst(t *testing.T) {
	m := buildUserMap([]model.UserSpec{
		{ID: 1, UUID: "dup-uuid"},
		{ID: 2, UUID: "dup-uuid"},
		{ID: 3, UUID: "solo-uuid"},
	})
	if m["dup-uuid"] != 1 {
		t.Fatalf("duplicate UUID attributed to user %d, want first user 1", m["dup-uuid"])
	}
	if m["solo-uuid"] != 3 {
		t.Fatalf("solo UUID attributed to user %d, want 3", m["solo-uuid"])
	}
}

// F-N-16-14: Start stores copies — mutating the caller slice or spec
// afterwards must not rewrite kernel state.
func TestR2P3027StartClonesCallerInputs(t *testing.T) {
	s, spec := batch5RunningSingBox(t)
	users := []model.UserSpec{{ID: 7, UUID: "clone-user"}}
	specCopy := spec
	s.mu.Lock()
	err := s.startLocked(&specCopy, users, kernel.TLSCert{}, M{})
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	users[0].UUID = "mutated-uuid"
	specCopy.ServerPort = 1
	s.mu.RLock()
	defer s.mu.RUnlock()
	if got := s.users[0].UUID; got != "clone-user" {
		t.Fatalf("kernel user state aliased caller slice: UUID = %q, want clone-user", got)
	}
	if s.nodeConfig == &specCopy || s.nodeConfig.ServerPort == 1 {
		t.Fatalf("kernel node config aliased caller spec: %+v", s.nodeConfig)
	}
}

// F-N-16-03: setup writers and readers must be race-free under -race.
// Uses only pre-existing entry points (ConfigureLog3 / Destlog).
func TestR2P3027SetupFieldsRace(t *testing.T) {
	s := New(config.KernelConfig{})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			s.ConfigureLog3(true, "", 1, "", 1)
		}()
		go func() {
			defer wg.Done()
			_, _ = s.Destlog()
		}()
	}
	wg.Wait()
}
