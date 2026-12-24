package service

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

type schedRecordingKernel struct {
	*fakeKernel
	// mu guards the counters: Reload now runs on the (simulated)
	// event loop goroutine while the test goroutine observes, so the
	// recording double synchronizes its own bookkeeping. This is test
	// hygiene only — the F1 fix itself is the production delivery
	// channel in reload_sched.go; production apply state needs no
	// lock because only the event loop touches it.
	mu       sync.Mutex
	reloads  int
	lastPort int
	// reloadErr, when non-nil, is returned by Reload after the attempt
	// has been counted (F-N-27-01: failure injection). Until this hook
	// existed the double always succeeded, so every sched test silently
	// assumed Reload cannot fail.
	reloadErr error
	// appliedCh receives the reload count after each successful Reload.
	appliedCh chan int
}

func (k *schedRecordingKernel) Reload(nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	k.mu.Lock()
	k.reloads++
	n := k.reloads
	err := k.reloadErr
	if err == nil && nc != nil {
		k.lastPort = nc.ServerPort
	}
	k.mu.Unlock()
	if err != nil {
		return err
	}
	if k.appliedCh != nil {
		k.appliedCh <- n
	}
	return nil
}

// setReloadErr arms (or clears, with nil) the Reload failure hook.
func (k *schedRecordingKernel) setReloadErr(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reloadErr = err
}

// stats returns the recorded counters under the same mutex Reload
// writes them with, so test assertions never race the event loop.
func (k *schedRecordingKernel) stats() (reloads, lastPort int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reloads, k.lastPort
}

// schedService returns a running service with a short debounce window
// and one already-applied config (port 1000, user 1/"uuid-a").
func schedService(t *testing.T) (*Service, *schedRecordingKernel) {
	t.Helper()
	return schedServiceMode(t, true)
}

// schedServiceMode is schedService with the simulated event loop
// optional. Tests that must stage a delivery by hand (the stale
// snapshot barrier) run without the loop so they — not a racing
// goroutine — consume the channel, exactly like
// reload_state_machine_test.go's services.
func schedServiceMode(t *testing.T, loop bool) (*Service, *schedRecordingKernel) {
	t.Helper()
	k := &schedRecordingKernel{fakeKernel: &fakeKernel{running: true}, appliedCh: make(chan int, 16)}
	s := newTestService(k.fakeKernel)
	s.kernel = k
	s.cfg = &config.Config{}
	// 1s (not tens of ms): under -race on a loaded host the mid-window assertions
	// must comfortably finish before the timer can fire, or the
	// assertion reads themselves race the event-loop goroutine (F1).
	s.debounceWindow = time.Second
	if loop {
		// Mirror production: a single goroutine drains the debounced-apply
		// channel and executes applies, standing in for runEvents (F1 —
		// the timer goroutine only delivers, never executes). The loop
		// is stoppable and is always stopped at test end (F-N-27-02:
		// the previous fixture leaked this goroutine for the life of
		// the test process — the channel was never closed and there
		// was no stop path at all).
		done := make(chan struct{})
		ch := s.debouncedApplyChannel()
		go func() {
			for {
				select {
				case pending := <-ch:
					s.handleDebouncedApply(pending)
				case <-done:
					return
				}
			}
		}()
		t.Cleanup(func() {
			s.cancelPendingApply()
			close(done)
		})
	} else {
		t.Cleanup(func() { s.cancelPendingApply() })
	}
	base := &model.NodeSpec{Protocol: "vless", ServerPort: 1000}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	if s.applyConfig(context.Background(), base, computeConfigHash(base), users, nil) != configApplyApplied {
		t.Fatal("initial apply failed")
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("initial apply reloads = %d, want 1 (first apply is never debounced)", got)
	}
	// Drain the initial apply's completion signal so later waits only
	// observe applies they triggered.
	select {
	case <-k.appliedCh:
	default:
	}
	return s, k
}

// pendingState reports the pending slot under applyMu — the same lock
// production uses — instead of reading s.pendingApply unsynchronized
// while the event-loop goroutine may write it (F-N-27-03).
func pendingState(s *Service) (hasPending bool, timerArmed bool, epoch uint64) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.pendingApply != nil {
		hasPending = true
		epoch = s.pendingApply.epoch
	}
	return hasPending, s.applyTimer != nil, epoch
}

// appliedUsersSnapshot reads appliedState.Users under appliedMu, the
// lock production writes it with (F-N-27-03).
func appliedUsersSnapshot(s *Service) []model.UserSpec {
	s.appliedMu.Lock()
	defer s.appliedMu.Unlock()
	return slices.Clone(s.appliedState.Users)
}

// setAppliedUsers replaces the classifier baseline under appliedMu
// (F-N-27-03/F-N-27-06 fixture access).
func setAppliedUsers(s *Service, users []model.UserSpec) {
	s.appliedMu.Lock()
	defer s.appliedMu.Unlock()
	s.appliedState.Users = slices.Clone(users)
}

func TestApplyConfigUnchangedSkipsReload(t *testing.T) {
	s, k := schedService(t)
	base := &model.NodeSpec{Protocol: "vless", ServerPort: 1000}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}

	// F-N-27-07: first arm a pending ordinary apply. The unchanged
	// re-assertion below must DROP it — the latest intent is "stay
	// as-is" — a branch the previous version of this test never
	// exercised (it only re-applied with an empty pending slot).
	ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 1001}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
		t.Fatal("ordinary apply was not queued")
	}
	if hasPending, _, _ := pendingState(s); !hasPending {
		t.Fatal("ordinary apply left no pending snapshot to drop")
	}
	_, _, pendingEpoch := pendingState(s)

	for i := 0; i < 10; i++ {
		if s.applyConfig(context.Background(), base, computeConfigHash(base), users, nil) != configApplyApplied {
			t.Fatalf("unchanged apply %d rejected", i)
		}
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d after 10 unchanged applies, want 1 (zero replacements)", got)
	}
	if got := s.reloadSkippedUnchanged.Load(); got != 10 {
		t.Fatalf("skipped_unchanged = %d, want 10", got)
	}
	// The pending slot and its timer are gone, the drop was counted as
	// coalesced, and a late fire for the dropped epoch delivers
	// nothing (deterministic — no window wait).
	if hasPending, timerArmed, _ := pendingState(s); hasPending || timerArmed {
		t.Fatalf("unchanged apply left pending state behind: pending=%v timerArmed=%v", hasPending, timerArmed)
	}
	if got := s.reloadCoalesced.Load(); got != 1 {
		t.Fatalf("coalesced = %d, want 1 (the dropped pending ordinary apply)", got)
	}
	s.firePendingApply(pendingEpoch)
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d after late fire of the dropped epoch, want 1", got)
	}
}

func TestApplyConfigOrdinaryChangesCoalesce(t *testing.T) {
	s, k := schedService(t)
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	for _, port := range []int{1001, 1002, 1003} {
		candidate := &model.NodeSpec{Protocol: "vless", ServerPort: port}
		if s.applyConfig(context.Background(), candidate, computeConfigHash(candidate), users, nil) != configApplyQueued {
			t.Fatalf("ordinary apply for port %d rejected", port)
		}
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d inside the window, want 1 (debounced)", got)
	}
	// Wait for the coalesced apply's completion signal instead of
	// polling the counters: the receive synchronizes with the apply
	// executing on the event-loop goroutine (F1).
	select {
	case got := <-k.appliedCh:
		if got != 2 {
			t.Fatalf("coalesced apply was reload #%d, want 2 (one coalesced apply)", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("coalesced apply did not fire within 3s after the window")
	}
	if got, port := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after the window, want 2 (one coalesced apply)", got)
	} else if port != 1003 {
		t.Fatalf("coalesced apply used port %d, want the latest snapshot (1003)", port)
	}
	if got := s.reloadCoalesced.Load(); got != 2 {
		t.Fatalf("coalesced = %d, want 2", got)
	}
}

func TestApplyConfigCredentialRotationBypassesDebounce(t *testing.T) {
	s, k := schedService(t)
	ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 2001}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
		t.Fatal("ordinary apply rejected")
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatal("ordinary apply was not debounced")
	}
	_, _, pendingEpoch := pendingState(s)
	// Same user ID, new UUID: a credential rotation must apply NOW and
	// must supersede the pending ordinary apply.
	rotated := []model.UserSpec{{ID: 1, UUID: "uuid-a-rotated"}}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), rotated, nil) != configApplyApplied {
		t.Fatal("rotation apply rejected")
	}
	if got, _ := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after rotation, want 2 (immediate security apply)", got)
	}
	if got := s.reloadSecurityBypass.Load(); got != 1 {
		t.Fatalf("security_bypass = %d, want 1", got)
	}
	if hasPending, _, _ := pendingState(s); hasPending {
		t.Fatal("pending ordinary apply survived the security apply")
	}
	// F-N-27-04: prove the superseded snapshot can never fire by
	// invoking its timer callback directly, instead of sleeping past
	// the window and asserting a negative with only ~250ms of margin
	// (a late timer on a loaded host could fire after the old check
	// had already passed). The timer was stopped by the superseding
	// apply; a manually fired stale epoch must deliver nothing.
	if _, timerArmed, _ := pendingState(s); timerArmed {
		t.Fatal("security apply left the debounce timer armed")
	}
	s.firePendingApply(pendingEpoch)
	if got, _ := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after stale timer fire, want 2 (pending was superseded, not fired)", got)
	}
}

// stubCertManager is a certificateManager with test-controlled TLS
// material, for exercising the TLS-rotation branch of the security
// classifier (acceptance follow-up: that branch had no dedicated test).
type stubCertManager struct {
	// mu guards tls: TLSCert() is read by production code while the
	// test rotates the material (F-N-27-03).
	mu  sync.Mutex
	tls kernel.TLSCert
}

// setTLS rotates the stub's material under its mutex.
func (m *stubCertManager) setTLS(tls kernel.TLSCert) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tls = tls
}

func (m *stubCertManager) Start(context.Context) error { return nil }
func (m *stubCertManager) Stop()                       {}
func (m *stubCertManager) Reconfigure(context.Context, config.CertConfig) (bool, error) {
	return false, nil
}
func (m *stubCertManager) HasCert() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.tls.CertPEM) > 0
}
func (m *stubCertManager) TLSCert() kernel.TLSCert {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tls
}
func (m *stubCertManager) PendingRenewal() uint64 { return 0 }
func (m *stubCertManager) ConfirmRenewal(uint64)  {}

var _ certificateManager = (*stubCertManager)(nil)

func TestApplyConfigTLSRotationBypassesDebounce(t *testing.T) {
	s, k := schedService(t)
	stub := &stubCertManager{}
	stub.setTLS(kernel.TLSCert{CertPEM: []byte("cert-v1"), KeyPEM: []byte("key-v1")})
	s.cert = stub
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}

	// Establish the v1 TLS baseline through the production apply path
	// itself: applyConfigNow records lastTLSHash from the cert
	// manager. (F-N-27-03: the previous version wrote s.lastTLSHash
	// and stub.tls directly, unsynchronized with the event loop.)
	tlsBase := &model.NodeSpec{Protocol: "vless", ServerPort: 3000}
	if !s.applyConfigNow(context.Background(), tlsBase, computeConfigHash(tlsBase), users) {
		t.Fatal("TLS baseline apply failed")
	}
	if got, _ := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after TLS baseline apply, want 2", got)
	}

	// Same material as last applied: not security-sensitive, even
	// with no user set to compare.
	if s.isSecuritySensitiveApply(nil) {
		t.Fatal("unchanged TLS material classified as security-sensitive")
	}
	// An ordinary change is debounced while the material is unchanged.
	ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 3001}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
		t.Fatal("ordinary apply rejected")
	}
	if got, _ := k.stats(); got != 2 {
		t.Fatal("ordinary apply was not debounced")
	}
	_, _, pendingEpoch := pendingState(s)

	// Rotate the TLS material: the classifier must flag it, and the
	// apply must take effect immediately, superseding the pending
	// ordinary apply.
	stub.setTLS(kernel.TLSCert{CertPEM: []byte("cert-v2"), KeyPEM: []byte("key-v1")})
	if !s.isSecuritySensitiveApply(nil) {
		t.Fatal("TLS rotation not classified as security-sensitive")
	}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), users, nil) != configApplyApplied {
		t.Fatal("TLS rotation apply rejected")
	}
	if got, _ := k.stats(); got != 3 {
		t.Fatalf("reloads = %d after TLS rotation, want 3 (immediate security apply)", got)
	}
	if got := s.reloadSecurityBypass.Load(); got != 1 {
		t.Fatalf("security_bypass = %d, want 1", got)
	}
	if hasPending, _, _ := pendingState(s); hasPending {
		t.Fatal("pending ordinary apply survived the TLS rotation apply")
	}
	// F-N-27-04: deterministic stale-timer proof, no window sleep.
	if _, timerArmed, _ := pendingState(s); timerArmed {
		t.Fatal("TLS rotation apply left the debounce timer armed")
	}
	s.firePendingApply(pendingEpoch)
	if got, _ := k.stats(); got != 3 {
		t.Fatalf("reloads = %d after stale timer fire, want 3 (pending was superseded, not fired)", got)
	}
}

// TestApplyConfigSecurityBypassReloadFailureConvergence covers the
// failure side of the security bypass (F-N-27-01/F-N-27-10's sched
// half): until the recording kernel gained an error hook, every
// bypass test assumed Reload succeeds, so what happens to the
// superseded pending and the applied state when it does not was
// invisible.
func TestApplyConfigSecurityBypassReloadFailureConvergence(t *testing.T) {
	t.Run("keeps_running_rejection_restores_and_retry_converges", func(t *testing.T) {
		s, k := schedService(t)
		ctx := context.Background()
		ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 2001}
		users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
		if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
			t.Fatal("ordinary apply rejected")
		}
		k.setReloadErr(kernel.ErrReloadKeepsRunning)
		rotated := []model.UserSpec{{ID: 1, UUID: "uuid-a-rotated"}}
		if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), rotated, nil) != configApplyFailed {
			t.Fatal("rejected rotation apply reported success")
		}
		if got, _ := k.stats(); got != 2 {
			t.Fatalf("reloads = %d, want 2 (the failed attempt is counted)", got)
		}
		if got := s.reloadSecurityBypass.Load(); got != 1 {
			t.Fatalf("security_bypass = %d, want 1", got)
		}
		// The pending ordinary apply was superseded even though the
		// security apply failed, and the applied user set was
		// restored — the rotation did NOT take effect.
		if hasPending, _, _ := pendingState(s); hasPending {
			t.Fatal("pending ordinary apply survived the failed security apply")
		}
		if got := appliedUsersSnapshot(s); !slices.Equal(got, users) {
			t.Fatalf("applied users = %v after rejected reload, want restored %v", got, users)
		}
		// restoreUserState rolls back the LIVE user set (lastUsers),
		// which is what the still-running kernel keeps serving —
		// appliedState alone would stay stale-but-correct even if
		// the rollback were deleted (mutation-verified).
		if !slices.Equal(s.lastUsers, users) {
			t.Fatalf("live users = %v after rejected reload, want restored %v", s.lastUsers, users)
		}
		if s.lastUserHash != computeUserHash(users) {
			t.Fatalf("live user hash = %q after rejected reload, want hash of %v", s.lastUserHash, users)
		}
		// Retry once the kernel accepts again: the same intent now
		// converges and the rotation takes effect.
		k.setReloadErr(nil)
		if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), rotated, nil) != configApplyApplied {
			t.Fatal("rotation retry rejected")
		}
		if got, _ := k.stats(); got != 3 {
			t.Fatalf("reloads = %d after retry, want 3", got)
		}
		if got := appliedUsersSnapshot(s); !slices.Equal(got, rotated) {
			t.Fatalf("applied users = %v after retry, want %v", got, rotated)
		}
	})

	t.Run("generic_error_restarts_kernel_and_converges", func(t *testing.T) {
		s, k := schedService(t)
		ctx := context.Background()
		ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 2001}
		rotated := []model.UserSpec{{ID: 1, UUID: "uuid-a-rotated"}}
		k.setReloadErr(errors.New("kernel exploded"))
		// Production applyConfigNow treats a non-sentinel Reload
		// error as a partial reload: it stops the kernel and starts
		// it again with the new state, so the apply still succeeds.
		if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), rotated, nil) != configApplyApplied {
			t.Fatal("generic-error rotation apply did not converge via restart")
		}
		if got, _ := k.stats(); got != 2 {
			t.Fatalf("reloads = %d, want 2 (initial + failed attempt)", got)
		}
		if k.startCalls != 1 {
			t.Fatalf("kernel start calls = %d, want 1 (the restart fallback)", k.startCalls)
		}
		if !k.IsRunning() {
			t.Fatal("kernel not running after the restart fallback")
		}
		if got := appliedUsersSnapshot(s); !slices.Equal(got, rotated) {
			t.Fatalf("applied users = %v after restart, want %v", got, rotated)
		}
	})
}

func TestSecurityClassifier(t *testing.T) {
	s, _ := schedService(t)
	cases := []struct {
		name string
		// baseline replaces the applied user set for this case; nil
		// keeps the schedService baseline [{1 uuid-a}].
		baseline []model.UserSpec
		users    []model.UserSpec
		want     bool
	}{
		{"nil users", nil, nil, false},
		{"same set", nil, []model.UserSpec{{ID: 1, UUID: "uuid-a"}}, false},
		{"user added", nil, []model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 2, UUID: "uuid-b"}}, false},
		{"user revoked", nil, []model.UserSpec{}, true},
		{"uuid rotated", nil, []model.UserSpec{{ID: 1, UUID: "uuid-new"}}, true},
		// F-N-27-06 boundary combinations. Every expectation below
		// holds under BOTH the baseline ID->UUID map comparison and
		// the (ID, UUID) multiset comparison landed by R2-P3-037
		// F-N-26-27 — the two implementations were checked case by
		// case; combinations where they diverge (e.g. a rotation
		// hidden behind a same-ID sibling) are locked by 037's own
		// TestFix037DuplicateIDsMultiset and are deliberately not
		// re-asserted here with baseline semantics.
		{"added and revoked at once",
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 2, UUID: "uuid-b"}},
			[]model.UserSpec{{ID: 2, UUID: "uuid-b"}, {ID: 3, UUID: "uuid-c"}}, true},
		{"same set different order",
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 2, UUID: "uuid-b"}},
			[]model.UserSpec{{ID: 2, UUID: "uuid-b"}, {ID: 1, UUID: "uuid-a"}}, false},
		{"one of two revoked",
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 2, UUID: "uuid-b"}},
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}}, true},
		{"duplicate ids both kept, order shuffled",
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-b"}},
			[]model.UserSpec{{ID: 1, UUID: "uuid-b"}, {ID: 1, UUID: "uuid-a"}}, false},
		{"duplicate ids one revoked",
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-b"}},
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}}, true},
		{"duplicate same-uuid copies both kept",
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-a"}},
			[]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-a"}}, false},
	}
	for _, tc := range cases {
		if tc.baseline != nil {
			setAppliedUsers(s, tc.baseline)
		} else {
			setAppliedUsers(s, []model.UserSpec{{ID: 1, UUID: "uuid-a"}})
		}
		if got := s.isSecuritySensitiveApply(tc.users); got != tc.want {
			t.Errorf("%s: isSecuritySensitiveApply = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestDebouncedStaleSnapshotDroppedAfterSecurityApply is the LOG-1-R1
// M-01 barrier test. It deterministically stages the exact interleaving
// the epoch gate closes: the debounce timer has already delivered the
// ordinary snapshot to the event-loop channel (so cancelPendingApply
// can no longer drain it) when a security apply — here a full
// revocation — lands and takes effect. When the in-flight snapshot is
// then handled, it must be dropped by the epoch check: applying it
// would resurrect the revoked user.
//
// F-N-27-05: the staging goes through production firePendingApply
// itself. The previous version hand-replicated a "timer took the
// snapshot" state by nil-ing pendingApply — a state production never
// produces (firePendingApply keeps the slot populated until
// handleDebouncedApply consumes it) — so the test could stay green
// while the replica drifted from the implementation. The service
// runs without the fixture event loop here so the test, not a racing
// goroutine, receives the delivery.
func TestDebouncedStaleSnapshotDroppedAfterSecurityApply(t *testing.T) {
	s, k := schedServiceMode(t, false)
	ctx := context.Background()
	ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 2001}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
		t.Fatal("ordinary apply rejected")
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatal("ordinary apply was not debounced")
	}

	// Fire the timer through the production path: the snapshot is
	// delivered to the channel and — unlike the old hand-staged
	// replica — the pending slot stays populated until consumption.
	_, _, epoch := pendingState(s)
	s.firePendingApply(epoch)
	if hasPending, _, _ := pendingState(s); !hasPending {
		t.Fatal("firePendingApply cleared the pending slot; production keeps it until the event loop consumes the delivery")
	}
	var inFlight *pendingConfigApply
	select {
	case inFlight = <-s.debouncedApplyChannel():
	default:
		t.Fatal("timer did not deliver the pending snapshot")
	}

	// The security apply lands while the snapshot is in flight: the
	// only user is revoked, effective immediately.
	if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), []model.UserSpec{}, nil) != configApplyApplied {
		t.Fatal("revocation apply rejected")
	}
	if got := appliedUsersSnapshot(s); len(got) != 0 {
		t.Fatalf("revocation did not take effect: applied users = %v", got)
	}

	// The in-flight snapshot now reaches the event loop. It must be
	// dropped as stale, never applied over the revocation.
	s.handleDebouncedApply(inFlight)
	if got := s.reloadStaleDropped.Load(); got != 1 {
		t.Fatalf("stale_dropped = %d, want 1", got)
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d, want 1 (stale snapshot must not reload the kernel)", got)
	}
	if got := appliedUsersSnapshot(s); len(got) != 0 {
		t.Fatalf("stale snapshot resurrected the revoked user: %v", got)
	}
}

// TestFirePendingApplyIgnoresStaleTimerEpoch is the second half of the
// M-01 gate: a timer armed for an older epoch must not take the NEWER
// pending snapshot out of the slot when it fires late. It re-arms a
// timer for the current pending instead, and that pending is then
// delivered and applied normally.
func TestFirePendingApplyIgnoresStaleTimerEpoch(t *testing.T) {
	s, k := schedService(t)
	ctx := context.Background()
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}

	first := &model.NodeSpec{Protocol: "vless", ServerPort: 2101}
	if s.applyConfig(ctx, first, computeConfigHash(first), users, nil) != configApplyQueued {
		t.Fatal("first ordinary apply rejected")
	}
	s.applyMu.Lock()
	staleEpoch := s.pendingApply.epoch
	s.applyMu.Unlock()

	second := &model.NodeSpec{Protocol: "vless", ServerPort: 2102}
	if s.applyConfig(ctx, second, computeConfigHash(second), users, nil) != configApplyQueued {
		t.Fatal("second ordinary apply rejected")
	}

	// The old timer fires late: it must leave the newer pending in
	// place and deliver nothing.
	s.firePendingApply(staleEpoch)
	s.applyMu.Lock()
	pending := s.pendingApply
	s.applyMu.Unlock()
	if pending == nil {
		t.Fatal("stale timer consumed the newer pending snapshot")
	}
	if pending.candidate.ServerPort != 2102 {
		t.Fatalf("pending snapshot port = %d, want the newer 2102", pending.candidate.ServerPort)
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d after stale timer, want 1 (nothing delivered)", got)
	}

	// The re-armed timer delivers the newer snapshot within its window.
	select {
	case got := <-k.appliedCh:
		if got != 2 {
			t.Fatalf("delivered apply was reload #%d, want 2", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("newer pending was stranded after the stale timer fired")
	}
	if _, port := k.stats(); port != 2102 {
		t.Fatalf("applied port = %d, want 2102", port)
	}
}
