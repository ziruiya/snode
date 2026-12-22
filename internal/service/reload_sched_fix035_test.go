package service

import (
	"context"
	"testing"
	"time"
)

// F-N-26-22 regression: when firePendingApply drops the snapshot
// because its context is already cancelled, the pending identity must
// be cleared (and the epoch advanced) instead of lingering as a
// phantom pending apply. The delivery channel is pre-filled so the
// send case cannot proceed and the ctx.Done branch is taken
// deterministically.
func TestFix035FirePendingApplyCancelledClearsPending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Service{debounceWindow: time.Second}
	rev := uint64(9)
	pending := &pendingConfigApply{
		ctx:   ctx,
		epoch: 7,
		binding: &configApplyBinding{
			wsRevision: &rev,
			wsSession:  0,
		},
	}
	s.applyEpoch = 7
	s.pendingApply = pending
	s.applyTimer = time.AfterFunc(time.Hour, func() {})
	defer s.applyTimer.Stop()
	ch := make(chan *pendingConfigApply, 1)
	ch <- &pendingConfigApply{} // fill the buffer: delivery cannot proceed
	s.debouncedApplyCh = ch

	s.firePendingApply(7)

	if s.hasPendingConfig() {
		t.Fatal("cancelled snapshot still reported by hasPendingConfig after drop")
	}
	if s.pendingApply != nil {
		t.Fatalf("pendingApply = %v, want nil after cancelled drop", s.pendingApply)
	}
	if got := s.pendingConfigRevision(); got != nil {
		t.Fatalf("pendingConfigRevision = %v, want nil after cancelled drop", *got)
	}
	s.applyMu.Lock()
	epoch := s.applyEpoch
	timer := s.applyTimer
	s.applyMu.Unlock()
	if epoch != 8 {
		t.Fatalf("applyEpoch = %d, want 8 (advanced on drop)", epoch)
	}
	if timer != nil {
		t.Fatal("applyTimer still set after cancelled drop")
	}
}

// Guard for the F-N-26-22 fix's conditional clear: a newer snapshot
// that superseded the cancelled one while its delivery was blocked
// must survive the drop path untouched.
func TestFix035FirePendingApplyCancelledKeepsNewerPending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{debounceWindow: time.Second}
	old := &pendingConfigApply{ctx: ctx, epoch: 7}
	newer := &pendingConfigApply{ctx: context.Background(), epoch: 8}
	s.applyEpoch = 7
	s.pendingApply = old
	s.applyTimer = time.AfterFunc(time.Hour, func() {})
	ch := make(chan *pendingConfigApply, 1)
	ch <- &pendingConfigApply{} // delivery blocked: buffer full
	s.debouncedApplyCh = ch

	done := make(chan struct{})
	go func() {
		s.firePendingApply(7)
		close(done)
	}()
	// Wait until the timer goroutine has disarmed the timer, which is
	// the last step before it blocks on the delivery select.
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.applyMu.Lock()
		disarmed := s.applyTimer == nil
		s.applyMu.Unlock()
		if disarmed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("firePendingApply did not reach the delivery select")
		}
		time.Sleep(time.Millisecond)
	}
	// A newer intent lands while the old delivery is blocked.
	s.applyMu.Lock()
	s.pendingApply = newer
	s.applyEpoch = 8
	s.applyMu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("firePendingApply did not drop the cancelled snapshot")
	}
	if s.pendingApply != newer {
		t.Fatalf("pendingApply = %v, want the newer snapshot to survive", s.pendingApply)
	}
	if !s.hasPendingConfig() {
		t.Fatal("newer pending snapshot was cleared by the old snapshot's drop")
	}
	s.applyMu.Lock()
	epoch := s.applyEpoch
	s.applyMu.Unlock()
	if epoch != 8 {
		t.Fatalf("applyEpoch = %d, want 8 (newer intent untouched)", epoch)
	}
}
