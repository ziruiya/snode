package service

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-29-05: the fake kernel can now inject Reload and RemoveUsers
// failures, so the failure paths behind those calls are testable.

func TestFakeKernelRemoveUsersErrorInjection(t *testing.T) {
	k := &fakeKernel{removeErr: errors.New("remove boom")}
	if _, err := k.RemoveUsers([]model.UserSpec{{ID: 1}}); err == nil {
		t.Fatal("RemoveUsers swallowed the injected error")
	}
	if k.removeCalls != 1 {
		t.Fatalf("removeCalls = %d, want 1", k.removeCalls)
	}
	k.removeErr = nil
	n, err := k.RemoveUsers([]model.UserSpec{{ID: 1}, {ID: 2}})
	if err != nil || n != 2 {
		t.Fatalf("RemoveUsers = (%d, %v), want (2, nil)", n, err)
	}
}

// A generic Reload failure must take the documented fallback:
// stop the kernel and start it again with the candidate config.
func TestApplyConfigNowReloadFailureFallsBackToRestart(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: errors.New("reload boom")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastConfigHash = "old-hash"
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	candidate := &model.NodeSpec{Protocol: "vless", ServerPort: 8443}
	if !s.applyConfigNow(context.Background(), candidate, "new-hash", nil) {
		t.Fatal("applyConfigNow failed despite the restart fallback")
	}
	if k.reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1", k.reloadCalls)
	}
	if k.startCalls != 1 {
		t.Fatalf("startCalls = %d, want 1 (restart after reload failure)", k.startCalls)
	}
	if !k.running {
		t.Fatal("kernel not running after restart fallback")
	}
}

// A Reload rejection that keeps the old kernel running must fail the
// apply and leave the previous config in place (no restart attempt).
func TestApplyConfigNowReloadKeepsRunningRejectsApply(t *testing.T) {
	k := &fakeKernel{running: true, reloadErr: kernel.ErrReloadKeepsRunning}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastConfigHash = "old-hash"
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})

	candidate := &model.NodeSpec{Protocol: "vless", ServerPort: 8443}
	if s.applyConfigNow(context.Background(), candidate, "new-hash", nil) {
		t.Fatal("applyConfigNow succeeded despite a keeps-running rejection")
	}
	if k.startCalls != 0 {
		t.Fatalf("startCalls = %d, want 0 (old kernel kept running)", k.startCalls)
	}
	if !k.running {
		t.Fatal("kernel stopped despite keeps-running rejection")
	}
}

// F-N-29-02: the batch5 poll double is re-entrant — repeated Poll
// calls neither panic nor lose count.
func TestBatch5SourcePollIsReentrant(t *testing.T) {
	polls := &atomic.Int32{}
	src := batch5Source{polled: make(chan struct{}), polls: polls}
	for i := 0; i < 3; i++ {
		if _, err := src.Poll(context.Background()); err == nil {
			t.Fatal("Poll should report the test poll error")
		}
	}
	if got := polls.Load(); got != 3 {
		t.Fatalf("polls = %d, want 3", got)
	}
	select {
	case <-src.polled:
	default:
		t.Fatal("polled channel was not closed by the first Poll")
	}
}
