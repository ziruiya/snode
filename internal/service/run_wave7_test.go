package service

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/controlplane"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/tracker"
)

// F-N-27-14-Run (wave7-t2c, ex R2-P3-038 escalation): drive the REAL
// Service.Run stop/start cycle with a controllable controlplane
// source fixture — the layer the 038 fixture tests could not reach.
// Covered: initial full-sync through Run, a debounced pending apply
// queued in the live loop, shutdown losing that pending state
// (disarmed + cleared, kernel stopped), and a fresh Service
// converging by re-pulling the latest snapshot through Run again.

type wave7RunSource struct {
	bootstrap    controlplane.Bootstrap
	initialCalls atomic.Int32
}

func (w *wave7RunSource) Initial(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- controlplane.Event, statuses chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	w.initialCalls.Add(1)
	return w.bootstrap, nil
}

func (w *wave7RunSource) Poll(ctx context.Context) (controlplane.Snapshot, error) {
	return controlplane.Snapshot{}, nil
}

func (w *wave7RunSource) Discover(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- controlplane.Event, statuses chan<- controlplane.StatusChange) (controlplane.PushClient, error) {
	return nil, nil
}

func (w *wave7RunSource) Metrics() controlplane.APIMetrics { return controlplane.APIMetrics{} }
func (w *wave7RunSource) SupportsPolling() bool            { return true }
func (w *wave7RunSource) SupportsDiscovery() bool          { return false }

type wave7RunSink struct{}

func (wave7RunSink) Report(payload controlplane.ReportPayload) error { return nil }
func (wave7RunSink) ReportDevices(push controlplane.PushClient, devices map[int][]string) {
}
func (wave7RunSink) SupportsReporting() bool       { return false }
func (wave7RunSink) SupportsDeviceReports() bool   { return false }

func wave7RunService(t *testing.T, k *fakeKernel, src *wave7RunSource) *Service {
	t.Helper()
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.cfg.Node.TrackInterval = 3600
	s.cfg.Node.DeviceReportInterval = 3600
	s.cfg.WS.DiscoveryInterval = 3600
	s.source = src
	s.sink = wave7RunSink{}
	s.tracker = tracker.New()
	s.wsEvents = make(chan controlplane.Event, 16)
	s.wsStatusCh = make(chan controlplane.StatusChange, 4)
	s.pullResults = make(chan pullResult, 1)
	s.destlogStop = make(chan struct{})
	s.debounceWindow = time.Minute
	return s
}

func wave7RunUntilReady(t *testing.T, s *Service) (context.CancelFunc, chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- s.RunWithReady(ctx, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("Run returned before ready: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("Run did not reach ready")
	}
	return cancel, done
}

func TestWave7RunCyclePendingLostAndRepulled(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "run-user"}}
	cfgV1 := &model.NodeSpec{Protocol: "vless", ServerPort: 1234}
	cfgV2 := &model.NodeSpec{Protocol: "vless", ServerPort: 2345}
	src := &wave7RunSource{bootstrap: controlplane.Bootstrap{
		Config: cfgV1, Users: users, PushInterval: 3600, PullInterval: 3600,
	}}

	// --- first Run: full-sync through the real loop ---
	k1 := &fakeKernel{}
	s1 := wave7RunService(t, k1, src)
	cancel1, done1 := wave7RunUntilReady(t, s1)
	if !k1.IsRunning() || k1.startCalls != 1 {
		t.Fatalf("first Run: kernel running=%v startCalls=%d, want running/1", k1.IsRunning(), k1.startCalls)
	}
	if s1.lastConfig == nil || s1.lastConfig.ServerPort != 1234 || len(s1.lastUsers) != 1 {
		t.Fatalf("first Run: applied state config=%+v users=%v", s1.lastConfig, s1.lastUsers)
	}

	// Queue an ordinary debounced apply in the live loop.
	if outcome := s1.applyConfig(context.Background(), cfgV2, computeConfigHash(cfgV2), users, nil); outcome != configApplyQueued {
		t.Fatalf("applyConfig outcome=%v, want queued (debounced)", outcome)
	}
	if !s1.hasPendingConfig() {
		t.Fatal("pending apply not held by the running service")
	}
	epochBefore := s1.applyEpoch

	// --- shutdown: pending state is lost, kernel stopped ---
	cancel1()
	select {
	case err := <-done1:
		if err != nil {
			t.Fatalf("first Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first Run did not return after cancel")
	}
	if s1.hasPendingConfig() {
		t.Fatal("pending apply survived shutdown; want it disarmed and cleared")
	}
	s1.applyMu.Lock()
	timerArmed := s1.applyTimer != nil
	s1.applyMu.Unlock()
	if timerArmed {
		t.Fatal("debounce timer still armed after shutdown")
	}
	if k1.IsRunning() {
		t.Fatal("kernel still running after Run shutdown")
	}
	if s1.lastConfig == nil || s1.lastConfig.ServerPort != 1234 {
		t.Fatalf("queued v2 leaked into applied state before shutdown: %+v", s1.lastConfig)
	}

	// --- second Run (fresh Service): state re-pulled in full ---
	src.bootstrap.Config = cfgV2
	k2 := &fakeKernel{}
	s2 := wave7RunService(t, k2, src)
	cancel2, done2 := wave7RunUntilReady(t, s2)
	defer func() {
		cancel2()
		select {
		case <-done2:
		case <-time.After(5 * time.Second):
			t.Fatal("second Run did not return after cancel")
		}
	}()
	if src.initialCalls.Load() != 2 {
		t.Fatalf("source Initial calls=%d, want 2 (one per Run)", src.initialCalls.Load())
	}
	if s2.lastConfig == nil || s2.lastConfig.ServerPort != 2345 {
		t.Fatalf("second Run: applied config=%+v, want re-pulled v2 (port 2345)", s2.lastConfig)
	}
	if len(s2.lastUsers) != 1 || s2.lastUsers[0].UUID != "run-user" {
		t.Fatalf("second Run: users=%v, want re-pulled snapshot", s2.lastUsers)
	}
	if s2.hasPendingConfig() {
		t.Fatalf("second Run: pending apply present after full-sync ready (first Run epoch %d stayed behind)", epochBefore)
	}
	if epochBefore < 1 {
		t.Fatalf("first Run: applyEpoch=%d, want >=1 after queueing the pending apply", epochBefore)
	}
	if !k2.IsRunning() || k2.startCalls != 1 {
		t.Fatalf("second Run: kernel running=%v startCalls=%d, want running/1", k2.IsRunning(), k2.startCalls)
	}
}
