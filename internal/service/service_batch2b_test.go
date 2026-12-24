package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/controlplane"
	"github.com/ziruiya/xboard-node/internal/tracker"
)

// batch2bReports is a recording controlplane Source+Sink fixture.
//
// F-N-28-19: it previously embedded NIL controlplane.Source and
// controlplane.Sink interfaces and overrode only the methods this
// batch happened to use, so any new call to the remaining interface
// methods would nil-dereference panic — the fixture's usable
// surface was maintained by the current shape of the code under
// test. Every method is now implemented explicitly; ones a test
// does not drive fail loudly with an error instead of panicking.
type batch2bReports struct {
	report  func(controlplane.ReportPayload) error
	devices []map[int][]string
}

var errBatch2bNotImplemented = errors.New("batch2bReports: method not implemented by recording fixture")

func (*batch2bReports) SupportsReporting() bool     { return true }
func (*batch2bReports) SupportsDeviceReports() bool { return true }
func (*batch2bReports) Metrics() controlplane.APIMetrics {
	return controlplane.APIMetrics{}
}
func (r *batch2bReports) Report(payload controlplane.ReportPayload) error {
	if r.report == nil {
		return errBatch2bNotImplemented
	}
	return r.report(payload)
}
func (r *batch2bReports) ReportDevices(_ controlplane.PushClient, devices map[int][]string) {
	r.devices = append(r.devices, devices)
}

func (*batch2bReports) Initial(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return controlplane.Bootstrap{}, errBatch2bNotImplemented
}

func (*batch2bReports) Poll(context.Context) (controlplane.Snapshot, error) {
	return controlplane.Snapshot{}, errBatch2bNotImplemented
}

func (*batch2bReports) Discover(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.PushClient, error) {
	return nil, errBatch2bNotImplemented
}

func (*batch2bReports) SupportsPolling() bool   { return false }
func (*batch2bReports) SupportsDiscovery() bool { return false }

type batch2bPush struct{ controlplane.PushClient }

func (batch2bPush) IsConnected() bool { return true }

type liveDeviceKernel struct {
	*fakeKernel
	alive map[int]map[string]bool
}

func (k *liveDeviceKernel) GetUserTraffic(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	return nil, k.alive, len(k.alive), nil
}

func batch2bService(reports *batch2bReports) *Service {
	s := newTestService(&fakeKernel{running: true})
	s.tracker = tracker.New()
	s.sink, s.source = reports, reports
	s.wsClient = batch2bPush{}
	return s
}

// waitBatch2B waits on a channel the code under test closes when
// it reaches the awaited step. F-N-28-20: the bound only trips on a
// genuine deadlock — the previous 5-second wall clock made load a
// failure oracle.
func waitBatch2B(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for report")
	}
}

func TestBatch2BAsyncDeviceSnapshotIsIndependent(t *testing.T) {
	first := map[int][]string{1: {"192.0.2.1"}}
	second := map[int][]string{2: {"192.0.2.2"}}
	reports := &batch2bReports{}
	s := batch2bService(reports)
	started, release := make(chan struct{}), make(chan struct{})
	// F-N-28-20: the previous version manufactured its race window
	// by alternating kernel state 200 times and re-marshalling the
	// in-flight payload 200 times, so coverage strength drifted
	// with scheduler load (false green when the race was never
	// scheduled, false red on timeout). The window is now
	// deterministic: the report goroutine is provably blocked
	// inside Report (started is closed, release is not) while the
	// main goroutine replaces the live snapshot twice; the payload
	// captured before the block is then compared once, after
	// completion. If the payload aliased live tracker state, it
	// would now read as the second snapshot.
	var captured map[int][]string
	reports.report = func(p controlplane.ReportPayload) error {
		captured = p.Alive
		close(started)
		<-release
		return nil
	}
	k := &liveDeviceKernel{fakeKernel: s.kernel.(*fakeKernel), alive: map[int]map[string]bool{1: {"192.0.2.1": true}}}
	s.kernel = k
	s.pushReportAsync(context.Background())
	waitBatch2B(t, started)
	// Alternate snapshots so every legacy flush would rewrite the buffer.
	k.alive = map[int]map[string]bool{2: {"192.0.2.2": true}}
	s.sendDeviceBatch(context.Background())
	k.alive = map[int]map[string]bool{1: {"192.0.2.1": true}}
	s.sendDeviceBatch(context.Background())
	close(release)
	waitBatch2B(t, s.pushDone)
	if encoded, err := json.Marshal(captured); err != nil || string(encoded) != `{"1":["192.0.2.1"]}` {
		t.Fatalf("background REST payload changed: %s (err=%v)", encoded, err)
	}
	// F-N-28-21: assert the length before indexing, so a shortfall
	// fails as a readable assertion instead of an index panic that
	// masks the real cause.
	if len(reports.devices) < 2 {
		t.Fatalf("WS device reports = %v, want at least 2 snapshots", reports.devices)
	}
	if !reflect.DeepEqual(reports.devices[0], second) || !reflect.DeepEqual(reports.devices[1], first) {
		t.Fatalf("WS snapshots changed: %v", reports.devices[:2])
	}
}

func TestBatch2BFailedRESTDeviceSnapshotRetriesIndependentlyOfWS(t *testing.T) {
	var attempts []map[int][]string
	reports := &batch2bReports{report: func(p controlplane.ReportPayload) error {
		attempts = append(attempts, p.Alive)
		if len(attempts) == 1 {
			return errors.New("offline")
		}
		return nil
	}}
	s := batch2bService(reports)
	s.kernel = &liveDeviceKernel{fakeKernel: s.kernel.(*fakeKernel), alive: map[int]map[string]bool{1: {"192.0.2.1": true}}}
	ctx := context.Background()
	s.trackAndEnforce(ctx)
	if s.sendReport(ctx, nil) {
		t.Fatal("failed report was accepted")
	}
	s.sendDeviceBatch(ctx)
	if !s.sendReport(ctx, nil) || !s.sendReport(ctx, nil) {
		t.Fatal("REST retry did not succeed")
	}
	want := map[int][]string{1: {"192.0.2.1"}}
	if len(reports.devices) != 1 || !reflect.DeepEqual(reports.devices[0], want) ||
		!reflect.DeepEqual(attempts, []map[int][]string{want, want, want}) {
		t.Fatalf("WS = %v, REST attempts = %v", reports.devices, attempts)
	}
}

type batch2bFinalKernel struct {
	*fakeKernel
	bytes int64
}

func (k *batch2bFinalKernel) GetUserTraffic(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	return map[int][2]int64{1: {k.bytes, 0}}, nil, 0, nil
}

func (k *batch2bFinalKernel) Stop() {
	k.bytes += 7
	k.fakeKernel.Stop()
}

func TestBatch2BShutdownPersistsAndSendsTrafficInOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failOn int
	}{
		{"acknowledged", 0},
		{"offline", 1},
		{"head_acknowledged_tail_offline", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "traffic.json")
			reports := &batch2bReports{}
			s := batch2bService(reports)
			k := &batch2bFinalKernel{fakeKernel: &fakeKernel{running: true}, bytes: 10}
			s.kernel = k
			s.tracker.EnablePersistence(path)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started := make(chan struct{})
			var inFlightID string
			var sends []string
			var savedA, savedB *tracker.Batch
			reports.report = func(p controlplane.ReportPayload) error {
				if p.Context == ctx {
					inFlightID = p.TrafficBatch.BatchID
					close(started)
					<-ctx.Done()
					return ctx.Err()
				}
				if k.IsRunning() {
					t.Fatal("final sending started before kernel stop")
				}
				sends = append(sends, p.TrafficBatch.BatchID)
				if len(sends) == 1 {
					read := tracker.New()
					read.EnablePersistence(path)
					savedA = read.Unacked()
					if savedA == nil || savedA.ID != p.TrafficBatch.BatchID || savedA.Data[1] != [2]int64{10, 0} {
						t.Fatalf("A was not durable when first sent during shutdown: %+v", savedA)
					}
					queue := readQueue(t, path)
					if len(queue) != 2 {
						t.Fatal("B was not durable before the shutdown send of A")
					}
					savedB = queue[1]
				}
				if len(sends) == 2 && p.Traffic[1] != [2]int64{32, 0} {
					t.Fatalf("B payload = %v, want 20 newly sampled + 5 since last tick + 7 during stop", p.Traffic)
				}
				if len(sends) == tc.failOn {
					return errors.New("offline")
				}
				return nil
			}

			s.trackAndEnforce(ctx)
			s.pushReportAsync(ctx)
			waitBatch2B(t, started)
			k.bytes = 30
			s.trackAndEnforce(ctx)
			k.bytes = 35
			cancel()
			s.pushReportSync()
			if savedA == nil || savedA.ID != inFlightID || savedB == nil ||
				savedB.ID == "" || savedB.ID == inFlightID || savedB.Data[1] != [2]int64{32, 0} {
				t.Fatalf("wrong saved windows: inflight=%q A=%+v B=%+v", inFlightID, savedA, savedB)
			}
			wantSends := []string{inFlightID, savedB.ID}
			var wantRecovered []*tracker.Batch
			switch tc.failOn {
			case 1:
				wantSends = wantSends[:1]
				wantRecovered = []*tracker.Batch{savedA, savedB}
			case 2:
				wantRecovered = []*tracker.Batch{savedB}
			}
			if !reflect.DeepEqual(sends, wantSends) {
				t.Fatalf("sent IDs %v, want %v", sends, wantSends)
			}
			if got := readQueue(t, path); !reflect.DeepEqual(got, wantRecovered) {
				t.Fatalf("restart recovered %+v, want %+v", got, wantRecovered)
			}
		})
	}
}

// Read a copy so acknowledging the head can inspect the following batch
// without changing the live sender's file.
func readQueue(t *testing.T, path string) []*tracker.Batch {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(t.TempDir(), "queue-copy.json")
	if err := os.WriteFile(copyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	restored := tracker.New()
	restored.EnablePersistence(copyPath)
	var result []*tracker.Batch
	for batch := restored.Unacked(); batch != nil; batch = restored.Unacked() {
		result = append(result, batch)
		if !restored.AckBatch(batch.ID) {
			t.Fatal("could not acknowledge copied batch")
		}
	}
	return result
}
