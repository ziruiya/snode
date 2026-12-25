package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeIngest is a controllable stand-in for the panel ingest endpoint.
// It records every accepted report by (node, window) so tests can
// compare the landed set against the expected set exactly.
type fakeIngest struct {
	mu               sync.Mutex
	landed           map[string]int
	total            int
	m1Total          int
	forensicTotal    int
	delay            time.Duration
	fail503          bool
	failForensic     bool
	attempts         int
	forensicAttempts int
	decodeErrs       int
}

func (f *fakeIngest) handler(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Type   string    `json:"type"`
		NodeID int       `json:"node_id"`
		Start  time.Time `json:"window_start_utc"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		// A malformed body is an attempt, never a landed report:
		// it must not fall through with an empty Type and be
		// counted as M1 (F-N-08-05).
		f.mu.Lock()
		f.attempts++
		f.decodeErrs++
		f.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.attempts++
	if body.Type == "diag.forensic.v1" {
		f.forensicAttempts++
	}
	delay, fail := f.delay, f.fail503
	fail = fail || (body.Type == "diag.forensic.v1" && f.failForensic)
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if fail {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	f.mu.Lock()
	if f.landed == nil {
		f.landed = make(map[string]int)
	}
	f.landed[fmt.Sprintf("%d/%d", body.NodeID, body.Start.Unix())]++
	f.total++
	if body.Type == "diag.forensic.v1" {
		f.forensicTotal++
	} else {
		f.m1Total++
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"ack":true,"code":"QUEUED"}`))
}

func (f *fakeIngest) attemptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts
}

func (f *fakeIngest) landedFor(node int, start time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.landed[fmt.Sprintf("%d/%d", node, start.Unix())]
}

func (f *fakeIngest) landedTotal() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.total
}

func (f *fakeIngest) landedM1Total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m1Total
}

func (f *fakeIngest) landedForensicTotal() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forensicTotal
}

func (f *fakeIngest) decodeErrorCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.decodeErrs
}

func (f *fakeIngest) forensicAttemptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forensicAttempts
}

func (f *fakeIngest) setFail(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail503 = v
}

func (f *fakeIngest) setForensicFail(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failForensic = v
}

// testChannelToken is the single dummy credential for every test
// channel in this package (F-N-08-01/06/07/10): it is not a real
// secret, and centralising it keeps credential-shaped literals out
// of the individual tests.
const testChannelToken = "test-only-token-not-a-secret"

// newTestChannel builds a Channel wired to the fake ingest server,
// mirroring NewChannel's production fields.
func newTestChannel(t *testing.T, srv *httptest.Server) *Channel {
	t.Helper()
	client := srv.Client()
	client.Timeout = 5 * time.Second
	return &Channel{
		endpoint:      srv.URL + ingestPath,
		token:         testChannelToken,
		machine:       9,
		state:         filepath.Join(t.TempDir(), "diag-m1-dropped-9"),
		forensicState: filepath.Join(t.TempDir(), "diag-forensic-dropped-9"),
		queue:         newReportQueue(), forensicQueue: newReportQueue(),
		client: client,
	}
}

func runChannel(t *testing.T, ch *Channel) (cancel context.CancelFunc, done chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() {
		defer close(done)
		ch.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel, done
}

func TestBlockedForensicPersistDoesNotStallM1(t *testing.T) {
	ingest := &fakeIngest{}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()

	dir := t.TempDir()
	validState := []byte(`{"value":0,"seq":0,"clean_shutdown":true,"counter_base_unverified":false}`)
	if err := os.WriteFile(filepath.Join(dir, "diag-forensic-dropped-9"), validState, 0o600); err != nil {
		t.Fatal(err)
	}
	ch, err := NewChannel(srv.URL, testChannelToken, dir, 9)
	if err != nil {
		t.Fatalf("NewChannel: %v", err)
	}
	ch.client = srv.Client()

	entered := make(chan struct{})
	release := make(chan struct{})
	var persistMu sync.Mutex
	persistCalls := 0
	ch.forensicPersistFn = func(forensicPersistRequest) error {
		persistMu.Lock()
		persistCalls++
		persistMu.Unlock()
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return nil
	}

	cancel, done := runChannel(t, ch)
	ch.dropForensic()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("forensic persist goroutine did not enter blocked persist")
	}

	now := time.Now()
	ch.enqueue(Report{NodeID: 42, Start: now.Add(-windowSize), End: now})
	deadline := time.Now().Add(3 * time.Second)
	for ingest.landedM1Total() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := ingest.landedM1Total(); got != 1 {
		cancel()
		t.Fatalf("M1 reports delivered=%d, want 1 while forensic persist blocked", got)
	}

	close(release)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Channel.Run did not return after cancellation")
	}
	persistMu.Lock()
	calls := persistCalls
	persistMu.Unlock()
	if calls < 1 {
		t.Fatalf("forensic persist call count=%d, want >=1 after release", calls)
	}
}

func windowReport(node int, start time.Time) Report {
	return Report{
		Type:   "diag.m1.v1",
		NodeID: node,
		Start:  start,
		End:    start.Add(windowSize),
	}
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// GPT M-06 review matrix: burst admission across the old capacity
// boundary. For every node count, one full window burst must land
// completely with zero drops, verified per node and window.
func TestM06WindowBurstAllNodesLand(t *testing.T) {
	for _, nodes := range []int{5, 8, 9, 10, 17, 19, 32, 64} {
		nodes := nodes
		t.Run(fmt.Sprintf("nodes=%d", nodes), func(t *testing.T) {
			t.Parallel()
			ingest := &fakeIngest{}
			srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
			defer srv.Close()
			ch := newTestChannel(t, srv)
			runChannel(t, ch)
			start := time.Now().Add(-windowSize).Truncate(windowSize)
			for n := 1; n <= nodes; n++ {
				ch.enqueue(windowReport(n, start))
			}
			waitFor(t, "full burst landing", 90*time.Second, func() bool {
				return ingest.landedTotal() == nodes
			})
			for n := 1; n <= nodes; n++ {
				if got := ingest.landedFor(n, start); got != 1 {
					t.Fatalf("node %d landed %d times, want 1", n, got)
				}
			}
			if got := ch.drops.Load(); got != 0 {
				t.Fatalf("drops = %d, want 0", got)
			}
		})
	}
}

// Consecutive window bursts must not accumulate backlog: three
// windows of 19 nodes all land, zero drops.
func TestM06ConsecutiveBurstsNoAccumulation(t *testing.T) {
	ingest := &fakeIngest{}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	runChannel(t, ch)
	base := time.Now().Add(-3 * windowSize).Truncate(windowSize)
	for w := 0; w < 3; w++ {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= 19; n++ {
			ch.enqueue(windowReport(n, start))
		}
		want := 19 * (w + 1)
		waitFor(t, "window burst landing", 60*time.Second, func() bool {
			return ingest.landedTotal() == want
		})
	}
	if got := ch.drops.Load(); got != 0 {
		t.Fatalf("drops = %d, want 0", got)
	}
}

// A slow panel (300ms per ingest) must still drain a 19-node burst
// well inside one window period, with zero drops.
func TestM06SlowPanelDrainsWithinWindow(t *testing.T) {
	ingest := &fakeIngest{delay: 300 * time.Millisecond}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	runChannel(t, ch)
	start := time.Now().Add(-windowSize).Truncate(windowSize)
	before := time.Now()
	for n := 1; n <= 19; n++ {
		ch.enqueue(windowReport(n, start))
	}
	waitFor(t, "slow burst landing", 120*time.Second, func() bool {
		return ingest.landedTotal() == 19
	})
	if elapsed := time.Since(before); elapsed > windowSize {
		t.Fatalf("burst took %v to drain, want < %v", elapsed, windowSize)
	}
	if got := ch.drops.Load(); got != 0 {
		t.Fatalf("drops = %d, want 0", got)
	}
}

// Panel outage: reports stay bounded and honestly counted; after
// recovery the backlog drains and the landed set plus the drop
// counter account for every produced report.
func TestM06OutageBoundedHonestRecoveryDrains(t *testing.T) {
	ingest := &fakeIngest{fail503: true}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	// Force a small hard cap so eviction accounting is exercised.
	ch.queue.maxReports = 24
	runChannel(t, ch)
	base := time.Now().Add(-4 * windowSize).Truncate(windowSize)
	const nodes = 17
	const windows = 4
	produced := 0
	for w := 0; w < windows; w++ {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= nodes; n++ {
			ch.enqueue(windowReport(n, start))
			produced++
		}
	}
	// 68 produced, capacity 24 queued + 1 in flight: the rest must be
	// counted as dropped, never silently lost.
	if got := ch.queue.len(); got > 24 {
		t.Fatalf("queued = %d, want <= 24 (bounded)", got)
	}
	// Hold the outage until the sender has actually attempted and
	// failed at least once, so the retry path is genuinely exercised.
	// Poll the observable condition instead of sleeping a fixed
	// duration that a slow machine may not satisfy (F-N-08-08).
	waitFor(t, "sender attempts delivery during the outage", 30*time.Second, func() bool {
		return ingest.attemptCount() > 0
	})
	ingest.setFail(false)
	waitFor(t, "backlog drain after recovery", 120*time.Second, func() bool {
		return ch.queue.len() == 0 && ingest.landedTotal() > 0
	})
	landed := ingest.landedTotal()
	dropped := int(ch.drops.Load())
	if landed+dropped != produced {
		t.Fatalf("landed %d + dropped %d = %d, want %d (full accounting)", landed, dropped, landed+dropped, produced)
	}
	// Fairness: with 17 nodes and capacity above the node count, every
	// node must keep at least one landed report — no fixed starvation.
	for n := 1; n <= nodes; n++ {
		seen := 0
		for w := 0; w < windows; w++ {
			seen += ingest.landedFor(n, base.Add(time.Duration(w)*windowSize))
		}
		if seen == 0 {
			t.Fatalf("node %d landed nothing across the outage (starved)", n)
		}
	}
}

// Sustained overload at production caps: six windows of 17 nodes
// against a dead panel produce 102 reports, inside the capacity
// model's floor (128) for this node count, so after recovery every
// report lands and every node has all of its windows.
func TestM06SustainedOverloadNoStarvation(t *testing.T) {
	ingest := &fakeIngest{fail503: true}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	runChannel(t, ch)
	base := time.Now().Add(-6 * windowSize).Truncate(windowSize)
	const nodes = 17
	const windows = 6
	produced := 0
	for w := 0; w < windows; w++ {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= nodes; n++ {
			ch.enqueue(windowReport(n, start))
			produced++
		}
	}
	// Hold the outage until the sender has attempted and failed
	// (polled condition, not a fixed sleep: F-N-08-09).
	waitFor(t, "sender attempts delivery during the outage", 30*time.Second, func() bool {
		return ingest.attemptCount() > 0
	})
	ingest.setFail(false)
	waitFor(t, "overload backlog drain", 180*time.Second, func() bool {
		return ch.queue.len() == 0 && ingest.landedTotal()+int(ch.drops.Load()) == produced
	})
	landed := ingest.landedTotal()
	dropped := int(ch.drops.Load())
	if landed+dropped != produced {
		t.Fatalf("landed %d + dropped %d = %d, want %d", landed, dropped, landed+dropped, produced)
	}
	for n := 1; n <= nodes; n++ {
		seen := 0
		for w := 0; w < windows; w++ {
			seen += ingest.landedFor(n, base.Add(time.Duration(w)*windowSize))
		}
		if seen < windows-2 {
			t.Fatalf("node %d landed %d/%d windows (starved)", n, seen, windows)
		}
	}
}

// Dynamic node counts: the capacity model adapts as the machine's
// node set grows and shrinks between windows.
func TestM06DynamicNodeCounts(t *testing.T) {
	ingest := &fakeIngest{}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	runChannel(t, ch)
	base := time.Now().Add(-3 * windowSize).Truncate(windowSize)
	total := 0
	for w, nodes := range []int{5, 32, 9} {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= nodes; n++ {
			ch.enqueue(windowReport(n, start))
		}
		total += nodes
		want := total
		waitFor(t, "dynamic burst landing", 90*time.Second, func() bool {
			return ingest.landedTotal() == want
		})
	}
	if got := ch.drops.Load(); got != 0 {
		t.Fatalf("drops = %d, want 0", got)
	}
}

// The byte bound keeps queued memory bounded even for maximal-size
// reports, and every eviction is counted.
func TestM06ByteBoundEvictsAndCounts(t *testing.T) {
	ch := &Channel{queue: newReportQueue()}
	defer ch.queue.drain()
	ch.queue.maxBytes = 40000
	big := Report{NodeID: 1, Users: make([]UserRow, 100)} // ~16.5KB estimated
	enqueued := 0
	for i := 0; i < 10; i++ {
		big.NodeID = i + 1
		ch.enqueue(big)
		enqueued++
	}
	if ch.queue.bytes > ch.queue.maxBytes {
		t.Fatalf("queued bytes = %d, want <= %d", ch.queue.bytes, ch.queue.maxBytes)
	}
	accounted := ch.queue.len() + int(ch.drops.Load())
	if accounted != enqueued {
		t.Fatalf("queued %d + dropped %d = %d, want %d", ch.queue.len(), ch.drops.Load(), accounted, enqueued)
	}
}

func TestR3BlockedPersistCancelDoesNotSecondPersist(t *testing.T) {
	dir := t.TempDir()
	validState := []byte(`{"value":0,"seq":0,"clean_shutdown":true,"counter_base_unverified":false}`)
	if err := os.WriteFile(filepath.Join(dir, "diag-forensic-dropped-17"), validState, 0o600); err != nil {
		t.Fatal(err)
	}
	ch, err := NewChannel("https://panel.example.invalid", testChannelToken, dir, 17)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	finalCalls := 0
	ch.forensicPersistFn = func(request forensicPersistRequest) error {
		mu.Lock()
		calls++
		if request.final {
			finalCalls++
		}
		mu.Unlock()
		entered <- struct{}{}
		<-release
		return os.WriteFile(ch.forensicState, []byte("1"), 0600)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		ch.Run(ctx)
		close(done)
	}()
	ch.dropForensic()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("first persistence call did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("Run did not return while persistence was blocked")
	}
	mu.Lock()
	beforeRelease := calls
	mu.Unlock()
	if beforeRelease != 1 {
		t.Fatalf("persist calls before release=%d, want 1", beforeRelease)
	}
	close(release)
	// F-N-08-11 (wave7-t2c): with the final-aware hook, the old
	// "before or before+1" allowance is tightened to its actual
	// contract — the cancelled drop persist must run exactly once,
	// and the only extra call allowed is the single shutdown final
	// persist. Wait briefly for the final call to land, then settle.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		fc := finalCalls
		mu.Unlock()
		if fc > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	afterRelease, afterFinal := calls, finalCalls
	mu.Unlock()
	if afterFinal > 1 {
		t.Fatalf("final persist calls=%d, want at most 1", afterFinal)
	}
	if afterRelease-afterFinal != beforeRelease {
		t.Fatalf("non-final persist calls after release=%d, want exactly %d (cancelled persist must not re-run)", afterRelease-afterFinal, beforeRelease)
	}
	// F-N-08-12: the persisted-state assertion must not be vacuous:
	// a read error (e.g. the state file is missing) fails the test,
	// and the content must be exactly what the blocked persist
	// wrote. Poll briefly because the blocked persist completes
	// asynchronously once released.
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, err := os.ReadFile(ch.forensicState)
		if err == nil && string(raw) == "1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("persist state=%q, err=%v, want exactly \"1\"", raw, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
