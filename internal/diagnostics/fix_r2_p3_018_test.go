package diagnostics

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// F-N-07-06: removeAt with an out-of-range selector result must be a
// no-op, never a slice panic.
func TestR2P3018RemoveAtOutOfRangeIsNoOp(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.items = append(q.items, queuedReport{report: Report{NodeID: 1}, size: 10})
	q.bytes = 10
	q.removeAt(-1)
	q.removeAt(1)
	q.removeAt(99)
	if len(q.items) != 1 || q.bytes != 10 {
		t.Fatalf("out-of-range removeAt mutated the queue: len=%d bytes=%d", len(q.items), q.bytes)
	}
	q.removeAt(0)
	if len(q.items) != 0 {
		t.Fatalf("valid removeAt did not remove: len=%d", len(q.items))
	}
}

// F-N-07-09: a base URL carrying a path prefix keeps the prefix; the
// ingest route is appended, not substituted.
func TestR2P3018NewChannelPreservesBasePathPrefix(t *testing.T) {
	resetA3TestLedger(t)
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid/prefix/", "token", dir, 231)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://panel.example.invalid/prefix" + ingestPath
	if ch.endpoint != want {
		t.Fatalf("endpoint = %q, want %q", ch.endpoint, want)
	}
	ch2, err := NewChannel("https://panel.example.invalid", "token", t.TempDir(), 232)
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://panel.example.invalid" + ingestPath; ch2.endpoint != want {
		t.Fatalf("host-only endpoint = %q, want %q", ch2.endpoint, want)
	}
}

// F-N-07-13: persistSnapshot must persist the lifted in-memory
// sequence, not the request's older one.
func TestR2P3018PersistSnapshotWritesLiftedSeq(t *testing.T) {
	resetA3TestLedger(t)
	dir := t.TempDir()
	ch := &Channel{forensicState: filepath.Join(dir, "diag-forensic-dropped-233")}
	ch.forensicSeq = 10
	if err := ch.persistSnapshot(forensicPersistRequest{seq: 3, value: 5}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(ch.forensicState)
	if err != nil {
		t.Fatal(err)
	}
	state, ok := parseForensicStateFile(raw)
	if !ok {
		t.Fatalf("persisted state does not parse: %s", raw)
	}
	if state.Seq != 10 || state.Value != 5 {
		t.Fatalf("persisted state = seq %d value %d, want seq 10 value 5", state.Seq, state.Value)
	}
}

// F-N-07-19: strict ACK decoding rejects unknown fields; the
// capitalised wire spelling still matches the json tags.
func TestR2P3018DecodeIngestAckRejectsUnknownFields(t *testing.T) {
	if _, ok := decodeIngestAck(strings.NewReader(`{"ack":true,"code":"QUEUED","extra":1}`)); ok {
		t.Fatal("ACK with unknown field was accepted")
	}
	ack, ok := decodeIngestAck(strings.NewReader(`{"Ack":true,"Code":"QUEUED"}`))
	if !ok || !ack.Ack || ack.Code != "QUEUED" {
		t.Fatalf("capitalised ACK rejected: %+v ok=%v", ack, ok)
	}
}

// F-N-07-03 (disproof pin): an admitted dropForensic producer is
// counted in forensicProducers before the DRAINING transition can
// land (both under subsystemStateMu), so prepareFinalPersist's
// producersStopped sample cannot miss it: the frozen final request
// reports clean=false rather than a false clean, and the late record
// is refused by the freeze. The receipt's "false clean" window does
// not exist.
func TestR2P3018DropForensicFreezeInterleaving(t *testing.T) {
	resetA3TestLedger(t)
	release := make(chan struct{})
	hook := func(*Channel) { <-release }
	forensicDropHook.Store(&hook)
	defer forensicDropHook.Store(nil)
	ch := &Channel{subsystemState: SubsystemActive}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ch.dropForensic()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for ch.forensicProducers.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("producer never admitted")
		}
		time.Sleep(time.Millisecond)
	}
	if !ch.setSubsystemState(SubsystemDraining) {
		t.Fatal("ACTIVE -> DRAINING refused")
	}
	request, ok := ch.prepareFinalPersist()
	if !ok {
		t.Fatal("prepareFinalPersist refused in DRAINING")
	}
	if request.clean {
		t.Fatal("final request claims clean while an admitted producer is still in flight")
	}
	close(release)
	<-done
	if got := ch.forensicDrops.Load(); got != 0 {
		t.Fatalf("frozen record was counted: drops=%d", got)
	}
}

// F-N-07-04 (disproof pin): the temporary growth charge is written
// and cleared inside the same q.mu critical section of
// enqueueForensic, so no observer (including drain, which also takes
// q.mu) can ever see a stale non-zero value, and the queue stays
// reusable after drain.
func TestR2P3018TemporaryChargeZeroAfterGrowthAndDrain(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	report := ForensicReport{NodeID: 7, Start: time.Now(), End: time.Now()}
	if !q.enqueueForensic(report, time.Now(), func() {}) {
		t.Fatal("first forensic enqueue rejected")
	}
	if q.forensicItemsTemporaryCharge != 0 || q.forensicItemsTemporaryHandle != 0 {
		t.Fatalf("temporary charge survived growth: charge=%d handle=%d",
			q.forensicItemsTemporaryCharge, q.forensicItemsTemporaryHandle)
	}
	if n := q.drain(); n != 1 {
		t.Fatalf("drain = %d, want 1", n)
	}
	if q.forensicItemsTemporaryCharge != 0 || q.forensicItemsTemporaryHandle != 0 {
		t.Fatal("temporary charge non-zero after drain")
	}
	if !q.enqueueForensic(report, time.Now(), func() {}) {
		t.Fatal("forensic enqueue after drain rejected: queue not reusable")
	}
}

// F-N-07-15: a failing M1 persist surfaces on the lifecycle log
// instead of being swallowed.
func TestR2P3018PersistM1LogsFailure(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ch := &Channel{
		state:    filepath.Join(blocker, "diag-m1-dropped-9"),
		stateLog: make(chan string, 4),
	}
	ch.drops.Store(1)
	if err := ch.persistM1(); err == nil {
		t.Fatal("persistM1 succeeded against an unusable state path")
	}
	select {
	case msg := <-ch.stateLog:
		if !strings.HasPrefix(msg, "persist=m1 error=") {
			t.Fatalf("unexpected log message %q", msg)
		}
	default:
		t.Fatal("persist failure produced no lifecycle log signal")
	}
}

// F-N-07-16/17 (pin): STOPPED_UNCLEAN is terminal in the frozen
// matrix; the shutdown defer cascade reaches STOPPED only from the
// DEGRADED_DISABLED origin.
func TestR2P3018ShutdownTerminalStateCascade(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemDraining}
	if !ch.setSubsystemState(SubsystemStoppedUnclean) {
		t.Fatal("DRAINING -> STOPPED_UNCLEAN refused")
	}
	if ch.setSubsystemState(SubsystemStopped) {
		t.Fatal("STOPPED_UNCLEAN -> STOPPED accepted; matrix says terminal")
	}
	ch2 := &Channel{subsystemState: SubsystemDegradedDisabled}
	if ch2.setSubsystemState(SubsystemStoppedUnclean) {
		t.Fatal("DEGRADED_DISABLED -> STOPPED_UNCLEAN accepted")
	}
	if !ch2.setSubsystemState(SubsystemStopped) {
		t.Fatal("DEGRADED_DISABLED -> STOPPED refused")
	}
}

// F-N-07-17 (pin): shutdown from INIT settles UNCLEAN, creates no
// forensic lineage file, and terminates at STOPPED via the
// DEGRADED_DISABLED exit.
func TestR2P3018ShutdownFromInitSkipsFinalPersist(t *testing.T) {
	resetA3TestLedger(t)
	dir := t.TempDir()
	ch := &Channel{
		queue:              newReportQueue(),
		forensicQueue:      newReportQueue(),
		state:              filepath.Join(dir, "diag-m1-dropped-234"),
		forensicState:      filepath.Join(dir, "diag-forensic-dropped-234"),
		subsystemState:     SubsystemInit,
		ownerExited:        make(chan struct{}),
		forensicExitBudget: 100 * time.Millisecond,
	}
	delivery := make(chan forensicDeliveryResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ch.shutdown(nil, nil, 0, false, delivery, func(forensicDeliveryResult, bool) {}, nil)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown from INIT did not return")
	}
	if _, err := os.Lstat(ch.forensicState); !os.IsNotExist(err) {
		t.Fatalf("forensic lineage file created by INIT shutdown: %v", err)
	}
	if got := ch.currentSubsystemState(); got != SubsystemStopped {
		t.Fatalf("final state = %s, want STOPPED (DEGRADED_DISABLED exit)", got)
	}
	ch.ownerMu.Lock()
	result := ch.ownerExitResult
	ch.ownerMu.Unlock()
	if result != ExitUncleanStop {
		t.Fatalf("exit result = %s, want UNCLEAN_STOP", result)
	}
}

// F-N-07-18: when the in-flight delivery result never arrives, the
// shutdown settlement goroutine must still release the pending
// handle and clear forensicPending within the exit budget instead
// of blocking on the delivery channel forever.
func TestR2P3018LateDeliverySettlementTimesOut(t *testing.T) {
	resetA3TestLedger(t)
	dir := t.TempDir()
	handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, 16)
	if !ok {
		t.Fatal("could not reserve settlement handle")
	}
	agentForensicBudget.commitHandle(handle)
	ch := &Channel{
		queue:              newReportQueue(),
		forensicQueue:      newReportQueue(),
		state:              filepath.Join(dir, "diag-m1-dropped-235"),
		forensicState:      filepath.Join(dir, "diag-forensic-dropped-235"),
		subsystemState:     SubsystemActive,
		ownerExited:        make(chan struct{}),
		forensicExitBudget: 50 * time.Millisecond,
	}
	ch.forensicPending.Store(true)
	never := make(chan forensicDeliveryResult)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ch.shutdown(nil, nil, handle, true, never, func(forensicDeliveryResult, bool) {}, nil)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not return after the in-flight deadline")
	}
	deadline := time.Now().Add(5 * time.Second)
	for ch.forensicPending.Load() {
		if time.Now().After(deadline) {
			t.Fatal("forensicPending never cleared: settlement goroutine blocked on a result that never arrives")
		}
		time.Sleep(time.Millisecond)
	}
}

// F-N-07-14: lazy forensicQueue writes (enqueueForensic on a
// zero-value channel) and queueMu-synchronised snapshots must be
// race-free.
func TestR2P3018ForensicQueueSnapshotConcurrent(t *testing.T) {
	resetA3TestLedger(t)
	ch := &Channel{queue: newReportQueue()}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(node int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				ch.enqueueForensic(ForensicReport{NodeID: node, Start: time.Now(), End: time.Now()})
			}
		}(i + 1)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if q := ch.forensicQueueSnapshot(); q != nil {
					_ = q.len()
				}
			}
		}()
	}
	wg.Wait()
	if ch.forensicQueueSnapshot() == nil {
		t.Fatal("forensic queue was never lazily created")
	}
}
