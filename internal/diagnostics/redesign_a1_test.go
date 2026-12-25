package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func TestPERS_T1BlockedWriteMidFlightCancel(t *testing.T) {
	_, baseline := agentForensicBudget.snapshot()
	ch := rd2ActiveChannel(t, t.TempDir(), 91)
	entered, gate := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	var calls atomic.Int32
	ch.forensicPersistFn = func(forensicPersistRequest) error {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-gate
		return nil
	}
	ch.forensicExitBudget = 150 * time.Millisecond
	cancel, done := rdRunChannel(t, ch)
	t.Cleanup(cancel)
	ch.dropForensic()
	rd2Await(t, entered, time.Second, "blocked owner write")
	cancel()
	rd2Await(t, done, time.Second, "bounded Run return")
	if calls.Load() != 1 {
		t.Fatalf("persistence calls while blocked=%d, want 1", calls.Load())
	}
	release()
	rd2Await(t, ch.ownerExited, time.Second, "owner join after releasing writer")
	rdWaitFor(t, "owner charges released before suite ledger reset", func() bool {
		_, current := agentForensicBudget.snapshot()
		return current[forensicBufferClass] == baseline[forensicBufferClass]
	})
}

func TestPERS_T2CleanRestartAndAbnormalMarker(t *testing.T) {
	dir := t.TempDir()
	rd2Write(t, filepath.Join(dir, "diag-forensic-dropped-92"),
		`{"value":15,"seq":1,"clean_shutdown":true,"counter_base_unverified":false}`)
	ch2 := rd2NewChannel(t, dir, 92)
	rd2CleanupChannel(t, ch2)
	if ch2.forensicPersisted != 15 {
		t.Fatalf("loaded=%d want=15", ch2.forensicPersisted)
	}
	d, u := ch2.forensicWatermarkSnapshot()
	if d != 15 || u {
		t.Fatalf("snapshot=(%d,%v), want=(15,false)", d, u)
	}
}

func TestPERS_T3AtomicStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 93)
	if err != nil {
		t.Fatal(err)
	}
	rd2CleanupChannel(t, ch)
	want := forensicStateFile{Value: 10, Seq: 7, CleanShutdown: false, CounterBaseUnverified: true}
	if err := ch.writeForensicState(want); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(ch.forensicState)
	if err != nil {
		t.Fatal(err)
	}
	var got forensicStateFile
	if json.Unmarshal(raw, &got) != nil || got != want {
		t.Fatalf("state=%+v want=%+v", got, want)
	}
}

func TestPERS_T4DirtyMarkFailureDegradesLog2(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 94)
	if err != nil {
		t.Fatal(err)
	}
	ch.forensicPersistFn = func(forensicPersistRequest) error { return errors.New("dirty") }
	marker := filepath.Join(dir, FirstInitMarkerName)
	rd2Write(t, marker, wave7ValidFirstInitMarker)
	ch.AuthorizeFirstInitialization(marker)
	rd2CleanupChannel(t, ch)
	if ch.currentSubsystemState() != SubsystemDegradedDisabled || !ch.forensicPersistenceDegraded.Load() {
		t.Fatal("dirty-mark failure did not degrade forensic")
	}
}

func TestPERS_T6ProcessLineageMarkerPersistsAcrossWindows(t *testing.T) {
	// F-N-10-06: the previous body only re-read the same snapshot
	// three times without ever advancing a window. Here each
	// window is a real persistence cycle: drops accumulate, the
	// single owner persists the new watermark to the state file,
	// and the process-lineage marker (historicalUnverified) must
	// still be reported after every cycle.
	resetA3TestLedger(t)
	dir := t.TempDir()
	ch := &Channel{
		historicalUnverified:  true,
		forensicState:         filepath.Join(dir, "diag-forensic-dropped-906"),
		forensicPersistSignal: make(chan forensicPersistRequest, 1),
		forensicWake:          make(chan struct{}, 1),
		ownerExited:           make(chan struct{}),
	}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(10)
	if !ch.startForensicOwner() {
		t.Fatal("persistence owner did not start")
	}
	defer func() {
		close(ch.forensicPersistSignal)
		rd2Await(t, ch.ownerExited, 2*time.Second, "owner exit")
	}()
	persistCycle := func(drops int, wantPersisted uint64) {
		t.Helper()
		for i := 0; i < drops; i++ {
			ch.recordForensicDrop()
		}
		rdWaitFor(t, "owner persists new watermark", func() bool {
			d, _ := ch.forensicWatermarkSnapshot()
			return d == wantPersisted
		})
		if d, u := ch.forensicWatermarkSnapshot(); d != wantPersisted || !u {
			t.Fatalf("after persist cycle snapshot=(%d,%v), want=(%d,true)", d, u, wantPersisted)
		}
	}
	persistCycle(5, 15)
	persistCycle(3, 18)
	persistCycle(2, 20)
	if state := rd2ReadState(t, ch.forensicState); state.Value != 20 || !state.CounterBaseUnverified {
		t.Fatalf("state file=%+v, want value=20 with lineage marker set", state)
	}
}

func TestPERS_T5ReportUsesDurableWatermark(t *testing.T) {
	ch := &Channel{}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	ch.historicalUnverified = false
	d, u := ch.forensicWatermarkSnapshot()
	if d != 10 || !u {
		t.Fatalf("snapshot=(%d,%v), want=(10,true)", d, u)
	}
}

func TestPERS_T7SecondOwnerForbidden(t *testing.T) {
	// Two independent Channel instances over the SAME forensic state
	// file (real NewChannel construction, real file path): while the
	// first instance's persistence owner is blocked inside a persist
	// and has not joined, the second instance must be refused
	// ownership of that file, and the first owner's ownership must
	// remain intact and functional.
	dir := t.TempDir()
	seed, err := NewChannel("https://panel.example.invalid", "token", dir, 301)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.writeForensicState(forensicStateFile{Value: 0, Seq: 0, CleanShutdown: true}); err != nil {
		t.Fatal(err)
	}
	first, err := NewChannel("https://panel.example.invalid", "token", dir, 301)
	if err != nil {
		t.Fatal(err)
	}
	if !first.ownerStarted {
		t.Fatal("first channel did not claim the persistence owner at construction")
	}
	if first.forensicState != seed.forensicState {
		t.Fatal("test channels do not share the same forensic state file path")
	}
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	first.forensicPersistFn = func(forensicPersistRequest) error {
		entered <- struct{}{}
		<-gate
		return nil
	}
	first.dropForensic()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first owner did not enter the blocked persist")
	}
	// The first owner is now blocked and unjoined. A second,
	// independent Channel instance for the same file must be refused.
	second, err := NewChannel("https://panel.example.invalid", "token", dir, 301)
	if err != nil {
		t.Fatal(err)
	}
	if second.ownerStarted {
		t.Fatal("second instance claimed ownership of a file with a live blocked owner")
	}
	if second.startForensicOwner() {
		t.Fatal("second instance startForensicOwner was not refused while first owner is blocked")
	}
	if got := second.currentSubsystemState(); got != SubsystemDegradedDisabled {
		t.Fatalf("second instance state=%s, want DEGRADED_DISABLED (ownership refused)", got)
	}
	if !first.ownerStarted {
		t.Fatal("first owner lost ownership to the second instance")
	}
	select {
	case <-first.ownerExited:
		t.Fatal("first owner exited while blocked")
	default:
	}
	// Release the blocked persist: the first owner must still be the
	// one that completes persistence for this file.
	close(gate)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d, _ := first.forensicWatermarkSnapshot(); d == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d, _ := first.forensicWatermarkSnapshot(); d != 1 {
		t.Fatalf("first owner did not persist after release: durable=%d, want 1", d)
	}
	if second.ownerStarted {
		t.Fatal("second instance took ownership after the first owner recovered")
	}
}

func TestPERS_T8CoalescingRecoveryBounds(t *testing.T) {
	// F-N-10-07: the previous body compared three literals and
	// never invoked any recovery logic. Here the real owner
	// executes real persist requests: a recovery to 12 of 15
	// live drops must be ACKed and land exactly at 12 (between
	// the old durable watermark 10 and the live total 15), and
	// a stale recovery to 11 must be refused without moving
	// the watermark.
	resetA3TestLedger(t)
	dir := t.TempDir()
	ch := &Channel{
		forensicState:         filepath.Join(dir, "diag-forensic-dropped-908"),
		forensicPersistSignal: make(chan forensicPersistRequest, 1),
		forensicWake:          make(chan struct{}, 1),
		ownerExited:           make(chan struct{}),
	}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	if !ch.startForensicOwner() {
		t.Fatal("persistence owner did not start")
	}
	defer func() {
		close(ch.forensicPersistSignal)
		rd2Await(t, ch.ownerExited, 2*time.Second, "owner exit")
	}()
	send := func(seq, value uint64) forensicPersistAck {
		t.Helper()
		ack := make(chan forensicPersistAck, 1)
		ch.forensicPersistSignal <- forensicPersistRequest{seq: seq, value: value, ack: ack}
		select {
		case got := <-ack:
			return got
		case <-time.After(2 * time.Second):
			t.Fatalf("no ACK for persist seq=%d value=%d", seq, value)
			return forensicPersistAck{}
		}
	}
	acked := send(1, 12)
	if acked.Seq != 1 || acked.Value != 12 {
		t.Fatalf("recovery ACK=%+v, want seq=1 value=12", acked)
	}
	d, _ := ch.forensicWatermarkSnapshot()
	if ch.forensicPersisted > acked.Value || acked.Value > ch.forensicDrops.Load() || d != acked.Value {
		t.Fatalf("ACK recovery bound violated: persisted=%d ack=%d live=%d snapshot=%d",
			ch.forensicPersisted, acked.Value, ch.forensicDrops.Load(), d)
	}
	stale := send(2, 11)
	if stale.Value != 0 {
		t.Fatalf("stale recovery ACK=%+v, want zero ACK (refused)", stale)
	}
	if d, _ := ch.forensicWatermarkSnapshot(); d != 12 {
		t.Fatalf("stale recovery moved watermark to %d, want 12", d)
	}
}

func TestPERS_T11LateCompletionOwnershipAndNoSecondOwner(t *testing.T) {
	ch := &Channel{forensicPersistSignal: make(chan forensicPersistRequest, 1),
		ownerExited: make(chan struct{})}
	ch.forensicExitBudget = 20 * time.Millisecond
	if !ch.startForensicOwner() {
		t.Fatal("first startForensicOwner was refused")
	}
	ch.ownerMu.Lock()
	ch.ownerExitResult = ExitOwnerUnjoined
	ch.ownerMu.Unlock()
	// F-N-10-14: the no-second-owner invariant is asserted on the
	// second call's own return value and on the recorded exit result,
	// not only on the ownerStarted flag: a second owner start must be
	// refused outright and must not disturb the first owner's
	// (late, unjoined) exit result.
	if ch.startForensicOwner() {
		t.Fatal("second startForensicOwner was not refused: a second owner was started")
	}
	if !ch.ownerRunning() {
		t.Fatal("late completion introduced a second owner")
	}
	ch.ownerMu.Lock()
	result := ch.ownerExitResult
	ch.ownerMu.Unlock()
	if result != ExitOwnerUnjoined {
		t.Fatalf("second start changed the exit result: got %q, want %q", result, ExitOwnerUnjoined)
	}
	select {
	case <-ch.ownerExited:
		t.Fatal("owner exited while its persist signal channel is still open")
	default:
	}
	// Exactly one owner goroutine exists: closing the persist signal
	// must end it, observed through the single ownerExited channel.
	close(ch.forensicPersistSignal)
	select {
	case <-ch.ownerExited:
	case <-time.After(2 * time.Second):
		t.Fatal("owner goroutine did not exit after the persist signal closed")
	}
}

func TestPERS_T15OptionalWireMarkerTrueFalseAbsent(t *testing.T) {
	for _, marker := range []*bool{boolPtr(true), boolPtr(false), nil} {
		raw, err := json.Marshal(ForensicReport{DroppedCounterBaseUnverified: marker})
		if err != nil {
			t.Fatal(err)
		}
		var got ForensicReport
		if json.Unmarshal(raw, &got) != nil {
			t.Fatal("wire marker failed type validation")
		}
		if (marker == nil) != (got.DroppedCounterBaseUnverified == nil) {
			t.Fatal("absent marker semantics changed")
		}
	}
}

func TestPERS_T9FirstInitializationAuthorization(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 95)
	if err != nil {
		t.Fatal(err)
	}
	if ch.InitializeBrandNewLineage() {
		t.Fatal("ENOENT was inferred as authorized initialization")
	}
	rd2CleanupChannel(t, ch)
	marker := filepath.Join(dir, FirstInitMarkerName)
	rd2Write(t, marker, wave7ValidFirstInitMarker)
	ch.AuthorizeFirstInitialization(marker)
	if !ch.InitializeBrandNewLineage() {
		t.Fatal("explicit authorization was not accepted")
	}
}

func TestPERS_T10LineageLossNeverAutoInitializes(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 96)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.forensicPersistenceDegraded.Load() {
		t.Fatal("ENOENT did not degrade lineage")
	}
	if ch.forensicDrops.Load() != 0 {
		t.Fatal("lineage loss reset to zero")
	}
}

func TestPERS_T12HistoricalDistrustSurvivesCleanWrite(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 97)
	if err != nil {
		t.Fatal(err)
	}
	state := forensicStateFile{Value: 3, Seq: 2, CleanShutdown: false, CounterBaseUnverified: true}
	if err := ch.writeForensicState(state); err != nil {
		t.Fatal(err)
	}
	state.CleanShutdown = true
	if err := ch.writeForensicState(state); err != nil {
		t.Fatal(err)
	}
	ch2, err := NewChannel("https://panel.example.invalid", "token", dir, 97)
	if err != nil {
		t.Fatal(err)
	}
	if !ch2.historicalUnverified {
		t.Fatal("historical distrust was cleared by clean shutdown")
	}
}

func TestPERS_T13WatermarkLagRecoverable(t *testing.T) {
	ch := &Channel{}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	if _, u := ch.forensicWatermarkSnapshot(); !u {
		t.Fatal("lag marker should be true")
	}
	ch.forensicPersisted = 15
	if _, u := ch.forensicWatermarkSnapshot(); u {
		t.Fatal("lag marker should recover when durable catches up")
	}
}

func TestPERS_T14SameWindowSnapshot(t *testing.T) {
	ch := &Channel{}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	a, ua := ch.forensicWatermarkSnapshot()
	b, ub := ch.forensicWatermarkSnapshot()
	if a != b || ua != ub {
		t.Fatalf("inconsistent snapshots: (%d,%v) (%d,%v)", a, ua, b, ub)
	}
}

func TestLIFE_L1LegalTransitions(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemInit}
	if !ch.setSubsystemState(SubsystemActive) {
		t.Fatal("INIT->ACTIVE rejected")
	}
	if !ch.setSubsystemState(SubsystemDraining) {
		t.Fatal("ACTIVE->DRAINING rejected")
	}
	if !ch.setSubsystemState(SubsystemPersisting) {
		t.Fatal("DRAINING->PERSISTING rejected")
	}
	if !ch.setSubsystemState(SubsystemStopped) {
		t.Fatal("PERSISTING->STOPPED rejected")
	}
	ch.subsystemState = SubsystemActive
	if ch.setSubsystemState(SubsystemStopped) {
		t.Fatal("illegal ACTIVE->STOPPED accepted")
	}
}

func TestLIFE_L4AbandonedWindowNoReport(t *testing.T) {
	// F-N-10-08: the previous body only checked the state
	// label. Here the abandoned window is actually sealed
	// through the production path: the M1 report must still be
	// queued (the seal really ran) while no forensic report may
	// be queued and no forensic drop may be recorded for the
	// abandoned window.
	resetA3TestLedger(t)
	ch := &Channel{subsystemState: SubsystemActive, queue: newReportQueue(), forensicQueue: newReportQueue()}
	c := NewCollector(ch, nil, 1)
	now := time.Now().UTC().Truncate(windowSize)
	c.enabled = true
	c.start, c.since, c.last = now, now, now
	c.observed = 3
	c.SetForensicEnabled(false)
	if c.windowState != WindowAbandoned {
		t.Fatalf("window=%s want=ABANDONED", c.windowState)
	}
	c.seal(now.Add(windowSize))
	if got := ch.queue.len(); got != 1 {
		t.Fatalf("M1 queue len=%d, want 1 (seal did not run)", got)
	}
	if got := ch.forensicQueue.len(); got != 0 {
		t.Fatalf("abandoned window queued %d forensic reports, want 0", got)
	}
	if got := ch.forensicDrops.Load(); got != 0 {
		t.Fatalf("abandoned window recorded %d forensic drops, want 0", got)
	}
	if c.windowState != WindowAbandoned {
		t.Fatalf("seal overwrote window state: %s", c.windowState)
	}
}

func TestLIFE_L6DegradationResetAtNewWindow(t *testing.T) {
	c := NewCollector(&Channel{}, nil, 1)
	c.forensicUntrackedDegraded = true
	c.reset(time.Now(), time.Now())
	if c.forensicUntrackedDegraded {
		t.Fatal("degradation fact not initialized for new window")
	}
}

func TestLIFE_L2ShutdownConcurrentSessionAndRollover(t *testing.T) {
	// F-N-10-12: the name promises a concurrent session lifecycle and
	// a window rollover alongside shutdown; both are now exercised
	// for real instead of only timing Run's return after an immediate
	// cancel. Sessions are opened from concurrent goroutines while
	// Run is live, the window is rolled over by backdating its start
	// past a full windowSize so the next Run tick seals and resets
	// it, live sessions must survive the rollover (RD-05), and only
	// then is shutdown timed.
	ch := &Channel{subsystemState: SubsystemActive, queue: newReportQueue(),
		forensicQueue: newReportQueue()}
	c := NewCollector(ch, nil, 1)
	c.SetGeneration(nil)
	sealed := make(chan struct{}, 1)
	c.afterWindowSeal = func() {
		select {
		case sealed <- struct{}{}:
		default:
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	const sessionCount = 4
	opened := make(chan *Session, sessionCount)
	var wg sync.WaitGroup
	for i := 0; i < sessionCount; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if s := c.Open(10+id, rd2A2Source, rd2A2Target, false, 443); s != nil {
				opened <- s
			}
		}(i)
	}
	wg.Wait()
	close(opened)
	sessions := make([]*Session, 0, sessionCount)
	for s := range opened {
		sessions = append(sessions, s)
	}
	if len(sessions) != sessionCount {
		t.Fatalf("concurrent opens produced %d sessions, want %d", len(sessions), sessionCount)
	}
	c.mu.Lock()
	backdated := c.start.Add(-windowSize - time.Second)
	c.start = backdated
	c.mu.Unlock()
	select {
	case <-sealed:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not roll the window over after its start was backdated")
	}
	c.mu.Lock()
	rolledStart := c.start
	activeAfterRollover := len(c.active)
	c.mu.Unlock()
	if !rolledStart.Equal(backdated.Add(windowSize)) {
		t.Fatalf("window start after rollover = %s, want %s", rolledStart, backdated.Add(windowSize))
	}
	if activeAfterRollover != sessionCount {
		t.Fatalf("rollover dropped live sessions: %d active, want %d", activeAfterRollover, sessionCount)
	}
	for _, s := range sessions {
		s.CloseWithReason(ReasonEstablished)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not complete concurrently with session lifecycle")
	}
}

func TestLIFE_L3DrainingRejectsNewSketch(t *testing.T) {
	// F-N-10-09: the previous body set forensicEnabled=false
	// itself and then asserted that very write (a tautology).
	// Here the collector stays locally enabled and the DRAINING
	// channel state alone must refuse new forensic work: no
	// sketch may be created for a new session and the channel
	// must refuse a forensic enqueue.
	resetA3TestLedger(t)
	ch := &Channel{subsystemState: SubsystemDraining}
	c := NewCollector(ch, nil, 1)
	now := time.Now().UTC()
	c.reset(now, now)
	c.enabled = true
	if !c.forensicEnabled {
		t.Fatal("precondition: collector must start locally enabled")
	}
	if c.forensicCollecting() {
		t.Fatal("DRAINING channel admitted forensic collection")
	}
	s := c.openSession(now, 7, rd2Source, rd2Target, false, 443, true, "", false)
	if s == nil {
		t.Fatal("DRAINING must not reject the M1 session itself")
	}
	if c.forensicUsers != nil && c.forensicUsers.Len() != 0 {
		t.Fatalf("DRAINING created %d forensic sketches, want 0", c.forensicUsers.Len())
	}
	if status := ch.enqueueForensic(ForensicReport{NodeID: 1}); status != ForensicStopping {
		t.Fatalf("enqueueForensic in DRAINING=%v, want ForensicStopping", status)
	}
	if ch.forensicQueue != nil && ch.forensicQueue.len() != 0 {
		t.Fatalf("DRAINING queued %d forensic reports, want 0", ch.forensicQueue.len())
	}
	if ch.currentSubsystemState() != SubsystemDraining {
		t.Fatal("channel state changed during rejection checks")
	}
}

func TestLIFE_L5SealedQueueSetReconciliation(t *testing.T) {
	// F-N-10-10: the previous body reconciled hard-coded
	// literals (delivered=0, dropped=0) against one real
	// pending count. Here every term comes from the queue
	// itself or from the real delivery/drop paths: generated
	// counts admission attempts, delivered counts reports
	// actually popped, dropped counts the queue's own onDrop
	// accounting, and pending is the live queue length.
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 2
	var droppedCount atomic.Int64
	onDrop := func() { droppedCount.Add(1) }
	generated, delivered := 0, 0
	enqueue := func(node int) {
		generated++
		q.enqueueForensic(ForensicReport{NodeID: node, Rows: []ForensicRow{{UserID: node}}},
			time.Now(), onDrop)
	}
	deliver := func() {
		if _, ok := q.popForensic(); ok {
			delivered++
		}
	}
	enqueue(1)
	enqueue(2)
	deliver()
	enqueue(3)
	// The queue is now full (2/2): the next admission must be
	// accounted as exactly one drop (eviction or rejection).
	enqueue(4)
	if got := droppedCount.Load(); got != 1 {
		t.Fatalf("dropped=%d, want exactly 1 for the over-capacity admission", got)
	}
	deliver()
	deliver()
	pending := q.len()
	dropped := int(droppedCount.Load())
	if generated != delivered+pending+dropped {
		t.Fatalf("generated=%d delivered=%d pending=%d dropped=%d",
			generated, delivered, pending, dropped)
	}
	if delivered != 3 || pending != 0 {
		t.Fatalf("delivered=%d pending=%d, want 3/0", delivered, pending)
	}
}

func TestLIFE_L7SameWindowDisableEnableAbandonsWindow(t *testing.T) {
	c := NewCollector(&Channel{}, nil, 1)
	c.SetForensicEnabled(false)
	c.SetForensicEnabled(true)
	if c.windowState != WindowAbandoned {
		t.Fatalf("same-window disable/enable window=%s, want ABANDONED", c.windowState)
	}
}

func TestLIFE_L8StoppedLateCallDoesNotChangeM1(t *testing.T) {
	// F-N-10-11: the previous body never issued a late call.
	// Here real late calls are issued against a STOPPED
	// channel — an M1 report enqueue, a forensic drop and a
	// forensic enqueue — and every counter and queue must be
	// exactly unchanged.
	resetA3TestLedger(t)
	ch := &Channel{subsystemState: SubsystemStopped, queue: newReportQueue(), forensicQueue: newReportQueue()}
	ch.drops.Store(7)
	ch.forensicDrops.Store(9)
	beforeDrops := ch.drops.Load()
	beforeForensicDrops := ch.forensicDrops.Load()
	ch.enqueue(Report{NodeID: 1, Type: "diag.m1.v1"})
	ch.dropForensic()
	if status := ch.enqueueForensic(ForensicReport{NodeID: 1}); status != ForensicStopping {
		t.Fatalf("late forensic enqueue=%v, want ForensicStopping", status)
	}
	if ch.drops.Load() != beforeDrops {
		t.Fatalf("late calls changed M1 drops: %d -> %d", beforeDrops, ch.drops.Load())
	}
	if ch.forensicDrops.Load() != beforeForensicDrops {
		t.Fatalf("late calls changed forensic drops: %d -> %d", beforeForensicDrops, ch.forensicDrops.Load())
	}
	if got := ch.queue.len(); got != 0 {
		t.Fatalf("late M1 report was queued: len=%d", got)
	}
	if got := ch.forensicQueue.len(); got != 0 {
		t.Fatalf("late forensic report was queued: len=%d", got)
	}
	if ch.currentSubsystemState() != SubsystemStopped {
		t.Fatal("late calls changed subsystem state")
	}
}

func TestLIFE_L9StateLogRedactedAndNonBlocking(t *testing.T) {
	// F-N-10-13: both halves of the name are now exercised.
	// Redaction: the channel carries credential/endpoint/state-path
	// sentinels; the emitted line must be exactly the state name and
	// contain none of them. Non-blocking: with the capacity-1 log
	// full, a further call must return promptly and drop its line
	// instead of blocking the caller.
	ch := &Channel{subsystemState: SubsystemActive, stateLog: make(chan string, 1),
		token: "sentinel-token-9f3c", endpoint: "https://sentinel-endpoint.invalid",
		state: "/sentinel/state-path"}
	ch.logSubsystemState()
	got := <-ch.stateLog
	if got != "state=ACTIVE" {
		t.Fatalf("log=%q", got)
	}
	for _, sentinel := range []string{ch.token, ch.endpoint, ch.state} {
		if strings.Contains(got, sentinel) {
			t.Fatalf("state log leaked %q: %q", sentinel, got)
		}
	}
	ch.logSubsystemState()
	if len(ch.stateLog) != 1 {
		t.Fatalf("state log holds %d lines, want the single filled slot", len(ch.stateLog))
	}
	returned := make(chan struct{})
	go func() {
		ch.logSubsystemState()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("logSubsystemState blocked on a full state log")
	}
	if len(ch.stateLog) != 1 {
		t.Fatalf("blocked-path call queued a line: %d lines, want 1 (drop, not queue)", len(ch.stateLog))
	}
	if got := <-ch.stateLog; got != "state=ACTIVE" {
		t.Fatalf("log=%q", got)
	}
}
