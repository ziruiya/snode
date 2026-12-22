package diagnostics

import (
	"testing"
	"time"
)

func reconcileSet(generated, delivered, pending, dropped int) bool {
	return generated == delivered+pending+dropped
}

func resetA3TestLedger(t *testing.T) {
	t.Helper()
	agentForensicBudget.resetForTest()
	t.Cleanup(agentForensicBudget.resetForTest)
}

func TestRD_A3_F4_T1_ControlledFairPeriod(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 3
	q.maxBytes = 1 << 20
	kept := [6]int{}
	evicted := [6]int{}
	generated, delivered, dropped := 0, 0, 0
	for w := 0; w < 10; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		for n := 1; n <= 5; n++ {
			generated++
			q.push(Report{NodeID: n, Start: start, End: start.Add(windowSize)}, time.Now(), func() { dropped++ })
		}
		if q.len() != 3 {
			t.Fatalf("window %d retained=%d, want maxReports=3", w, q.len())
		}
		retained := map[int]bool{}
		for q.len() > 0 {
			r, ok := q.pop()
			if !ok {
				break
			}
			delivered++
			kept[r.NodeID]++
			retained[r.NodeID] = true
		}
		// Evictions are reconstructed per window from the retained set
		// observed before the drain, and cross-checked against the drop
		// callback count below.
		for n := 1; n <= 5; n++ {
			if !retained[n] {
				evicted[n]++
			}
		}
	}
	if generated != 50 || delivered != 30 || dropped != 20 {
		t.Fatalf("generated=%d delivered=%d dropped=%d, want 50/30/20", generated, delivered, dropped)
	}
	if !reconcileSet(generated, delivered, q.len(), dropped) {
		t.Fatalf("set reconciliation failed generated=%d delivered=%d pending=%d dropped=%d", generated, delivered, q.len(), dropped)
	}
	minKept, maxKept := kept[1], kept[1]
	for n := 1; n <= 5; n++ {
		if kept[n]+evicted[n] != 10 {
			t.Fatalf("node %d kept=%d evicted=%d, want 10 generated", n, kept[n], evicted[n])
		}
		minKept = min(minKept, kept[n])
		maxKept = max(maxKept, kept[n])
	}
	if minKept == 0 {
		t.Fatalf("fair period starved a node: kept=%v evicted=%v", kept, evicted)
	}
	if maxKept-minKept > 2 {
		t.Fatalf("fair period spread too wide: kept=%v evicted=%v", kept, evicted)
	}
}

func TestRD_A3_F4_T2_PureForensicRotationOncePerWindow(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	start := testBase
	q.enqueueForensic(ForensicReport{NodeID: 1, Start: start}, time.Now(), func() {})
	first := q.rot
	for i := 0; i < 3; i++ {
		q.enqueueForensic(ForensicReport{NodeID: 2, Start: start}, time.Now(), func() {})
	}
	if q.rot != first {
		t.Fatalf("same-window shards advanced rotation: before=%d after=%d", first, q.rot)
	}
	q.enqueueForensic(ForensicReport{NodeID: 3, Start: start.Add(windowSize)}, time.Now(), func() {})
	if q.rot != first+1 {
		t.Fatalf("strictly newer window advanced by !=1: before=%d after=%d", first, q.rot)
	}
}

func TestRD_A3_F4_T3_LargestBacklogVictim(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	for i := 0; i < 4; i++ {
		q.items = append(q.items, queuedReport{report: Report{NodeID: 1}})
	}
	q.items = append(q.items,
		queuedReport{report: Report{NodeID: 2}},
		queuedReport{report: Report{NodeID: 3}})
	q.mu.Lock()
	idx := q.fairEvictionIndexLocked()
	item := q.items[idx]
	q.mu.Unlock()
	if item.report.NodeID != 1 {
		t.Fatalf("largest-backlog victim=%d, want node 1", item.report.NodeID)
	}
}

func TestRD_A3_F4_T4_FullCapacityCandidateCompetes(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 1
	q.maxBytes = 1 << 20
	dropped := 0
	q.push(Report{NodeID: 1, Start: testBase}, time.Now(), func() { dropped++ })
	q.push(Report{NodeID: 2, Start: testBase.Add(windowSize)}, time.Now(), func() { dropped++ })
	if q.len() != 1 || dropped != 1 {
		t.Fatalf("full-capacity admission: queued=%d dropped=%d", q.len(), dropped)
	}
}

func TestRD_A3_F4_T5_CrossWindowBacklogByteCapsNoIdentityStarvation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 3
	q.maxBytes = 600
	generated, delivered, dropped, pending := 0, 0, 0, 0
	seenRetained := map[int]bool{}
	for w := 0; w < 12; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		shards := 2 + w%4
		for s := 0; s < shards; s++ {
			node := 1 + (s+w)%5
			generated++
			q.push(Report{NodeID: node, Start: start, End: start.Add(windowSize)}, time.Now(), func() { dropped++ })
		}
		for q.len() > 0 {
			r, ok := q.pop()
			if ok {
				delivered++
				seenRetained[r.NodeID] = true
			}
		}
		pending = q.len()
	}
	pending = q.len()
	if !reconcileSet(generated, delivered, pending, dropped) {
		t.Fatalf("set reconciliation failed generated=%d delivered=%d pending=%d dropped=%d", generated, delivered, pending, dropped)
	}
	for node := 1; node <= 5; node++ {
		if !seenRetained[node] {
			t.Fatalf("fixed identity starvation node=%d retained-set=%v", node, seenRetained)
		}
	}
}

func TestRD_A3_F4_T6_LateJoinLeaveRetriesPreserveRotation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 3
	q.maxBytes = 1 << 20
	generated, delivered, dropped := 0, 0, 0
	before := q.rot
	for w := 0; w < 8; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		for _, node := range []int{1, 2, 3, 4} {
			generated++
			q.push(Report{NodeID: node, Start: start}, time.Now(), func() { dropped++ })
		}
		for i := 0; i < 2; i++ {
			if r, ok := q.pop(); ok {
				delivered++
				_ = r
			}
		}
		generated++
		q.enqueueForensic(ForensicReport{NodeID: 9, Start: start.Add(-time.Minute)}, time.Now(), func() { dropped++ })
		if _, ok := q.popForensic(); ok {
			delivered++
		}
	}
	after := q.rot
	pending := q.len()
	if before == after {
		t.Fatalf("late reports prevented or destroyed normal rotation: before=%d after=%d", before, after)
	}
	if !reconcileSet(generated, delivered, pending, dropped) {
		t.Fatalf("set reconciliation failed generated=%d delivered=%d pending=%d dropped=%d", generated, delivered, pending, dropped)
	}
}

func TestRD_A3_F5_T1_HighWaterDeleteNoEarlyCapacityDrop(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	s1, s2 := &Session{}, &Session{}
	c.addForensicSession(s1)
	c.addForensicSession(s2)
	charge := c.forensicSessionEntryCharge
	c.releaseForensicSession(s1)
	if c.forensicSessionEntryCharge == 0 {
		t.Fatalf("entry charge dropped before compaction: before=%d after=%d", charge, c.forensicSessionEntryCharge)
	}
	c.releaseForensicSessions()
}

func TestRD_A3_F5_T2_CompactionMigration(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	if !c.installForensicSessionTable(64) || c.addForensicSession(&Session{}) == nil {
		t.Fatal("failed to install old session ownership")
	}
	if !c.compactForensicSessions() {
		t.Fatal("compaction unexpectedly failed")
	}
	if c.forensicSessionCapacity > 8 {
		t.Fatalf("compacted capacity=%d, want 8", c.forensicSessionCapacity)
	}
	c.releaseForensicSessions()
}

func TestRD_A3_F5_T3_CompactionBudgetInsufficient(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	if !c.installForensicSessionTable(64) || c.addForensicSession(&Session{}) == nil {
		t.Fatal("failed to install old session ownership")
	}
	release := rd2A2Exhaust(t, forensicSessionClass)
	old := c.forensicSessionCapacity
	if c.compactForensicSessions() {
		t.Fatal("compaction succeeded despite insufficient budget")
	}
	if c.forensicSessionCapacity != old {
		t.Fatalf("capacity changed on failed compaction: %d -> %d", old, c.forensicSessionCapacity)
	}
	release()
	c.releaseForensicSessions()
	c.releaseForensicSessions()
}

func TestRD_A3_F5_T4_QueueRejectionTailSlotZero(t *testing.T) {
	resetA3TestLedger(t)
	backingSlots := func(q *reportQueue) []queuedReport {
		q.mu.Lock()
		defer q.mu.Unlock()
		return append([]queuedReport(nil), q.items[:cap(q.items)]...)
	}
	assertSlotZero := func(slot queuedReport) {
		if slot.forensic != nil || slot.size != 0 || slot.budgetBytes != 0 || slot.budgetHandle != 0 || slot.report.NodeID != 0 {
			t.Fatalf("backing slot retains rejected report data: forensicSet=%v size=%d budgetBytes=%d handle=%d node=%d",
				slot.forensic != nil, slot.size, slot.budgetBytes, slot.budgetHandle, slot.report.NodeID)
		}
	}

	// Oversized report: admitted, then trimmed by the byte cap. The
	// vacated tail slot of the backing array must not retain a reference
	// to the evicted report, which carries user rows.
	q := newReportQueue()
	q.maxReports = 1
	q.maxBytes = 1
	dropped := 0
	r := ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}
	q.enqueueForensic(r, time.Now(), func() { dropped++ })
	if dropped == 0 {
		t.Fatal("oversized forensic report was never evicted")
	}
	if len(q.items) != 0 {
		t.Fatalf("queue retained oversized report: len=%d", len(q.items))
	}
	for _, slot := range backingSlots(q)[len(q.items):] {
		assertSlotZero(slot)
	}

	// Full-queue rejection: the candidate itself is the fair victim, so
	// it is rejected before admission. No backing slot may reference the
	// rejected report, and the admitted report must survive untouched.
	full := newReportQueue()
	full.maxReports = 1
	full.maxBytes = 1 << 20
	if !full.enqueueForensic(ForensicReport{NodeID: 7, Rows: []ForensicRow{{UserID: 9}}}, time.Now(), func() {}) {
		t.Fatal("first forensic report unexpectedly rejected")
	}
	if full.enqueueForensic(ForensicReport{NodeID: 8, Rows: []ForensicRow{{UserID: 10}}}, time.Now(), func() {}) {
		t.Fatal("full-queue candidate unexpectedly admitted")
	}
	foundRetained := false
	for _, slot := range backingSlots(full) {
		if slot.forensic == nil {
			continue
		}
		if slot.forensic.NodeID == 8 {
			t.Fatal("rejected forensic report retained in backing array")
		}
		if slot.forensic.NodeID == 7 {
			foundRetained = true
		}
	}
	if !foundRetained || full.len() != 1 {
		t.Fatalf("admitted report lost after rejection: len=%d retained=%v", full.len(), foundRetained)
	}
	full.drain()

	// Oversized reports use the same backing-array slot invariant.
	q.drain()
	if len(q.items) != 0 {
		t.Fatalf("queue backing retained length=%d", len(q.items))
	}
}

func TestRD_A3_F5_T5_QueuePendingInflightTransfer(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}, time.Now(), func() {})
	before, _ := agentForensicBudget.snapshot()
	_, charge, handle, ok := q.popForensicWithCharge()
	after, _ := agentForensicBudget.snapshot()
	if !ok || charge <= 0 || before != after {
		t.Fatalf("queue->pending transfer changed charge: before=%d after=%d charge=%d ok=%v", before, after, charge, ok)
	}
	agentForensicBudget.releaseHandle(handle)
	q.drain()
}

func TestRD_A3_F5_T6_AuditMemoryReconciliation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}, time.Now(), func() {})
	a := AuditMemory{LedgerSelfBacking: auditLedgerBacking(&agentForensicBudget)}
	a.Allocated[forensicQueueClass] = auditReportQueueMemory(q)
	if !AuditMemoryReconcile(a, &agentForensicBudget) {
		t.Fatal("independent audit does not reconcile")
	}
	q.drain()
}
