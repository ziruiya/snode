package diagnostics

import "testing"

// F-N-09-02: when forensicUsers.Set fails (table full), ensureForensicUser
// must not hand back the unregistered sketch: it must release the sketch's
// budget handle and degrade the user to counts-only, mirroring
// addForensicSession's Set-failure handling.
func TestR2P2018EnsureForensicUserSetFailureDegrades(t *testing.T) {
	agentForensicBudget.resetForTest()
	t.Cleanup(agentForensicBudget.resetForTest)
	c, _ := testCollector(t)

	// Pre-install a capacity-1 user table that is already full, so the
	// Len() < MaxForensicUsers admission check passes but Set must fail.
	c.forensicUsers = newIntOpenTable[*forensicUserWindow](1)
	if !c.forensicUsers.Set(4242, &forensicUserWindow{}) {
		t.Fatal("occupant Set failed")
	}

	u, counts := c.ensureForensicUser(777)
	if u != nil {
		t.Fatalf("ensureForensicUser handed back an unregistered sketch: %+v", u)
	}
	if counts == nil {
		t.Fatal("ensureForensicUser did not degrade to counts-only after Set failure")
	}
	if _, exists := c.forensicUsers.Get(777); exists {
		t.Fatal("user 777 registered in forensicUsers despite Set failure")
	}
	// The sketch handle must have been released, not leaked: no sketch
	// charge or ledger record may survive the failed registration.
	_, used := agentForensicBudget.snapshot()
	if used[forensicSketchClass] != 0 {
		t.Fatalf("sketch class still charged %d bytes after Set failure (handle leaked)", used[forensicSketchClass])
	}
	if n := len(agentForensicBudget.records[forensicSketchClass]); n != 0 {
		t.Fatalf("%d sketch ledger records survived Set failure (handle leaked)", n)
	}
}

// F-N-09-11: settleHandle must never panic on a missing handle or an
// ownership-state mismatch. It returns an error, leaves the ledger
// untouched, and records the failure; the process keeps running.
func TestR2P2018SettleHandleMismatchDegrades(t *testing.T) {
	var l forensicBudgetLedger

	reserved, ok := l.reserveHandle(forensicQueueClass, 128)
	if !ok {
		t.Fatal("reserve failed")
	}
	// Releasing a still-reserved handle is an ownership mismatch.
	if err := l.releaseHandle(reserved); err == nil {
		t.Fatal("release of reserved handle succeeded, want error")
	}
	// Settling a handle that does not exist at all.
	if err := l.releaseHandle(1 << 40); err == nil {
		t.Fatal("release of absent handle succeeded, want error")
	}
	if got := l.settleFailureCount(); got != 2 {
		t.Fatalf("settleFailureCount=%d, want 2", got)
	}
	// The failed settles must not have mutated the ledger.
	if total, _ := l.reservedSnapshot(); total != 128 {
		t.Fatalf("reserved=%d after failed settles, want 128", total)
	}
	if records := l.records[forensicQueueClass]; len(records) != 1 || records[0].id != reserved {
		t.Fatalf("records mutated by failed settles: %+v", records)
	}
	// Legitimate settles still work and do not count as failures.
	if err := l.abortHandle(reserved); err != nil {
		t.Fatalf("abort of reserved handle: %v", err)
	}
	allocated, ok := l.reserveHandle(forensicQueueClass, 64)
	if !ok {
		t.Fatal("reserve failed")
	}
	if !l.commitHandle(allocated) {
		t.Fatal("commit failed")
	}
	if err := l.releaseHandle(allocated); err != nil {
		t.Fatalf("release of allocated handle: %v", err)
	}
	// A double release is a mismatch: error and record, never panic.
	if err := l.releaseHandle(allocated); err == nil {
		t.Fatal("double release succeeded, want error")
	}
	if got := l.settleFailureCount(); got != 3 {
		t.Fatalf("settleFailureCount=%d, want 3", got)
	}
	if total, used := l.snapshot(); total != auditLedgerBacking(&l) || used[forensicQueueClass] != 0 {
		t.Fatalf("ledger not drained: total=%d used=%v", total, used)
	}
}
