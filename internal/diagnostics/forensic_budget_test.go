package diagnostics

// resetForTest is test-only isolation: it clears process-global ledger
// ownership between independently named acceptance tests. It is not used by
// production and must never be invoked while a runtime owner is live.
//
// R2-P3-020 / F-N-09-12: this method used to be defined in
// forensic_budget.go, which compiled it into the production binary guarded
// only by a comment. As a _test.go definition it now exists solely in test
// builds; production code has no caller (verified by grep at the batch).
func (b *forensicBudgetLedger) resetForTest() {
	b.mu.Lock()
	b.used = [forensicBudgetClassCount]int{}
	b.reserved = [forensicBudgetClassCount]int{}
	b.nextID = 0
	b.peakTotal = 0
	b.selfBacking = [forensicBudgetClassCount]int{}
	b.records = [forensicBudgetClassCount][]ledgerRecord{}
	b.recordMigrationHook = nil
	b.settleFailures = 0
	b.mu.Unlock()
}
