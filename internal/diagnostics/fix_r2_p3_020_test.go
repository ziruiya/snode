package diagnostics

import (
	"net/netip"
	"testing"
	"time"
)

// F-N-09-03: ensureCountsOnlyStorage ignored the bool result of
// forensicCounts.Set. When the table cannot take the entry, the counts
// object must not be handed back unregistered and its budget handle must
// be released, mirroring addForensicSession's Set-failure handling.
func TestR2P3020EnsureCountsOnlyStorageSetFailureDegrades(t *testing.T) {
	agentForensicBudget.resetForTest()
	defer agentForensicBudget.resetForTest()
	c := NewCollector(nil, nil, 42)
	// Pre-install a capacity-1 counts table already holding another user:
	// Len (1) is below MaxForensicCountsOnlyUsers, so the early capacity
	// check passes, but Set for a new id probes the single occupied slot
	// and fails.
	c.forensicCounts = newIntOpenTable[*forensicCountsOnlyUser](1)
	if !c.forensicCounts.Set(999, &forensicCountsOnlyUser{}) {
		t.Fatal("setup: could not seed the singleton counts table")
	}
	if got := c.ensureCountsOnlyStorage(7); got != nil {
		t.Fatalf("ensureCountsOnlyStorage handed back an unregistered counts object: %+v", got)
	}
	if _, exists := c.forensicCounts.Get(7); exists {
		t.Fatal("failed counts registration left the id in the table")
	}
	if !c.forensicUntrackedDegraded || !c.forensicOverflowSaturated {
		t.Fatalf("Set failure did not degrade: untracked=%v saturated=%v",
			c.forensicUntrackedDegraded, c.forensicOverflowSaturated)
	}
	// The entry handle reserved for the failed registration must be back
	// out of the ledger: no used bytes and no records in the counts class.
	_, used := agentForensicBudget.snapshot()
	if used[forensicCountsClass] != 0 {
		t.Fatalf("counts class used = %d after failed Set, want 0 (handle leaked)", used[forensicCountsClass])
	}
	agentForensicBudget.mu.Lock()
	records := len(agentForensicBudget.records[forensicCountsClass])
	agentForensicBudget.mu.Unlock()
	if records != 0 {
		t.Fatalf("counts class ledger records = %d after failed Set, want 0", records)
	}
}

// F-N-09-04: incrementTaxonomy's default branch used to fold every
// unlisted CloseReason (future enum values, corrupt values) into
// establishedClose. Unknown reasons must land in no bucket and report
// failure so the caller can degrade the window visibly.
func TestR2P3020IncrementTaxonomyUnknownReasonNotEstablished(t *testing.T) {
	var dialFail, policyClose, establishedClose uint64
	if !incrementTaxonomy(&dialFail, &policyClose, &establishedClose, ReasonDialFail) {
		t.Fatal("ReasonDialFail not counted")
	}
	if !incrementTaxonomy(&dialFail, &policyClose, &establishedClose, ReasonPolicy) {
		t.Fatal("ReasonPolicy not counted")
	}
	if !incrementTaxonomy(&dialFail, &policyClose, &establishedClose, ReasonEstablished) {
		t.Fatal("ReasonEstablished not counted")
	}
	if dialFail != 1 || policyClose != 1 || establishedClose != 1 {
		t.Fatalf("named reasons miscounted: dial=%d policy=%d established=%d",
			dialFail, policyClose, establishedClose)
	}
	if incrementTaxonomy(&dialFail, &policyClose, &establishedClose, CloseReason(0xEE)) {
		t.Fatal("unknown CloseReason reported as counted")
	}
	if dialFail != 1 || policyClose != 1 || establishedClose != 1 {
		t.Fatalf("unknown CloseReason polluted the taxonomy: dial=%d policy=%d established=%d",
			dialFail, policyClose, establishedClose)
	}
}

// F-N-09-05 (disposition: receipt rebutted, behavior pinned): DestKey's
// invalid-address result 0 is a sentinel carried separately from identity
// by targetValid/targetKeyValid; pin the sentinel and determinism here.
func TestR2P3020DestKeySentinelSeparatedByValidity(t *testing.T) {
	c := NewCollector(nil, nil, 42)
	if got := c.DestKey(netip.Addr{}); got != 0 {
		t.Fatalf("DestKey(invalid) = %d, want sentinel 0", got)
	}
	a := netip.MustParseAddr("198.51.100.9")
	b := netip.MustParseAddr("198.51.100.10")
	if c.DestKey(a) != c.DestKey(a) {
		t.Fatal("DestKey is not deterministic within a window")
	}
	if c.DestKey(a) == c.DestKey(b) {
		t.Fatal("distinct addresses collapsed to one salted key")
	}
	// A 4-in-6 mapped form is the same address after Unmap and must key
	// identically, so mapped spellings cannot split one target's identity.
	if c.DestKey(netip.MustParseAddr("::ffff:198.51.100.9")) != c.DestKey(a) {
		t.Fatal("4-in-6 mapped address keyed differently from its unmapped form")
	}
}

// F-N-09-09 (equivalence pin for the observe-path refactor): one plain
// session and one domain session for the same user, target and port must
// produce a single forensic row whose shared accounting (port histogram,
// address/prefix/port sketches, taxonomy) reflects both sessions, exactly
// as the pre-refactor duplicated bodies produced.
func TestR2P3020ObservePathsShareAccounting(t *testing.T) {
	c, ch := testCollector(t)
	now := time.Now().UTC().Truncate(windowSize)
	c.mu.Lock()
	c.start, c.since, c.last = now, now, now
	c.mu.Unlock()
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	plain := c.Open(1001, src, dst, false, 443)
	domain := c.OpenDomain(1001, src, dst, false, 443, "example.test")
	if plain == nil || domain == nil {
		t.Fatal("sessions not opened")
	}
	plain.CloseWithReason(ReasonEstablished)
	domain.CloseWithReason(ReasonPolicy)
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatalf("forensic report missing or malformed: %+v", fr)
	}
	row := fr.Rows[0]
	if row.PortWeb != 2 {
		t.Fatalf("PortWeb = %d, want 2 (both observe paths counted the port)", row.PortWeb)
	}
	if row.DestIPEstV4 == nil || *row.DestIPEstV4 != 1 {
		t.Fatalf("DestIPEstV4 = %v, want 1 (same target on both paths)", row.DestIPEstV4)
	}
	if row.DestPrefixEstV4 == nil || *row.DestPrefixEstV4 != 1 {
		t.Fatalf("DestPrefixEstV4 = %v, want 1", row.DestPrefixEstV4)
	}
	if row.DestPortEst == nil || *row.DestPortEst != 1 {
		t.Fatalf("DestPortEst = %v, want 1 (same port on both paths)", row.DestPortEst)
	}
	if row.TaxonomyEstablishedClose != 1 || row.TaxonomyPolicyClose != 1 {
		t.Fatalf("taxonomy mismatch: established=%d policy=%d, want 1/1",
			row.TaxonomyEstablishedClose, row.TaxonomyPolicyClose)
	}
}
