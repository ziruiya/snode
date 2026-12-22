package log3

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"
)

// F-N-20-04 (entry guard): observations with a negative user_id or
// node_id are refused by Record, and a later valid observation still
// flushes and publishes the watermark.
func TestR2P111RecordRejectsNegativeIDs(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	base := Observation{Window: h, NodeID: 1, UserID: 7, DestDomain: "example.com", DestPort: 443, FactSource: "requested_domain", Sessions: 1}
	negUser := base
	negUser.UserID = -1
	a.Record(negUser)
	negNode := base
	negNode.NodeID = -2
	a.Record(negNode)
	a.mu.Lock()
	gotRows := len(a.rows)
	a.mu.Unlock()
	if gotRows != 0 {
		t.Fatalf("negative-id observations were aggregated: %d rows", gotRows)
	}
	a.Record(base)
	if err := a.Flush(); err != nil {
		t.Fatalf("flush after rejected poison observations: %v", err)
	}
	rows, err := r.ReadSlice(nil, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].UserID != 7 {
		t.Fatalf("flushed rows = %+v, want exactly the valid user 7 row", rows)
	}
	if a.SealedThrough().IsZero() {
		t.Fatal("SealedThrough not published after flush")
	}
}

// F-N-20-04 (flush fallback): a poison row that reached the
// aggregator anyway (injected directly, bypassing Record) is
// dead-lettered by Flush — it does not block the valid row behind
// it, the watermark advances, and it is not requeued.
func TestR2P111FlushDeadLettersPoisonRow(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	a.Record(Observation{Window: h, NodeID: 1, UserID: 7, DestDomain: "example.com", DestPort: 443, FactSource: "requested_domain", Sessions: 1})
	poisonKey := key{Node: 1, User: -5, Hour: h, Domain: "poison.example", Port: 443, Fact: "requested_domain"}
	poisonRow := &Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: -5, AgentGeneration: 1, DestDomain: "poison.example", DestPort: 443, FactSource: "requested_domain", Sessions: 1}
	a.mu.Lock()
	a.rows[poisonKey] = poisonRow
	a.memoryBytes += rowMemoryCost
	a.mu.Unlock()
	if err := a.Flush(); err != nil {
		t.Fatalf("flush with poison row: %v", err)
	}
	rows, err := r.ReadSlice(nil, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.UserID < 0 {
			t.Fatalf("poison row was appended to the ring: %+v", row)
		}
	}
	if len(rows) != 1 || rows[0].UserID != 7 {
		t.Fatalf("flushed rows = %+v, want exactly the valid user 7 row", rows)
	}
	if got := a.Stats().DeadLetteredRows; got != 1 {
		t.Fatalf("DeadLetteredRows = %d, want 1", got)
	}
	if a.SealedThrough().IsZero() {
		t.Fatal("SealedThrough not published after dead-lettering flush")
	}
	if err := a.Flush(); err != nil {
		t.Fatalf("second flush: %v", err)
	}
	if got := a.Stats().DeadLetteredRows; got != 1 {
		t.Fatalf("DeadLetteredRows after second flush = %d, want 1 (poison row must not be requeued)", got)
	}
}

// F-N-20-01: folded hashes are HMACs keyed with the ring key —
// different node credentials give different hashes for the same
// key, the same ring is deterministic, and the result differs from
// the legacy unsalted SHA-256 truncation.
func TestR2P111FoldedHashIsKeyed(t *testing.T) {
	r1, err := NewRing(t.TempDir(), 1, "token-a")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := NewRing(t.TempDir(), 1, "token-b")
	if err != nil {
		t.Fatal(err)
	}
	k := key{Node: 1, User: 42, Hour: HourStart(time.Now()), Domain: "example.com", Port: 443, Fact: "requested_domain"}
	h1 := r1.canonicalHash16(k)
	if h1 == r2.canonicalHash16(k) {
		t.Fatal("folded hash does not depend on the ring key")
	}
	if h1 != r1.canonicalHash16(k) {
		t.Fatal("folded hash is not deterministic for the same ring")
	}
	b, _ := json.Marshal(k)
	legacy := sha256.Sum256(b)
	if h1 == [foldedHashSize]byte(legacy[:foldedHashSize]) {
		t.Fatal("folded hash still equals the legacy unsalted SHA-256 truncation")
	}
	g := groupKey{Node: 1, User: 42, Hour: k.Hour.Format(time.RFC3339)}
	if r1.foldedLogName(g) == r2.foldedLogName(g) {
		t.Fatal("folded log name does not depend on the ring key")
	}
	if got := r1.foldedLogName(groupKey{spill: true}); got != ".spill.log" {
		t.Fatalf("spill folded log name = %q, want .spill.log", got)
	}
}
