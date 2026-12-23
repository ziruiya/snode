package log3

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// F-N-20-15: in-memory aggregator content keyed under the shared
// spill group (a real group whose fields collide with
// sharedSpillGroup, reached via the requeue path) must be flushed
// as evidence for that group — not silently dropped by the spill
// skip — and its memory charges must be released. Only the spill
// log's own hashes may land in SpilledOmittedKeys; there is no
// spill log here, so that counter must stay at zero.
func TestR2P3031SpillGroupMemoryContentFlushed(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 0, 0)
	baseMemory := a.Stats().MemoryBytes

	a.mu.Lock()
	a.overflowRows[a.spillGroup] = &Row{
		WindowStartUTC: sharedSpillGroup.Hour, NodeID: 0, UserID: 0,
		EntryMappingID: -1, EntryMappingVer: -1, AgentGeneration: 0,
		Overflow: true, EvidenceQuality: 3, Sessions: 7, BytesUp: 100, BytesDown: 50,
	}
	if !a.chargeLocked(rowMemoryCost) {
		t.Fatal("charge overflow row")
	}
	fk := key{Node: 0, User: 0, Hour: time.Time{}, Domain: "x.example", Port: 443,
		Fact: "requested_domain", Entry: -1, EntryVer: -1, AgentGeneration: 0}
	a.foldedKeys[a.spillGroup] = map[key]struct{}{fk: {}}
	if !a.chargeLocked(rowMemoryCost) {
		t.Fatal("charge folded key")
	}
	a.mu.Unlock()

	if err := a.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	rows, err := r.ReadAllSlice(time.Time{}, time.Date(2, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ReadAllSlice: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1 overflow row for the spill-keyed group", len(rows))
	}
	row := rows[0]
	if !row.Overflow || row.Sessions != 7 || row.BytesUp != 100 || row.BytesDown != 50 {
		t.Fatalf("row = %+v, want the requeued overflow row's counters", row)
	}
	if row.OmittedCount != 1 {
		t.Fatalf("OmittedCount = %d, want 1 (the in-memory folded key only)", row.OmittedCount)
	}
	stats := a.Stats()
	if stats.MemoryBytes != baseMemory {
		t.Fatalf("MemoryBytes = %d, want %d (both charges released)", stats.MemoryBytes, baseMemory)
	}
	if stats.SpilledOmittedKeys != 0 {
		t.Fatalf("SpilledOmittedKeys = %d, want 0 (no spill log was involved)", stats.SpilledOmittedKeys)
	}
}

// F-N-20-16 (load side): a persisted pin entry the runtime could
// never have issued — far-future expiry, negative user id, key
// that does not derive from its own fields, or a duplicate key —
// must be skipped at load, while legitimate entries load.
func TestR2P3031LoadPinsRejectsPlantedEntries(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	start := now.Add(-time.Hour).Truncate(time.Hour)
	end := start.Add(time.Hour)
	goodSlice := persistedPin{
		Key: r.pinKey("cmd-good", start, end), CommandID: "cmd-good",
		Start: start, End: end, Until: now.Add(PinTTL), UserIDs: []int{2},
	}
	goodPin := persistedPin{
		Key: "cmd-pin|set-a", CommandID: "cmd-pin", UserSetKey: "set-a",
		Start: start, End: end, Until: now.Add(PinTTL), UserIDs: []int{3},
	}
	farFuture := goodSlice
	farFuture.Key = r.pinKey("cmd-far", start, end)
	farFuture.CommandID = "cmd-far"
	farFuture.Until = now.Add(10 * 365 * 24 * time.Hour)
	negUser := goodSlice
	negUser.Key = r.pinKey("cmd-neg", start, end)
	negUser.CommandID = "cmd-neg"
	negUser.UserIDs = []int{-3}
	badKey := goodSlice
	badKey.Key = "cmd-bad|bogus"
	badKey.CommandID = "cmd-bad"
	badKey.UserSetKey = "real"
	dup := goodSlice

	blob, err := json.Marshal(persistedPins{Pins: []persistedPin{goodSlice, goodPin, farFuture, negUser, badKey, dup}})
	if err != nil {
		t.Fatal(err)
	}
	ct, err := Encrypt(r.key, blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pinStateFilename), ct, 0600); err != nil {
		t.Fatal(err)
	}
	r2, err := NewRing(dir, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.pins) != 2 {
		t.Fatalf("loaded pins = %d (%v), want exactly the 2 legitimate entries", len(r2.pins), r2.pins)
	}
	if _, ok := r2.pins[goodSlice.Key]; !ok {
		t.Fatalf("legitimate slice pin missing: %v", r2.pins)
	}
	if _, ok := r2.pins[goodPin.Key]; !ok {
		t.Fatalf("legitimate pin missing: %v", r2.pins)
	}
}

// F-N-20-16 (check side): an expired pin spec that has not been
// reaped yet must not shield rows from eviction; a live one must.
func TestR2P3031ExpiredPinSpecDoesNotProtectRow(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	start := now.Add(-time.Hour).Truncate(time.Hour)
	row := &Row{WindowStartUTC: start.Format(time.RFC3339), UserID: 2}
	r.pinSpecs["expired"] = &pinSpec{
		commandID: "expired", start: start, end: start.Add(time.Hour),
		users: map[int]bool{}, until: now.Add(-time.Minute),
	}
	if r.isPinnedRowLocked(row, now) {
		t.Fatal("expired pin spec still protects the row")
	}
	r.pinSpecs["live"] = &pinSpec{
		commandID: "live", start: start, end: start.Add(time.Hour),
		users: map[int]bool{}, until: now.Add(time.Hour),
	}
	if !r.isPinnedRowLocked(row, now) {
		t.Fatal("live pin spec does not protect the row")
	}
}

// F-N-20-17: ReadSlice with an empty user list is refused; the
// all-user read requires the explicit ReadAllSlice entry point.
func TestR2P3031ReadSliceEmptyUserIDsRefused(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now().UTC())
	row := Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 2,
		DestDomain: "a.example", DestPort: 443, FactSource: "requested_domain", Sessions: 1}
	if err := r.Append(row); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadSlice(nil, h, h.Add(time.Hour)); err == nil {
		t.Fatal("ReadSlice(nil) returned rows for every user instead of refusing")
	}
	if _, err := r.ReadSlice([]int{}, h, h.Add(time.Hour)); err == nil {
		t.Fatal("ReadSlice(empty) returned rows for every user instead of refusing")
	}
	rows, err := r.ReadAllSlice(h, h.Add(time.Hour))
	if err != nil || len(rows) != 1 {
		t.Fatalf("ReadAllSlice = %d rows, err %v; want 1 row", len(rows), err)
	}
	rows, err = r.ReadSlice([]int{2}, h, h.Add(time.Hour))
	if err != nil || len(rows) != 1 {
		t.Fatalf("ReadSlice([2]) = %d rows, err %v; want 1 row", len(rows), err)
	}
	if rows, err = r.ReadSlice([]int{3}, h, h.Add(time.Hour)); err != nil || len(rows) != 0 {
		t.Fatalf("ReadSlice([3]) = %d rows, err %v; want 0 rows", len(rows), err)
	}
}

// F-N-20-21: a record name is claimed atomically — a second claim
// with identical parameters can never receive the same name, the
// placeholder file exists from the moment of the claim, and a
// zero-byte reservation orphaned by a crash is reaped at startup
// instead of being read as evidence.
func TestR2P3031ReserveRecordNameClaimsAtomically(t *testing.T) {
	dir := t.TempDir()
	window := "2026-01-01T00:00:00Z"
	first, err := reserveRecordName(dir, window, 1, 2, 424242)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, first))
	if err != nil || info.Size() != 0 {
		t.Fatalf("placeholder for %q: info %v, err %v; want an existing zero-byte file", first, info, err)
	}
	second, err := reserveRecordName(dir, window, 1, 2, 424242)
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatalf("second claim returned the same name %q", first)
	}
	if _, err := os.Stat(filepath.Join(dir, second)); err != nil {
		t.Fatalf("second placeholder missing: %v", err)
	}

	// A reservation orphaned by a crash (zero-byte record file
	// left in the directory) is reaped by NewRing, and Append
	// still works afterwards.
	dir2 := t.TempDir()
	orphan := filepath.Join(dir2, "00000000001767110400-00000001-00000002-00000009.bin")
	if err := os.WriteFile(orphan, nil, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := NewRing(dir2, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned reservation still present after NewRing: %v", err)
	}
	h := HourStart(time.Now().UTC())
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 2,
		DestDomain: "a.example", DestPort: 443, FactSource: "requested_domain", Sessions: 1}); err != nil {
		t.Fatalf("Append after reap: %v", err)
	}
	rows, err := r.ReadAllSlice(h, h.Add(time.Hour))
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows after Append = %d, err %v; want 1", len(rows), err)
	}
}

// F-N-20-22: StorePinPayload refuses a payload larger than the
// ring could ever hold as a slice, before copying or persisting
// it; a normal payload still stores.
func TestR2P3031StorePinPayloadSizeCap(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	start := now.Add(-time.Hour).Truncate(time.Hour)
	end := start.Add(time.Hour)
	if err := r.PinSlice("cmd-cap", []int{2}, start, end); err != nil {
		t.Fatal(err)
	}
	huge := make([]byte, maxPinPayloadSize+1)
	if _, err := r.StorePinPayload("cmd-cap", start, end, huge); err == nil {
		t.Fatal("oversized pin payload was accepted")
	} else if !strings.Contains(err.Error(), "exceeds the") {
		// The baseline shape also fails this call, but only
		// late — after copying, marshaling and encrypting
		// the whole payload, the pin state save runs into
		// the ring capacity limit. The fix must refuse the
		// payload up front, for its size.
		t.Fatalf("oversized payload refused for the wrong reason: %v", err)
	}
	if _, err := r.StorePinPayload("cmd-cap", start, end, []byte("small payload")); err != nil {
		t.Fatalf("normal payload refused: %v", err)
	}
}

// F-N-20-16 (check side, name-based path): the same expiry rule
// applies to isPinnedLocked, the fallback used for record files
// eviction could not parse through the row path.
func TestR2P3031ExpiredPinSpecDoesNotProtectNamedRecord(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 7, "tok")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	start := now.Add(-time.Hour).Truncate(time.Hour)
	if err := r.Append(Row{WindowStartUTC: start.Format(time.RFC3339), NodeID: 1, UserID: 2,
		DestDomain: "a.example", DestPort: 443, FactSource: "requested_domain", Sessions: 1}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	name := ""
	for _, e := range entries {
		if isRecordName(e.Name()) {
			name = e.Name()
		}
	}
	if name == "" {
		t.Fatal("no record file written")
	}
	r.pinSpecs["expired"] = &pinSpec{
		commandID: "expired", start: start, end: start.Add(time.Hour),
		users: map[int]bool{}, until: now.Add(-time.Minute),
	}
	if r.isPinnedLocked(name, now) {
		t.Fatal("expired pin spec still protects the named record")
	}
	r.pinSpecs["live"] = &pinSpec{
		commandID: "live", start: start, end: start.Add(time.Hour),
		users: map[int]bool{}, until: now.Add(time.Hour),
	}
	if !r.isPinnedLocked(name, now) {
		t.Fatal("live pin spec does not protect the named record")
	}
}
