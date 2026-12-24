package tracker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// F-N-29-08: speeds must be computed from the actual elapsed interval
// between Process calls, not a hard-coded /10 that silently assumes a
// 10-second TrackInterval.
func TestProcessSpeedUsesActualElapsedInterval(t *testing.T) {
	tr := New()
	base := time.Unix(1_700_000_000, 0)
	cur := base
	tr.now = func() time.Time { return cur }

	// First sample: no predecessor interval, deltas span everything since
	// the counters started — the rate must be 0, not a fabricated value.
	tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 0)
	if got := tr.InboundSpeed(); got != 0 {
		t.Fatalf("first sample InboundSpeed = %d, want 0", got)
	}
	if got := tr.OutboundSpeed(); got != 0 {
		t.Fatalf("first sample OutboundSpeed = %d, want 0", got)
	}

	// 5s interval: +2000 up, +5000 down → 400 / 1000 B/s.
	// (The old /10 code would report 200 / 500 here.)
	cur = base.Add(5 * time.Second)
	tr.Process(map[int][2]int64{1: {3000, 7000}}, nil, 0)
	if got := tr.OutboundSpeed(); got != 400 {
		t.Fatalf("5s interval OutboundSpeed = %d, want 400", got)
	}
	if got := tr.InboundSpeed(); got != 1000 {
		t.Fatalf("5s interval InboundSpeed = %d, want 1000", got)
	}

	// 20s interval: +2000 up, +5000 down → 100 / 250 B/s.
	cur = cur.Add(20 * time.Second)
	tr.Process(map[int][2]int64{1: {5000, 12000}}, nil, 0)
	if got := tr.OutboundSpeed(); got != 100 {
		t.Fatalf("20s interval OutboundSpeed = %d, want 100", got)
	}
	if got := tr.InboundSpeed(); got != 250 {
		t.Fatalf("20s interval InboundSpeed = %d, want 250", got)
	}

	// A true 10s interval still yields the same numbers the old code
	// produced for that one case: +10000/+10000 → 1000/1000 B/s.
	cur = cur.Add(10 * time.Second)
	tr.Process(map[int][2]int64{1: {15000, 22000}}, nil, 0)
	if got := tr.OutboundSpeed(); got != 1000 {
		t.Fatalf("10s interval OutboundSpeed = %d, want 1000", got)
	}
	if got := tr.InboundSpeed(); got != 1000 {
		t.Fatalf("10s interval InboundSpeed = %d, want 1000", got)
	}

	// Zero elapsed interval (clock did not advance): no division by zero,
	// no stale rate carried over.
	tr.Process(map[int][2]int64{1: {16000, 23000}}, nil, 0)
	if got := tr.InboundSpeed(); got != 0 {
		t.Fatalf("zero interval InboundSpeed = %d, want 0", got)
	}
	if got := tr.OutboundSpeed(); got != 0 {
		t.Fatalf("zero interval OutboundSpeed = %d, want 0", got)
	}
}

// F-N-29-09: the published snapshot must not alias the kernel's alive-IP
// map. Mutating the caller's map after Process returns must not change
// what snapshot readers observe.
func TestProcessSnapshotDoesNotAliasKernelAliveIPs(t *testing.T) {
	tr := New()
	alive := map[int]map[string]bool{
		1: {"10.0.0.1": true, "10.0.0.2": true},
		2: {"10.0.0.3": true},
	}
	tr.Process(map[int][2]int64{}, alive, 3)

	// Kernel-side reuse/mutation of the same map after the tick.
	alive[1]["10.0.0.9"] = true
	delete(alive[2], "10.0.0.3")
	alive[3] = map[string]bool{"10.0.0.4": true}

	devices, _, _ := tr.AliveSnapshot()
	if len(devices) != 2 {
		t.Fatalf("AliveSnapshot users = %d, want 2 (%v)", len(devices), devices)
	}
	if len(devices[1]) != 2 {
		t.Fatalf("user 1 devices = %v, want the original 2 IPs", devices[1])
	}
	if len(devices[2]) != 1 || devices[2][0] != "10.0.0.3" {
		t.Fatalf("user 2 devices = %v, want [10.0.0.3]", devices[2])
	}
	online := tr.CurrentOnline()
	if online[1] != 2 || online[2] != 1 || len(online) != 2 {
		t.Fatalf("CurrentOnline = %v, want map[1:2 2:1]", online)
	}
}

// F-N-29-09 (race angle): lock-free snapshot readers iterating while the
// kernel mutates its own map must be race- and panic-free. Run with -race:
// the pre-fix aliasing implementation fails this reliably.
func TestAliveSnapshotConcurrentWithKernelMapMutation(t *testing.T) {
	tr := New()
	alive := make(map[int]map[string]bool)
	for u := 0; u < 8; u++ {
		set := make(map[string]bool)
		for i := 0; i < 4; i++ {
			set[fmt.Sprintf("10.0.%d.%d", u, i)] = true
		}
		alive[u] = set
	}
	tr.Process(map[int][2]int64{}, alive, 32)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			uid := i % 8
			ip := fmt.Sprintf("10.1.%d.%d", uid, i%16)
			alive[uid][ip] = true
			delete(alive[uid], ip)
			if i%64 == 0 {
				alive[100+i%4] = map[string]bool{"10.9.9.9": true}
				delete(alive, 100+i%4)
			}
		}
	}()
	for i := 0; i < 200; i++ {
		tr.AliveSnapshot()
		tr.CurrentOnline()
	}
	close(stop)
	wg.Wait()
}

// F-N-29-11: a partial rollback (one counter regresses while the other
// advances, user continuously present) must not re-bill the cumulative
// value; a genuine restart (both counters regress) still counts in full.
func TestProcess_PartialRollbackNotDoubleCounted(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)
	tr.FlushTraffic()

	// Upload counter rolled back to 10; download advanced normally.
	tr.Process(map[int][2]int64{1: {10, 2500}}, nil, 1)
	flushed := tr.FlushTraffic()
	if got := flushed[1]; got != [2]int64{0, 500} {
		t.Fatalf("partial rollback billed %v, want [0 500]", got)
	}

	// Later deltas are measured from the rolled-back baseline.
	tr.Process(map[int][2]int64{1: {30, 2600}}, nil, 1)
	if got := tr.FlushTraffic()[1]; got != [2]int64{20, 100} {
		t.Fatalf("post-rollback delta = %v, want [20 100]", got)
	}
}

// F-N-29-10: baselines of absent users are pruned, so lastSeen cannot
// grow monotonically with historical users.
func TestProcess_PrunesAbsentUserBaselines(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 100}, 2: {50, 50}}, nil, 2)
	tr.Process(map[int][2]int64{1: {110, 110}}, nil, 1)
	if _, ok := tr.lastSeen[2]; ok {
		t.Fatal("baseline of absent user 2 was not pruned")
	}
	if len(tr.lastSeen) != 1 {
		t.Fatalf("lastSeen holds %d baselines, want 1", len(tr.lastSeen))
	}
}

// F-N-29-12: restored traffic keeps its original collection window.
func TestRestoreTrafficFromPreservesWindow(t *testing.T) {
	tr := New()
	tr.RestoreTrafficFrom(map[int][2]int64{1: {10, 20}}, 12345)
	b := tr.FlushBatch()
	if b == nil {
		t.Fatal("expected a batch from restored traffic")
	}
	if b.CollectedFrom != 12345 {
		t.Fatalf("CollectedFrom = %d, want 12345 (restored window)", b.CollectedFrom)
	}
}

// F-N-29-13/-23: persistence failures surface to callers.
func TestSetUnackedReturnsPersistError(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := New()
	tr.EnablePersistence(filepath.Join(blocker, "queue.json"))
	tr.Process(map[int][2]int64{1: {1, 1}}, nil, 0)
	b := tr.FlushBatch()
	if err := tr.SetUnacked(b); err == nil {
		t.Fatal("SetUnacked swallowed the persistence failure")
	}
}

func TestQueuePendingReturnsPersistErrorAndKeepsWindow(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := New()
	tr.EnablePersistence(filepath.Join(blocker, "queue.json"))
	tr.Process(map[int][2]int64{1: {5, 6}}, nil, 0)
	if err := tr.QueuePending(); err == nil {
		t.Fatal("QueuePending swallowed the persistence failure")
	}
	// The window's traffic is not lost: the sealed batch stays queued
	// in memory (it is the caller's job, told by the error, to retry
	// persistence before restarting).
	head := tr.Unacked()
	if head == nil || head.Data[1] != [2]int64{5, 6} {
		t.Fatalf("window traffic lost after failed QueuePending: %+v", head)
	}
}

// F-N-29-23: when persisting the post-ack queue fails, AckBatch rolls
// back and reports false; the head batch stays queued.
func TestAckBatchPersistFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "queue.json")
	tr := New()
	tr.EnablePersistence(good)
	tr.Process(map[int][2]int64{1: {1, 1}}, nil, 0)
	b := tr.FlushBatch()
	if err := tr.SetUnacked(b); err != nil {
		t.Fatalf("SetUnacked: %v", err)
	}
	// Break persistence by repointing at a path under a regular file.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr.EnablePersistence(filepath.Join(blocker, "queue.json"))
	if tr.AckBatch(b.ID) {
		t.Fatal("AckBatch reported success despite the persist failure")
	}
	if head := tr.Unacked(); head == nil || head.ID != b.ID {
		t.Fatalf("queue head after rollback = %+v, want batch %q", head, b.ID)
	}
}

// F-N-29-14/-24: duplicate IDs are rejected and the queue is bounded.
func TestSetUnackedRejectsDuplicateID(t *testing.T) {
	tr := New()
	b := &Batch{ID: "dup-1", Data: map[int][2]int64{1: {1, 1}}}
	if err := tr.SetUnacked(b); err != nil {
		t.Fatalf("first SetUnacked: %v", err)
	}
	if err := tr.SetUnacked(b); err == nil {
		t.Fatal("duplicate SetUnacked was accepted")
	}
	if !tr.AckBatch(b.ID) {
		t.Fatal("ack of the single queued copy failed")
	}
	if tr.Unacked() != nil {
		t.Fatal("a residual duplicate copy remained after ack")
	}
}

func TestQueueBoundIsEnforced(t *testing.T) {
	tr := New()
	for i := 0; i < maxQueuedBatches; i++ {
		b := &Batch{ID: "b-" + strings.Repeat("x", 1) + string(rune('a'+i%26)) + "-" + itoa(i), Data: map[int][2]int64{1: {1, 1}}}
		if err := tr.SetUnacked(b); err != nil {
			t.Fatalf("SetUnacked %d: %v", i, err)
		}
	}
	if err := tr.SetUnacked(&Batch{ID: "overflow-1", Data: map[int][2]int64{1: {1, 1}}}); err == nil {
		t.Fatal("queue accepted a batch beyond its bound")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [8]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

// F-N-29-24: AckBatch boundary semantics — empty ID and non-head IDs
// are rejected without disturbing the queue.
func TestAckBatchBoundaries(t *testing.T) {
	tr := New()
	b1 := &Batch{ID: "head-1", Data: map[int][2]int64{1: {1, 1}}}
	b2 := &Batch{ID: "mid-2", Data: map[int][2]int64{1: {2, 2}}}
	if err := tr.SetUnacked(b1); err != nil {
		t.Fatal(err)
	}
	if err := tr.SetUnacked(b2); err != nil {
		t.Fatal(err)
	}
	if tr.AckBatch("") {
		t.Fatal("AckBatch accepted an empty ID")
	}
	if tr.AckBatch(b2.ID) {
		t.Fatal("AckBatch accepted a non-head ID")
	}
	if head := tr.Unacked(); head == nil || head.ID != b1.ID {
		t.Fatalf("queue disturbed by rejected acks: %+v", head)
	}
	if !tr.AckBatch(b1.ID) || !tr.AckBatch(b2.ID) {
		t.Fatal("in-order acks failed")
	}
}

// F-N-29-15/-22: restore validates every entry, skips corrupt tail
// entries individually, and is idempotent per path.
func TestEnablePersistenceValidatesEveryEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.json")
	content := `{"id":"head-1","collected_from":10,"collected_to":20,"data":{"1":[5,6]},` +
		`"following":[` +
		`{"id":"","collected_from":10,"collected_to":20,"data":{"1":[1,1]}},` +
		`{"id":"neg-1","collected_from":10,"collected_to":20,"data":{"1":[-5,1]}},` +
		`{"id":"empty-1","collected_from":10,"collected_to":20,"data":{}},` +
		`{"id":"inverted-1","collected_from":30,"collected_to":20,"data":{"1":[1,1]}},` +
		`{"id":"tail-1","collected_from":30,"collected_to":40,"data":{"2":[7,8]}}` +
		`]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := New()
	tr.EnablePersistence(path)
	head := tr.Unacked()
	if head == nil || head.ID != "head-1" {
		t.Fatalf("head = %+v, want head-1", head)
	}
	if !tr.AckBatch("head-1") {
		t.Fatal("ack head failed")
	}
	tail := tr.Unacked()
	if tail == nil || tail.ID != "tail-1" {
		t.Fatalf("tail = %+v, want only the valid tail-1 to survive", tail)
	}
	if !tr.AckBatch("tail-1") {
		t.Fatal("ack tail failed")
	}
	if tr.Unacked() != nil {
		t.Fatal("corrupt entries were restored into the queue")
	}

	// Idempotency: re-enabling persistence for the same path on a
	// tracker that already restored it must not duplicate entries.
	// (A separate copy of the file: the acks above rewrote path.)
	path2 := filepath.Join(t.TempDir(), "queue2.json")
	if err := os.WriteFile(path2, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tr2 := New()
	tr2.EnablePersistence(path2)
	tr2.EnablePersistence(path2)
	if head := tr2.Unacked(); head == nil || head.ID != "head-1" {
		t.Fatalf("double-enable head = %+v", head)
	}
	if !tr2.AckBatch("head-1") {
		t.Fatal("ack failed after double enable")
	}
	if tail := tr2.Unacked(); tail == nil || tail.ID != "tail-1" {
		t.Fatalf("double-enable duplicated or lost entries: %+v", tail)
	}
}

// F-N-29-16: a tampered persisted file (checksum mismatch) is ignored,
// and an oversized file is ignored rather than loaded.
func TestEnablePersistenceRejectsTamperedAndOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "queue.json")
	tr := New()
	tr.EnablePersistence(path)
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 0)
	b := tr.FlushBatch()
	if err := tr.SetUnacked(b); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "[100,200]", "[999,200]", 1)
	if tampered == string(raw) {
		t.Fatal("test premise broken: persisted data not found")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	tr2 := New()
	tr2.EnablePersistence(path)
	if tr2.Unacked() != nil {
		t.Fatal("tampered persisted queue was restored")
	}

	big := filepath.Join(dir, "big.json")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxQueueFileSize + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	tr3 := New()
	tr3.EnablePersistence(big)
	if tr3.Unacked() != nil {
		t.Fatal("oversized persisted queue was restored")
	}
}

// F-N-29-17: entropy failure is fail-closed (panic), never a silent
// predictable timestamp prefix.
func TestNewPanicsWhenEntropyFails(t *testing.T) {
	orig := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	defer func() { randRead = orig }()
	defer func() {
		if recover() == nil {
			t.Fatal("New did not fail closed when entropy was unavailable")
		}
	}()
	_ = New()
}

// F-N-29-20: TotalConnections reports the observed connection count.
func TestTotalConnectionsReportsObservedCount(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {1, 1}}, nil, 7)
	if got := tr.TotalConnections(); got != 7 {
		t.Fatalf("TotalConnections = %d, want 7", got)
	}
}

// F-N-29-26: CurrentOnline reflects the alive-IP snapshot, speeds stay
// within the cycle's byte totals, and concurrent readers/writers are
// safe (run with -race where the toolchain supports it; -count here).
func TestCurrentOnlineAndSpeedBounds(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 200}, 2: {50, 60}},
		map[int]map[string]bool{1: {"1.1.1.1": true, "2.2.2.2": true}, 2: {"3.3.3.3": true}}, 3)
	online := tr.CurrentOnline()
	if online[1] != 2 || online[2] != 1 {
		t.Fatalf("CurrentOnline = %v, want {1:2, 2:1}", online)
	}
	if in := tr.InboundSpeed(); in < 0 || in > 260 {
		t.Fatalf("InboundSpeed = %d, want within [0, 260]", in)
	}
	if out := tr.OutboundSpeed(); out < 0 || out > 150 {
		t.Fatalf("OutboundSpeed = %d, want within [0, 150]", out)
	}
}

func TestConcurrentProcessAndReaders(t *testing.T) {
	tr := New()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				tr.Process(map[int][2]int64{g: {int64(i * 10), int64(i * 20)}},
					map[int]map[string]bool{g: {"10.0.0.1": true}}, 1)
			}
		}(g)
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = tr.FlushTraffic()
				_, _, _ = tr.AliveSnapshot()
				_ = tr.CurrentOnline()
				_ = tr.InboundSpeed()
			}
		}()
	}
	wg.Wait()
}
