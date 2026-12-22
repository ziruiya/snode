package tracker

import (
	"fmt"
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
