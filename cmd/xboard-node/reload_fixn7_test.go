package main

import (
	"fmt"
	"sync"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-01-101 regression: when a reload snapshot is already pending, a
// newer snapshot must replace it, not be dropped.
func TestEnqueueReloadCoalescesToLatest(t *testing.T) {
	ch := make(chan []*config.Config, 1)
	first := []*config.Config{{InstanceID: "first"}}
	second := []*config.Config{{InstanceID: "second"}}
	enqueueReload(ch, first)
	enqueueReload(ch, second)
	got := <-ch
	if len(got) != 1 || got[0].InstanceID != "second" {
		t.Fatalf("pending snapshot = %v, want the latest (second)", got)
	}
	// F-N-03-15: draining the coalesced snapshot must leave the
	// channel empty — a leftover duplicate would trigger a spurious
	// extra reload in the run loop.
	if len(ch) != 0 {
		t.Fatalf("channel holds %d leftover snapshot(s) after drain, want 0", len(ch))
	}
	select {
	case extra := <-ch:
		t.Fatalf("unexpected leftover snapshot after drain: %v", extra)
	default:
	}
}

// F-N-03-15: enqueueReload's drain-and-refill is not atomic, so its
// invariants must also hold under concurrent producers: after a burst
// of competing snapshots the channel holds exactly one pending
// snapshot (never zero lost, never duplicates), and a snapshot
// enqueued after the burst still lands.
func TestEnqueueReloadConcurrentProducers(t *testing.T) {
	ch := make(chan []*config.Config, 1)
	const producers = 8
	const perProducer = 50
	var wg sync.WaitGroup
	for i := 0; i < producers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < perProducer; j++ {
				snap := []*config.Config{{InstanceID: fmt.Sprintf("p%d-%d", id, j)}}
				enqueueReload(ch, snap)
			}
		}(i)
	}
	wg.Wait()
	if len(ch) != 1 {
		t.Fatalf("after concurrent burst channel holds %d snapshots, want exactly 1", len(ch))
	}
	// A post-burst enqueue must replace the burst survivor, and
	// draining it must leave the channel empty.
	final := []*config.Config{{InstanceID: "final"}}
	enqueueReload(ch, final)
	got := <-ch
	if len(got) != 1 || got[0].InstanceID != "final" {
		t.Fatalf("pending snapshot = %v, want the post-burst latest (final)", got)
	}
	if len(ch) != 0 {
		t.Fatalf("channel holds %d leftover snapshot(s) after drain, want 0", len(ch))
	}
}

// F-N-03-15: with a consumer draining while producers enqueue, the
// snapshot enqueued last (after all producers finished) must reach
// the consumer — the newest on-disk config is never silently dropped.
func TestEnqueueReloadProducerConsumerInterleave(t *testing.T) {
	ch := make(chan []*config.Config, 1)
	stop := make(chan struct{})
	consumerDone := make(chan struct{})
	receivedFinal := make(chan struct{})
	go func() {
		defer close(consumerDone)
		for {
			select {
			case snap := <-ch:
				if len(snap) == 1 && snap[0].InstanceID == "final" {
					close(receivedFinal)
					return
				}
			case <-stop:
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				enqueueReload(ch, []*config.Config{{InstanceID: fmt.Sprintf("p%d-%d", id, j)}})
			}
		}(i)
	}
	wg.Wait()
	enqueueReload(ch, []*config.Config{{InstanceID: "final"}})
	<-receivedFinal
	close(stop)
	<-consumerDone
	if len(ch) != 0 {
		t.Fatalf("channel holds %d leftover snapshot(s) after final drain, want 0", len(ch))
	}
}
