package relay

// Fixture dependency (explicit, do not let it drift silently): this
// file builds on the shared batch5 fixtures defined in
// relay_batch5_test.go — batch5Panel, batch5Manager,
// batch5ForwardingFlow, batch5Echo and batch5ReadUntilClosed. Their
// semantics are part of these tests' premises; a semantic change to
// a fixture must be reviewed against this file as well.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/panel"
)

type batch1aACKObserver struct {
	*batch5Panel
	onApplied func()
}

func (p batch1aACKObserver) PostRelayAckContext(ctx context.Context, version int, hash string, applied bool, errText string) error {
	if applied {
		p.onApplied()
	}
	return p.batch5Panel.PostRelayAckContext(ctx, version, hash, applied, errText)
}

func TestBatch1AOrdinaryRelayRemovalCutsFlowAndPersistsBeforeACK(t *testing.T) {
	client := &batch5Panel{doc: &panel.RelayDocument{Version: 2, RelayEnabled: true}}
	m := batch5Manager(t.TempDir(), client)
	var persistedAtACK []byte
	var readErr error
	m.client = batch1aACKObserver{batch5Panel: client, onApplied: func() {
		persistedAtACK, readErr = os.ReadFile(m.statePath())
	}}
	conn := batch5ForwardingFlow(t, m, "removed", 1)
	batch5Echo(t, conn)

	done := make(chan struct{})
	go func() { defer close(done); m.syncOnce(context.Background()) }()
	// Event-driven "still draining" proof instead of a fixed 100ms
	// window: wait until the removal has provably closed the runtime
	// (it appears as a zombie) and assert syncOnce has not completed
	// at that moment — the drain is what blocks it, for as long as
	// the connection stays open.
	drainDeadline := time.Now().Add(15 * time.Second)
	for {
		m.mu.Lock()
		zombies := len(m.zombies["removed"])
		m.mu.Unlock()
		if zombies > 0 {
			break
		}
		select {
		case <-done:
			t.Fatal("rule removal completed before the connection drained")
		default:
		}
		if time.Now().After(drainDeadline) {
			t.Fatal("rule removal never reached the drain stage")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("rule removal completed before the connection drained")
	default:
	}
	if err := batch5ReadUntilClosed(conn, 2500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second): // hang guard, not a timing assertion
		t.Fatal("rule removal did not commit after the deadline")
	}
	if len(client.acks) != 1 || !client.acks[0].applied {
		t.Fatalf("expected a successful ACK after cutoff: %+v", client.acks)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	var disk struct{ Pending []panel.RelayTrafficBatch }
	if err := json.Unmarshal(persistedAtACK, &disk); err != nil {
		t.Fatal(err)
	}
	if len(disk.Pending) != 1 || disk.Pending[0].RuleCode != "removed" || disk.Pending[0].BytesIn != 1 || disk.Pending[0].BytesOut != 1 {
		t.Fatalf("final accounting was missing at ACK: %+v", disk.Pending)
	}
}

func TestBatch1ARelayPersistenceFailureDefersSuccessfulACK(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.WriteFile(stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	client := &batch5Panel{doc: &panel.RelayDocument{Version: 2, RelayEnabled: true}}
	m := batch5Manager(stateDir, client)
	m.state.Banked["removed"] = counters{In: 12}
	m.syncOnce(context.Background())
	if len(client.acks) != 1 || client.acks[0].applied || m.appliedVersion == 2 {
		t.Fatalf("persistence failure advanced applied state: %v, %+v", m.appliedVersion, client.acks)
	}
	if err := os.Remove(stateDir); err != nil {
		t.Fatal(err)
	}
	m.syncOnce(context.Background())
	if len(client.acks) != 2 || !client.acks[1].applied {
		t.Fatalf("persistence retry did not permit ACK: %+v", client.acks)
	}
	raw, err := os.ReadFile(m.statePath())
	if err != nil {
		t.Fatal(err)
	}
	var disk struct{ Pending []panel.RelayTrafficBatch }
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if len(disk.Pending) != 1 || disk.Pending[0].BytesIn != 12 {
		t.Fatalf("lost or duplicated final batch on persistence retry: %+v", disk.Pending)
	}
}
