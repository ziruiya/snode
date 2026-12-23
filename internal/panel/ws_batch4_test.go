package panel

// NODE-010 regression test: an explicit empty users array over WS is
// a valid full snapshot (nobody is authorized any more) and must be
// delivered, not dropped as a malformed payload.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustMarshalUsers(t *testing.T, v any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal test payload: %v", err)
	}
	return data
}

func TestWSClient_EmptyUsersSnapshotIsDelivered(t *testing.T) {
	usersData := mustMarshalUsers(t, map[string]any{
		"users":     []User{},
		"node_id":   7,
		"timestamp": 2000,
	})
	events := []wsMessage{{Event: WSEventSyncUsers, Data: usersData}}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent
	ws := NewWSClient("ws://"+host, "test-token", 1, WSClientConfig{}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go ws.Run(ctx)

	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out: empty users snapshot was dropped instead of delivered")
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()
	ev := received[0]
	if ev.Type != WSEventSyncUsers {
		t.Fatalf("event type = %q, want %q", ev.Type, WSEventSyncUsers)
	}
	if ev.Users == nil {
		t.Fatal("event Users is nil; an explicit empty snapshot must stay distinguishable from 'no snapshot'")
	}
	if len(ev.Users) != 0 {
		t.Fatalf("event Users = %v, want empty", ev.Users)
	}
	if ev.NodeID != 7 {
		t.Fatalf("event NodeID = %d, want 7", ev.NodeID)
	}
}

func TestWSClient_MissingUsersFieldIsDropped(t *testing.T) {
	badData := mustMarshalUsers(t, map[string]any{
		"node_id":   7,
		"timestamp": 2000,
	})
	// The sentinel carries a distinctive user so the first delivered
	// event can be told apart from a wrongly delivered bad frame
	// deterministically (a shared node_id / empty users could not).
	goodData := mustMarshalUsers(t, map[string]any{
		"users":     []User{{ID: 99, UUID: "sentinel-user"}},
		"node_id":   7,
		"timestamp": 2001,
	})
	// The malformed frame is followed on the same connection by a
	// valid sentinel frame. Frames are handled in order, so delivery
	// of the sentinel proves the malformed frame was already
	// processed — no sleep-based "probably processed by now" guess.
	events := []wsMessage{
		{Event: WSEventSyncUsers, Data: badData},
		{Event: WSEventSyncUsers, Data: goodData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	delivered := make(chan WSEvent, 4)
	ws := NewWSClient("ws://"+host, "test-token", 1, WSClientConfig{}, func(event WSEvent) {
		delivered <- event
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go ws.Run(ctx)

	select {
	case ev := <-delivered:
		if ev.NodeID != 7 || len(ev.Users) != 1 || ev.Users[0].ID != 99 {
			t.Fatalf("first delivered event = %+v, want the valid sentinel (user 99)", ev)
		}
	case <-ctx.Done():
		t.Fatal("valid sentinel event was not delivered")
	}
	select {
	case ev := <-delivered:
		t.Fatalf("payload without a users field produced an extra event: %+v", ev)
	default:
	}
}
