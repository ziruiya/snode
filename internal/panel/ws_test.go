package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// fakeWSServer simulates a minimal Workerman-style WS server for testing.
// It authenticates via the X-Machine-Token header + node_id query param, sends auth.success, then
// delivers the provided events and handles pongs until the client disconnects.
func fakeWSServer(t *testing.T, events []wsMessage) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{} // default CheckOrigin: same-origin only; never widen in test scaffolding

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Validate auth: token in the X-Machine-Token header (never in
		// the URL query), node_id in the query.
		q := r.URL.Query()
		if r.Header.Get("X-Machine-Token") == "" || q.Get("node_id") == "" || q.Get("token") != "" {
			http.Error(w, "missing auth params", http.StatusUnauthorized)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Logf("upgrade error: %v", err)
			return
		}
		defer conn.Close()

		// Send auth.success
		if err := conn.WriteJSON(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":1}`)}); err != nil {
			return
		}

		// Send test events
		for _, evt := range events {
			time.Sleep(50 * time.Millisecond)
			if err := conn.WriteJSON(evt); err != nil {
				return
			}
		}

		// Handle pongs/messages until connection closes
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Event == "pong" {
				// Client pong — acknowledged
			}
		}
	}))
}

func mustMarshalWS(t *testing.T, v any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal test payload: %v", err)
	}
	return data
}

// eventCollector turns the callback into a channel so tests wait for
// deliveries event-driven instead of polling a slice on a wall clock.
type eventCollector struct {
	ch chan WSEvent
}

func newEventCollector() *eventCollector { return &eventCollector{ch: make(chan WSEvent, 16)} }

func (c *eventCollector) onEvent(event WSEvent) { c.ch <- event }

// waitN receives exactly n events, failing only on the hang guard.
func (c *eventCollector) waitN(t *testing.T, n int) []WSEvent {
	t.Helper()
	out := make([]WSEvent, 0, n)
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for len(out) < n {
		select {
		case ev := <-c.ch:
			out = append(out, ev)
		case <-timer.C:
			t.Fatalf("timed out waiting for %d events, got %d", n, len(out))
		}
	}
	return out
}

func TestWSClient_ConnectAndReceiveDataEvents(t *testing.T) {
	configPayload := syncConfigPayload{
		Config:    NodeConfig{Protocol: "vless", ServerPort: 443},
		Timestamp: 1234,
	}
	usersPayload := syncUsersPayload{
		Users:     []User{{ID: 1, UUID: "abc", SpeedLimit: 100, DeviceLimit: 3}},
		Timestamp: 1235,
	}

	configData := mustMarshalWS(t, configPayload)
	usersData := mustMarshalWS(t, usersPayload)

	events := []wsMessage{
		{Event: WSEventSyncConfig, Data: configData},
		{Event: WSEventSyncUsers, Data: usersData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	collector := newEventCollector()
	ws := NewWSClient("ws://"+host, "test-token", 1, WSClientConfig{}, collector.onEvent, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	go ws.Run(ctx)

	received := collector.waitN(t, 2)

	// Verify config event
	if received[0].Type != WSEventSyncConfig {
		t.Errorf("event[0].Type = %q, want %q", received[0].Type, WSEventSyncConfig)
	}
	if received[0].Config == nil {
		t.Fatal("event[0].Config is nil")
	}
	if received[0].Config.Protocol != "vless" {
		t.Errorf("config.Protocol = %q, want %q", received[0].Config.Protocol, "vless")
	}
	if received[0].Config.ServerPort != 443 {
		t.Errorf("config.ServerPort = %d, want 443", received[0].Config.ServerPort)
	}

	// Verify users event
	if received[1].Type != WSEventSyncUsers {
		t.Errorf("event[1].Type = %q, want %q", received[1].Type, WSEventSyncUsers)
	}
	if len(received[1].Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(received[1].Users))
	}
	if received[1].Users[0].UUID != "abc" {
		t.Errorf("user.UUID = %q, want %q", received[1].Users[0].UUID, "abc")
	}

	if !ws.IsConnected() {
		t.Error("expected IsConnected() = true while server is running")
	}
}

func TestWSClient_ReconnectOnDisconnect(t *testing.T) {
	upgrader := websocket.Upgrader{}

	var mu sync.Mutex
	connectCount := 0
	connectSeen := make(chan int, 8)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}

		mu.Lock()
		connectCount++
		count := connectCount
		mu.Unlock()
		connectSeen <- count

		// Send auth.success
		conn.WriteJSON(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":1}`)})

		// Close immediately on first connection to trigger reconnect
		if count == 1 {
			conn.Close()
			return
		}

		// Keep second connection alive
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "reconnect-token", 1, WSClientConfig{}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	go ws.Run(ctx)

	// Wait event-driven for the second connection (hang guard only).
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case count := <-connectSeen:
			if count >= 2 {
				goto reconnected
			}
		case <-timer.C:
			mu.Lock()
			t.Fatalf("expected at least 2 connections, got %d", connectCount)
			mu.Unlock()
		}
	}
reconnected:
	// The server signals the upgrade before the client has processed
	// auth.success; wait for the connected state itself (state wait
	// with a hang guard, not a timing assertion).
	deadline := time.Now().Add(15 * time.Second)
	for !ws.IsConnected() {
		if time.Now().After(deadline) {
			t.Fatal("expected IsConnected() = true after reconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWSClient_FallbackWhenNoServer(t *testing.T) {
	// Deterministic "no usable server": every handshake attempt is
	// rejected, and each attempt is signalled on a channel. Once two
	// attempts have provably happened, the client has had its chance
	// to connect and must still report not connected — no sleep-based
	// negative assertion.
	attempts := make(chan struct{}, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts <- struct{}{}
		http.Error(w, "no websocket here", http.StatusInternalServerError)
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "fallback-token", 1, WSClientConfig{}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	go ws.Run(ctx)

	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for i := 0; i < 2; i++ {
		select {
		case <-attempts:
		case <-timer.C:
			t.Fatalf("client made only %d connection attempts", i)
		}
	}
	if ws.IsConnected() {
		t.Error("expected IsConnected() = false when every handshake is rejected")
	}
}

func TestWSClient_UserDeltaEvent(t *testing.T) {
	deltaPayload := syncUserDeltaPayload{
		Action:    "add",
		Users:     []User{{ID: 42, UUID: "delta-uuid"}},
		Timestamp: 1236,
	}
	deltaData := mustMarshalWS(t, deltaPayload)

	events := []wsMessage{
		{Event: WSEventSyncUserDelta, Data: deltaData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	collector := newEventCollector()
	ws := NewWSClient("ws://"+host, "delta-token", 1, WSClientConfig{}, collector.onEvent, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	go ws.Run(ctx)

	received := collector.waitN(t, 1)

	if received[0].Type != WSEventSyncUserDelta {
		t.Errorf("event.Type = %q, want %q", received[0].Type, WSEventSyncUserDelta)
	}
	if received[0].DeltaAction != "add" {
		t.Errorf("event.DeltaAction = %q, want %q", received[0].DeltaAction, "add")
	}
	if len(received[0].DeltaUsers) != 1 || received[0].DeltaUsers[0].ID != 42 {
		t.Errorf("unexpected DeltaUsers: %+v", received[0].DeltaUsers)
	}
}
