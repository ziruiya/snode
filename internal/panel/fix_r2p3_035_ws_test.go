package panel

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

func collectWSClient(nodeID int, cfg WSClientConfig) (*WSClient, chan WSEvent) {
	events := make(chan WSEvent, 16)
	c := NewWSClient("", "tok", nodeID, cfg, func(e WSEvent) { events <- e }, nil, nil)
	return c, events
}

func drainEvents(ch chan WSEvent) []WSEvent {
	var out []WSEvent
	for {
		select {
		case e := <-ch:
			out = append(out, e)
		default:
			return out
		}
	}
}

// F-N-24-37: sync.nodes missing/null nodes field is dropped; an
// explicit empty list is a valid snapshot delivered as non-nil.
func TestFix035SyncNodesPresence(t *testing.T) {
	c, events := collectWSClient(1, WSClientConfig{})
	c.handleDataEvent(wsMessage{Event: WSEventSyncNodes, Data: json.RawMessage(`{}`)})
	c.handleDataEvent(wsMessage{Event: WSEventSyncNodes, Data: json.RawMessage(`{"nodes":null}`)})
	if got := drainEvents(events); len(got) != 0 {
		t.Fatalf("missing/null nodes delivered: %+v", got)
	}
	c.handleDataEvent(wsMessage{Event: WSEventSyncNodes, Data: json.RawMessage(`{"nodes":[]}`)})
	got := drainEvents(events)
	if len(got) != 1 || got[0].Nodes == nil || len(got[0].Nodes) != 0 {
		t.Fatalf("explicit empty nodes: %+v", got)
	}
	c.handleDataEvent(wsMessage{Event: WSEventSyncNodes, Data: json.RawMessage(`{"nodes":[{"id":3,"type":"vless"}]}`)})
	got = drainEvents(events)
	if len(got) != 1 || len(got[0].Nodes) != 1 || got[0].Nodes[0].ID != 3 {
		t.Fatalf("populated nodes: %+v", got)
	}
}

// F-N-24-38: data events are bound to the authenticated identity.
func TestFix035DataEventIdentityBinding(t *testing.T) {
	c, events := collectWSClient(1, WSClientConfig{})
	if err := c.validateAuthSuccess(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":1}`)}); err != nil {
		t.Fatalf("auth: %v", err)
	}
	// Single-node mode: the payload node_id is a routing tag for the
	// service layer, not bound to the connection identity (pinned
	// NODE-010 fixture semantics) — both events are delivered.
	c.handleDataEvent(wsMessage{Event: WSEventSyncUsers, Data: json.RawMessage(`{"users":[],"node_id":2}`)})
	c.handleDataEvent(wsMessage{Event: WSEventSyncUsers, Data: json.RawMessage(`{"users":[],"node_id":1}`)})
	got := drainEvents(events)
	if len(got) != 2 {
		t.Fatalf("single-node events must pass through: %+v", got)
	}

	m, mevents := collectWSClient(0, WSClientConfig{MachineID: 3})
	if err := m.validateAuthSuccess(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"machine_id":3,"node_ids":[5,7]}`)}); err != nil {
		t.Fatalf("machine auth: %v", err)
	}
	m.handleDataEvent(wsMessage{Event: WSEventSyncUsers, Data: json.RawMessage(`{"users":[],"node_id":6}`)})
	m.handleDataEvent(wsMessage{Event: WSEventSyncUsers, Data: json.RawMessage(`{"users":[],"node_id":7}`)})
	got = drainEvents(mevents)
	if len(got) != 1 || got[0].NodeID != 7 {
		t.Fatalf("machine cross-node event not dropped: %+v", got)
	}
}

// F-N-24-39: identity numbers must be strict positive integers.
func TestFix035AuthSuccessStrictIntegers(t *testing.T) {
	m := NewWSClient("", "", 0, WSClientConfig{MachineID: 3}, nil, nil, nil)
	bad := []string{
		`{"machine_id":3,"node_ids":[1.5]}`,
		`{"machine_id":3,"node_ids":[-1]}`,
		`{"machine_id":3,"node_ids":[0]}`,
		`{"machine_id":3.5,"node_ids":[1]}`,
		`{"machine_id":3,"node_ids":[1e3]}`,
	}
	for _, data := range bad {
		if err := m.validateAuthSuccess(wsMessage{Event: "auth.success", Data: json.RawMessage(data)}); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
	// A large id beyond float53 precision must validate exactly.
	if err := m.validateAuthSuccess(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"machine_id":3,"node_ids":[9007199254740993]}`)}); err != nil {
		t.Errorf("large integer id rejected: %v", err)
	}
	n := NewWSClient("", "", 1, WSClientConfig{}, nil, nil, nil)
	if err := n.validateAuthSuccess(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":1.5}`)}); err == nil {
		t.Error("fractional node_id accepted")
	}
}

// F-N-24-41/46: SendNodeStatus does not mutate the caller's map,
// reports marshal failure, and reports queue drops.
func TestFix035SendNodeStatusContract(t *testing.T) {
	c, _ := collectWSClient(1, WSClientConfig{})
	c.sessionMu.Lock()
	c.session = make(chan wsMessage, 1)
	c.sessionID = 9
	c.sessionMu.Unlock()

	stats := map[string]interface{}{"cpu": 1.5}
	if !c.SendNodeStatus(5, stats) {
		t.Fatal("SendNodeStatus not queued")
	}
	if _, polluted := stats["node_id"]; polluted {
		t.Fatal("caller map mutated with node_id")
	}
	select {
	case msg := <-c.session:
		var data map[string]interface{}
		if err := json.Unmarshal(msg.Data, &data); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if data["node_id"] != float64(5) || data["cpu"] != 1.5 {
			t.Fatalf("status data: %v", data)
		}
	default:
		t.Fatal("no message queued")
	}

	// Channel now full after one fill: enqueue failure is reported.
	c.SendNodeStatus(5, stats) // fills the single slot
	if c.SendNodeStatus(5, stats) {
		t.Fatal("drop on full channel not reported")
	}
	// Unmarshalable stats are reported, not silently sent empty.
	if c.SendNodeStatus(5, map[string]interface{}{"bad": func() {}}) {
		t.Fatal("marshal failure not reported")
	}
	// SendRaw shares the same reporting.
	if c.SendRaw("x", nil) {
		t.Fatal("SendRaw drop on full channel not reported")
	}
}

// F-N-24-42: SendDeviceReportForSession reports delivery state.
func TestFix035SendDeviceReportSessionSignal(t *testing.T) {
	c, _ := collectWSClient(1, WSClientConfig{})
	devices := map[int][]string{1: {"192.0.2.1"}}
	// No live session: stored for reconnect replay, but reported false.
	if c.SendDeviceReportForSession(5, devices, 0) {
		t.Fatal("offline report reported as delivered")
	}
	if len(c.deviceSnapshots) != 1 {
		t.Fatal("offline snapshot must still be stored for replay")
	}
	// Stale explicit session: not stored, reported false.
	if c.SendDeviceReportForSession(5, map[int][]string{2: {"192.0.2.2"}}, 999) {
		t.Fatal("stale session report accepted")
	}
	if len(c.deviceSnapshots) != 1 {
		t.Fatal("stale session report overwrote snapshot")
	}
	// Live session: reported true.
	c.sessionMu.Lock()
	c.session = make(chan wsMessage, 1)
	c.sessionID = 42
	c.sessionMu.Unlock()
	if !c.SendDeviceReportForSession(5, devices, 42) {
		t.Fatal("live session report not reported delivered")
	}
}

// F-N-24-43: a post-auth "error" frame closes the connection so the
// Run loop reconnects, instead of idling until the read deadline.
func TestFix035PanelErrorEventForcesReconnect(t *testing.T) {
	client, peer := batch1aWebsocketPair(t)
	agent := NewWSClient("", "", 1, WSClientConfig{}, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- agent.serveConnection(ctx, client, 30*time.Second) }()
	if err := peer.WriteJSON(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":1}`)}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !agent.IsConnected() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !agent.IsConnected() {
		t.Fatal("session never connected")
	}
	if err := peer.WriteJSON(wsMessage{Event: "error", Data: json.RawMessage(`{"message":"auth expired"}`)}); err != nil {
		t.Fatalf("write error frame: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("connection did not close after panel error event")
	}
	if agent.IsConnected() {
		t.Fatal("session still reports connected after panel error")
	}
}

// F-N-24-44/47: stale revisions and stale payload timestamps drop.
func TestFix035FreshnessDropsStaleEvents(t *testing.T) {
	c, events := collectWSClient(1, WSClientConfig{})
	send := func(data string) {
		c.handleDataEvent(wsMessage{Event: WSEventSyncUsers, Data: json.RawMessage(data)})
	}
	send(`{"users":[],"node_id":1,"state_revision":10}`)
	send(`{"users":[],"node_id":1,"state_revision":9}`)
	send(`{"users":[],"node_id":1,"state_revision":10}`)
	send(`{"users":[],"node_id":1,"state_revision":11}`)
	if got := drainEvents(events); len(got) != 3 {
		t.Fatalf("revision freshness: delivered %d events, want 3", len(got))
	}
	// Payload timestamps (F-N-24-47 fields) drive the same check.
	dev := func(ts int) {
		c.handleDataEvent(wsMessage{Event: WSEventSyncDevices, Data: json.RawMessage(
			`{"users":{},"node_id":1,"timestamp":` + strconv.Itoa(ts) + `}`)})
	}
	dev(100)
	dev(50)
	dev(100)
	if got := drainEvents(events); len(got) != 2 {
		t.Fatalf("timestamp freshness: delivered %d events, want 2", len(got))
	}
}
