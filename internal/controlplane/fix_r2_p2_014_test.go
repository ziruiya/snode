package controlplane

import (
	"context"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/model"
	panelapi "github.com/ziruiya/xboard-node/internal/panel"
)

// F-N-05-13: unknown event types must request reconcile + notify.
func TestFixR2P2014MailboxUnknownEventTypeReconciles(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()
	select {
	case <-mb.NotifyCh():
	default:
	}
	mb.Apply(Event{Type: EventType("sync.future")})
	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify for unknown event type")
	}
	if state := mb.DrainIfReady(); !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile for unknown event type")
	}
}

// F-N-05-14: versioned events must clone DeviceUsers.
func TestFixR2P2014MailboxVersionedEventClonesDeviceUsers(t *testing.T) {
	mb := NewNodeMailbox()
	rev := uint64(7)
	devices := map[int][]string{1: {"1.1.1.1"}}
	mb.Apply(Event{Type: EventSyncUsers, StateRevision: &rev, DeviceUsers: devices})
	devices[1][0] = "9.9.9.9"
	devices[2] = []string{"8.8.8.8"}
	mb.MarkReady()
	state := mb.DrainIfReady()
	if len(state.Events) != 1 {
		t.Fatalf("events: %d", len(state.Events))
	}
	got := state.Events[0].DeviceUsers
	if len(got) != 1 || got[1][0] != "1.1.1.1" {
		t.Fatalf("queued DeviceUsers polluted by caller mutation: %v", got)
	}
}

// F-N-05-15: cloneNodeSpec must deep-copy nested slices/maps.
func TestFixR2P2014CloneNodeSpecDeep(t *testing.T) {
	orig := &model.NodeSpec{
		Protocol: "vless",
		Routes:   []model.RouteRule{{ID: 1, Match: []string{"a.com"}}},
		CustomOutbounds: []model.OutboundConfig{{Tag: "o", Settings: map[string]any{
			"nested": map[string]any{"k": "v"}, "list": []any{"x"}}}},
		CustomRouteRules: []model.CustomRouteRule{{Name: "r", Match: model.RouteMatch{Domains: []string{"d.com"}}}},
		NetworkSettings:  map[string]any{"ws": map[string]any{"path": "/a"}},
	}
	clone := cloneNodeSpec(orig)
	orig.Routes[0].Match[0] = "evil.com"
	orig.CustomOutbounds[0].Settings["nested"].(map[string]any)["k"] = "evil"
	orig.CustomOutbounds[0].Settings["list"].([]any)[0] = "evil"
	orig.CustomRouteRules[0].Match.Domains[0] = "evil.com"
	orig.NetworkSettings["ws"].(map[string]any)["path"] = "/evil"
	if clone.Routes[0].Match[0] != "a.com" {
		t.Fatal("Routes Match shared")
	}
	if clone.CustomOutbounds[0].Settings["nested"].(map[string]any)["k"] != "v" {
		t.Fatal("CustomOutbounds Settings shared")
	}
	if clone.CustomOutbounds[0].Settings["list"].([]any)[0] != "x" {
		t.Fatal("CustomOutbounds Settings list shared")
	}
	if clone.CustomRouteRules[0].Match.Domains[0] != "d.com" {
		t.Fatal("CustomRouteRules Match shared")
	}
	if clone.NetworkSettings["ws"].(map[string]any)["path"] != "/a" {
		t.Fatal("NetworkSettings nested shared")
	}
}

// F-N-05-16: SyncBaseline with dirty config must request reconcile and
// keep the pending WS config.
func TestFixR2P2014SyncBaselineDirtyConfigReconciles(t *testing.T) {
	mb := NewNodeMailbox()
	mb.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", ServerPort: 1000}})
	mb.SyncBaseline(nil, &model.NodeSpec{Protocol: "vmess", ServerPort: 2000})
	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile when SyncBaseline discards snapshot over dirty config")
	}
	if !state.HasConfig || state.Config.ServerPort != 1000 {
		t.Fatalf("pending WS config should be kept, got %+v", state.Config)
	}
}

// F-N-05-17: Panel Initial must honour a cancelled context.
func TestFixR2P2014PanelInitialCancelledContext(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388}`)
	defer server.Close()
	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cp.Initial(ctx, nil, nil, nil); err == nil {
		t.Fatal("expected error for cancelled context")
	} else if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

// F-N-05-10: Machine Initial must honour a cancelled context.
func TestFixR2P2014MachineInitialCancelledContext(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388}`)
	defer server.Close()
	client := panelapi.NewClient(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1})
	cp := NewMachinePanelControlPlane(client, config.KernelConfig{Type: "singbox"}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cp.Initial(ctx, nil, nil, nil); err == nil {
		t.Fatal("expected error for cancelled context")
	} else if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

// F-N-05-18: a status change dropped on a full channel must set dropped
// so the service drop check schedules a resync.
func TestFixR2P2014PanelStatusDropSetsDropped(t *testing.T) {
	push := &panelPushClient{}
	statuses := make(chan StatusChange, 1)
	statuses <- StatusChange{Connected: true} // fill the channel
	push.forwardStatus(statuses, panelapi.WSStatusChange{Connected: false})
	if !push.TakeDroppedEvents() {
		t.Fatal("dropped flag not set after status change dropped on full channel")
	}
	// With room in the channel the change is delivered and no drop is flagged.
	<-statuses // drain the filler so the channel has room
	push.forwardStatus(statuses, panelapi.WSStatusChange{Connected: false})
	got := <-statuses
	if got.Connected {
		t.Fatal("expected delivered disconnect status change")
	}
	if push.TakeDroppedEvents() {
		t.Fatal("dropped flag set for a delivered status change")
	}
}
