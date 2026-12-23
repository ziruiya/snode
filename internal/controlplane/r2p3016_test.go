package controlplane

import (
	"context"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	panelapi "github.com/ziruiya/xboard-node/internal/panel"
)

// F-N-05-08: nil config must be an error, not a panic.
func TestR2P3016LocalInitialNilConfig(t *testing.T) {
	cp := NewLocalControlPlane(nil)
	if _, err := cp.Initial(context.Background(), nil, nil, nil); err == nil {
		t.Fatal("expected error for nil config")
	}
}

// F-N-05-21: IsFullPoll must survive a nil context and only honour a
// boolean true value.
func TestR2P3016IsFullPoll(t *testing.T) {
	if IsFullPoll(nil) {
		t.Fatal("nil ctx must not be a full poll")
	}
	if IsFullPoll(context.Background()) {
		t.Fatal("background ctx must not be a full poll")
	}
	if !IsFullPoll(FullPoll(context.Background())) {
		t.Fatal("FullPoll ctx must be a full poll")
	}
	falseCtx := context.WithValue(context.Background(), fullPollKey{}, false)
	if IsFullPoll(falseCtx) {
		t.Fatal("explicit false value must not be a full poll")
	}
	strCtx := context.WithValue(context.Background(), fullPollKey{}, "yes")
	if IsFullPoll(strCtx) {
		t.Fatal("non-bool value must not be a full poll")
	}
}

// F-N-05-19: TranslateWSEvent must deep-copy DeviceUsers.
func TestR2P3016TranslateWSEventClonesDeviceUsers(t *testing.T) {
	src := map[int][]string{1: {"dev-a", "dev-b"}}
	ev, err := TranslateWSEvent(panelapi.WSEvent{Type: panelapi.WSEventSyncDevices, DeviceUsers: src}, config.KernelConfig{Type: "singbox"})
	if err != nil {
		t.Fatal(err)
	}
	src[1][0] = "mutated"
	src[2] = []string{"dev-c"}
	if ev.DeviceUsers[1][0] != "dev-a" {
		t.Fatalf("translated slice aliases source: %v", ev.DeviceUsers)
	}
	if _, ok := ev.DeviceUsers[2]; ok {
		t.Fatalf("translated map aliases source: %v", ev.DeviceUsers)
	}
}

type fakePush struct{ sent []map[int][]string }

func (f *fakePush) Run(context.Context) {}
func (f *fakePush) IsConnected() bool   { return true }
func (f *fakePush) SendDeviceReport(d map[int][]string) {
	f.sent = append(f.sent, d)
}

// F-N-05-12: SupportsDeviceReports and ReportDevices must agree on the
// same client (the mux-owned p.push).
func TestR2P3016MachineReportDevicesConsistency(t *testing.T) {
	devices := map[int][]string{1: {"dev-a"}}
	own := &fakePush{}
	p := NewMachinePanelControlPlane(nil, config.KernelConfig{}, own, nil)
	if !p.SupportsDeviceReports() {
		t.Fatal("push present: expected SupportsDeviceReports=true")
	}
	p.ReportDevices(nil, devices)
	if len(own.sent) != 1 {
		t.Fatalf("expected send via own push client, got %d sends", len(own.sent))
	}

	other := &fakePush{}
	p2 := NewMachinePanelControlPlane(nil, config.KernelConfig{}, nil, nil)
	if p2.SupportsDeviceReports() {
		t.Fatal("push absent: expected SupportsDeviceReports=false")
	}
	p2.ReportDevices(other, devices)
	if len(other.sent) != 0 {
		t.Fatalf("declared unsupported but ReportDevices sent %d times", len(other.sent))
	}
}

// F-N-05-20: a client presenting the wrong token must fail Initial
// against the token-checking test server.
func TestR2P3016PanelInitialRejectsWrongToken(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388}`)
	defer server.Close()
	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "wrong-token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	_, err := cp.Initial(context.Background(), nil, nil, nil)
	if err == nil {
		t.Fatal("expected error for wrong token")
	}
	if !strings.Contains(err.Error(), "401") && !strings.Contains(err.Error(), "Unauthorized") {
		t.Fatalf("expected auth failure, got: %v", err)
	}
}
