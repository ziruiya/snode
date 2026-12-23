package machine

import (
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-22-09: New must fail fast with a readable message, not a nil
// dereference, when the config or its Machine section is missing.
func TestNewRejectsIncompleteConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.Config
		want string
	}{
		{"nil config", nil, "config must not be nil"},
		{"nil machine", &config.Config{}, "config.Machine must not be nil"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				r := recover()
				if r == nil {
					t.Fatal("New did not panic on incomplete config")
				}
				msg, ok := r.(string)
				if !ok || !strings.Contains(msg, tc.want) {
					t.Fatalf("panic = %v, want readable message containing %q", r, tc.want)
				}
			}()
			New(tc.cfg)
		})
	}
}

// F-N-22-07: a push adapter with a nil WS client must behave like
// the already-guarded IsConnected/SendDeviceReport: no panic,
// session 0, reports dropped.
func TestMachineNodePushNilWS(t *testing.T) {
	p := &machineNodePush{nodeID: 7}
	if p.IsConnected() {
		t.Fatal("nil ws reported connected")
	}
	if got := p.Session(); got != 0 {
		t.Fatalf("Session() with nil ws = %d, want 0", got)
	}
	p.SendDeviceReport(map[int][]string{1: {"d"}})
	p.SendDeviceReportForSession(map[int][]string{1: {"d"}}, 42)
}
