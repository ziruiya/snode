package relay

import (
	"encoding/hex"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	xconfig "github.com/go-gost/x/config"

	"github.com/ziruiya/xboard-node/internal/panel"
)

func fix036ServiceCfg(name, handlerType string) *xconfig.ServiceConfig {
	return &xconfig.ServiceConfig{
		Name:     name,
		Addr:     "127.0.0.1:0",
		Handler:  &xconfig.HandlerConfig{Type: handlerType},
		Listener: &xconfig.ListenerConfig{Type: "tcp"},
		Forwarder: &xconfig.ForwarderConfig{
			Nodes: []*xconfig.ForwardNodeConfig{{Name: "target-0", Addr: "127.0.0.1:9"}},
		},
	}
}

// F-N-25-12: the caller's Handler.Type must be restored after a parse,
// on success and on failure alike.
func TestFix036ParseTrackedServiceRestoresHandlerType(t *testing.T) {
	cfg := fix036ServiceCfg("fix036-restore", "tcp")
	svc, err := parseTrackedService(cfg, &runtimeFlows{})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	_ = svc.Close()
	if cfg.Handler.Type != "tcp" {
		t.Fatalf("Handler.Type = %q after successful parse, want restored %q", cfg.Handler.Type, "tcp")
	}

	bad := fix036ServiceCfg("fix036-restore-bad", "tcp")
	bad.Listener = &xconfig.ListenerConfig{Type: "bogus-listener-type"}
	if _, err := parseTrackedService(bad, &runtimeFlows{}); err == nil {
		t.Fatal("parse with bogus listener type unexpectedly succeeded")
	}
	if bad.Handler.Type != "tcp" {
		t.Fatalf("Handler.Type = %q after failed parse, want restored %q", bad.Handler.Type, "tcp")
	}
}

// F-N-25-11: concurrent parses of the same service name must not
// collide in the process-global handler registry.
func TestFix036ParseTrackedServiceConcurrentSameName(t *testing.T) {
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := fix036ServiceCfg("fix036-shared-name", "tcp")
			svc, err := parseTrackedService(cfg, &runtimeFlows{})
			if err == nil {
				_ = svc.Close()
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent same-name parse failed: %v", err)
		}
	}
}

// F-N-25-13: HealthSnapshot order must be deterministic (sorted by
// rule code), not map-iteration order.
func TestFix036HealthSnapshotSorted(t *testing.T) {
	m := &Manager{running: map[string]*ruleRuntime{
		"zeta":  {spec: panel.RelayRule{RuleCode: "zeta", TargetHost: "h1", TargetPort: 1001}, targetIP: "192.0.2.1"},
		"alpha": {spec: panel.RelayRule{RuleCode: "alpha", TargetHost: "h2", TargetPort: 1002}, targetIP: "192.0.2.2"},
		"mid":   {spec: panel.RelayRule{RuleCode: "mid", TargetHost: "h3", TargetPort: 1003}, targetIP: "192.0.2.3"},
	}}
	for run := 0; run < 5; run++ {
		out := m.HealthSnapshot()
		if len(out) != 3 || out[0].RuleCode != "alpha" || out[1].RuleCode != "mid" || out[2].RuleCode != "zeta" {
			t.Fatalf("run %d: snapshot order = %v, want alpha/mid/zeta", run, out)
		}
	}
}

// F-N-25-19: boot ids are 128-bit, hex, non-degenerate and distinct
// across managers.
func TestFix036BootIDShape(t *testing.T) {
	m1 := NewManager(nil, 1, t.TempDir())
	m2 := NewManager(nil, 1, t.TempDir())
	if !strings.HasPrefix(m1.bootID, "b") || len(m1.bootID) != 33 {
		t.Fatalf("bootID = %q, want b + 32 hex chars", m1.bootID)
	}
	if _, err := hex.DecodeString(m1.bootID[1:]); err != nil {
		t.Fatalf("bootID %q is not hex: %v", m1.bootID, err)
	}
	if m1.bootID == "b00000000000000000000000000000000" {
		t.Fatal("bootID degenerated to the all-zero constant")
	}
	if m1.bootID == m2.bootID {
		t.Fatalf("two managers share bootID %q", m1.bootID)
	}
}

// F-N-25-20: an empty state dir still falls back to the temp dir
// (with a warning log); the fallback target is unchanged.
func TestFix036EmptyStateDirFallsBackToTemp(t *testing.T) {
	m := NewManager(nil, 1, "")
	if m.stateDir != os.TempDir() {
		t.Fatalf("stateDir = %q, want temp dir fallback %q", m.stateDir, os.TempDir())
	}
}

// F-N-25-24: noteSuspect prunes restart timestamps outside the
// 10-minute backoff window.
func TestFix036NoteSuspectPrunesRestarts(t *testing.T) {
	now := time.Now()
	m := &Manager{
		running: make(map[string]*ruleRuntime),
		now:     func() time.Time { return now },
	}
	rt := &ruleRuntime{restarts: []time.Time{
		now.Add(-time.Hour),
		now.Add(-11 * time.Minute),
		now.Add(-time.Minute),
	}}
	m.noteSuspect(rt, "boom")
	if len(rt.restarts) != 2 {
		t.Fatalf("restarts = %v, want only the in-window entry plus now", rt.restarts)
	}
	if !rt.restarts[0].Equal(now.Add(-time.Minute)) || !rt.restarts[1].Equal(now) {
		t.Fatalf("restarts = %v, want [now-1m, now]", rt.restarts)
	}
}

// F-N-25-26: equivalent IP spellings must count as overlapping.
func TestFix036SocketsOverlapEquivalentSpellings(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"::1", "0:0:0:0:0:0:0:1", true},
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"::1", "127.0.0.1", false},
		{"192.0.2.1", "192.0.2.2", false},
	}
	for _, c := range cases {
		a := panel.RelayRule{ListenIP: c.a, ListenPort: 8080, Transport: "tcp"}
		b := panel.RelayRule{ListenIP: c.b, ListenPort: 8080, Transport: "tcp"}
		if got := socketsOverlap(a, b); got != c.want {
			t.Errorf("socketsOverlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// F-N-25-22 / F-N-25-27: on a healthy Linux host the FD gate passes
// and gost init reports no error.
func TestFix036FDAdmissionAndGostInitHealthy(t *testing.T) {
	if err := checkFDAdmission(); err != nil {
		t.Fatalf("checkFDAdmission on healthy host: %v", err)
	}
	m := &Manager{}
	if err := m.ensureGostInit(); err != nil {
		t.Fatalf("ensureGostInit: %v", err)
	}
}
