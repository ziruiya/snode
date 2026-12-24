package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/controlplane"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/monitor"
	"github.com/ziruiya/xboard-node/internal/tracker"
)

// ─── F-N-28-13 / F-N-28-19: fixture surfaces ────────────────────────────────

// Every method of both poll/report fixtures must be callable without
// a nil-interface panic; unimplemented ones return an error.
func TestFix039FixtureSurfacesDoNotPanic(t *testing.T) {
	ctx := context.Background()
	src := batch1aPollSource{}
	if _, err := src.Initial(ctx, nil, nil, nil); !errors.Is(err, errBatch1aNotImplemented) {
		t.Fatalf("batch1a Initial err = %v", err)
	}
	if _, err := src.Discover(ctx, nil, nil, nil); !errors.Is(err, errBatch1aNotImplemented) {
		t.Fatalf("batch1a Discover err = %v", err)
	}
	_ = src.Metrics()
	_ = src.SupportsDiscovery()
	_ = src.SupportsPolling()

	rep := &batch2bReports{}
	if _, err := rep.Initial(ctx, nil, nil, nil); !errors.Is(err, errBatch2bNotImplemented) {
		t.Fatalf("batch2b Initial err = %v", err)
	}
	if _, err := rep.Poll(ctx); !errors.Is(err, errBatch2bNotImplemented) {
		t.Fatalf("batch2b Poll err = %v", err)
	}
	if _, err := rep.Discover(ctx, nil, nil, nil); !errors.Is(err, errBatch2bNotImplemented) {
		t.Fatalf("batch2b Discover err = %v", err)
	}
	if err := rep.Report(controlplane.ReportPayload{}); !errors.Is(err, errBatch2bNotImplemented) {
		t.Fatalf("batch2b Report err = %v", err)
	}
	_ = rep.Metrics()
	_ = rep.SupportsPolling()
	_ = rep.SupportsDiscovery()
	_ = rep.SupportsReporting()
	_ = rep.SupportsDeviceReports()
	rep.ReportDevices(nil, map[int][]string{1: {"192.0.2.1"}})
	if len(rep.devices) != 1 {
		t.Fatalf("ReportDevices did not record: %v", rep.devices)
	}
}

// ─── F-N-28-02: construction-time workers have a teardown path ─────────────

func TestFix039CloseReleasesConstructionWorkers(t *testing.T) {
	cfg := &config.Config{}
	cfg.Kernel.Type = "singbox"
	cfg.Kernel.ConfigDir = t.TempDir()
	cfg.Panel.MachineID = 1
	cfg.Panel.NodeID = 1
	cfg.Panel.Token = "tok"
	cfg.Panel.URL = "http://127.0.0.1:1"
	cfg.Log3.DataDir = filepath.Join(t.TempDir(), "ring")
	cfg.Log3.BrowseLogExport = true

	s := newService(cfg, controlplane.NewLocalControlPlane(cfg))
	if s.freezeClient == nil || s.browseExporter == nil {
		t.Fatal("newService did not start the log3 background workers")
	}
	if s.bgCancel == nil {
		t.Fatal("newService did not bind background workers to a cancellable context")
	}
	// Close must return (both workers' Stop waits for their loops)
	// and must be idempotent.
	s.Close()
	s.Close()

	// A hand-built service with only the flush channel is also safe.
	bare := &Service{destlogStop: make(chan struct{})}
	bare.Close()
	select {
	case <-bare.destlogStop:
	default:
		t.Fatal("Close did not stop the destlog flush goroutine signal")
	}
	bare.Close()
}

type fix039InitialSource struct {
	batch1aPollSource
	bootstrap controlplane.Bootstrap
}

func (f fix039InitialSource) Initial(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return f.bootstrap, nil
}

// ─── F-N-28-04: ready is deferred until the first config is applied ────────

func TestFix039DeferredReadyUntilFirstApply(t *testing.T) {
	ctx := context.Background()
	s := newTestService(&fakeKernel{running: true})
	s.cfg = &config.Config{}
	s.source = fix039InitialSource{bootstrap: controlplane.Bootstrap{Push: batch2bPush{}}}
	if err := s.initialSetup(ctx); err != nil {
		t.Fatalf("initialSetup: %v", err)
	}
	if !s.bootstrapPending {
		t.Fatal("machine-mode bootstrap without config was not marked pending")
	}
	fired := 0
	s.deferOrFireReady(func() { fired++ })
	if fired != 0 {
		t.Fatal("ready fired before any config was applied")
	}
	nodeCfg := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
	if !s.applyConfigNow(ctx, nodeCfg, computeConfigHash(nodeCfg), nil) {
		t.Fatal("first apply failed")
	}
	if fired != 1 {
		t.Fatalf("deferred ready fired %d times after first apply, want 1", fired)
	}
	// A non-pending service fires immediately.
	s2 := newTestService(&fakeKernel{running: true})
	fired2 := 0
	s2.deferOrFireReady(func() { fired2++ })
	if fired2 != 1 {
		t.Fatal("ready did not fire immediately for a bootstrapped service")
	}
}

// ─── F-N-28-07: mergeUsers is deterministic and folds duplicates loudly ────

func TestFix039MergeUsersDeterministicAndDupFolded(t *testing.T) {
	base := []model.UserSpec{{ID: 3, UUID: "c"}, {ID: 1, UUID: "a"}, {ID: 2, UUID: "b"}}
	delta := []model.UserSpec{{ID: 2, UUID: "b2"}, {ID: 4, UUID: "d"}}
	want := []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "b2"}, {ID: 3, UUID: "c"}, {ID: 4, UUID: "d"}}
	for i := 0; i < 50; i++ {
		got := mergeUsers(base, delta)
		if len(got) != len(want) {
			t.Fatalf("run %d: len = %d, want %d (%v)", i, len(got), len(want), got)
		}
		for j := range want {
			if got[j] != want[j] {
				t.Fatalf("run %d: got %v, want %v", i, got, want)
			}
		}
	}
	// Duplicates inside one input fold to the last write.
	dup := mergeUsers(
		[]model.UserSpec{{ID: 1, UUID: "old"}, {ID: 1, UUID: "new"}},
		[]model.UserSpec{{ID: 1, UUID: "delta"}},
	)
	if len(dup) != 1 || dup[0].UUID != "delta" {
		t.Fatalf("duplicate folding = %v, want single delta entry", dup)
	}
}

// ─── F-N-28-08: zero-user apply must not claim the config as applied ───────

func TestFix039ZeroUserApplyDoesNotClaimApplied(t *testing.T) {
	ctx := context.Background()
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.cfg = &config.Config{}
	first := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "u1"}})
	if !s.applyConfigNow(ctx, first, computeConfigHash(first), nil) {
		t.Fatal("initial apply failed")
	}
	if info, _ := s.HealthInfo(); !info.ConfigApplied {
		t.Fatal("running config was not reported applied")
	}
	// All users leave; a new config arrives. The kernel is stopped,
	// so the new config is desired state only.
	s.updateUserState(nil)
	second := &model.NodeSpec{Protocol: "vless", ServerPort: 8443}
	if !s.applyConfigNow(ctx, second, computeConfigHash(second), nil) {
		t.Fatal("zero-user apply failed")
	}
	if k.running {
		t.Fatal("kernel should be stopped with zero users")
	}
	if info, _ := s.HealthInfo(); info.ConfigApplied {
		t.Fatal("HealthInfo claims a stopped kernel's config is applied")
	}
	if s.lastConfig != second {
		t.Fatal("desired config was not remembered for the next user arrival")
	}
	// When a user arrives, the kernel starts from the remembered
	// config and the applied state becomes truthful again.
	s.applyUserUpdate(ctx, []model.UserSpec{{ID: 1, UUID: "u1"}}, computeUserHash([]model.UserSpec{{ID: 1, UUID: "u1"}}))
	if !k.running {
		t.Fatal("kernel did not restart on user arrival")
	}
	if info, _ := s.HealthInfo(); !info.ConfigApplied {
		t.Fatal("HealthInfo does not report the restarted kernel's config applied")
	}
}

// ─── F-N-28-09: non-reporting shutdown still persists the traffic window ───

type fix039NoReportSink struct {
	batch2bReports
}

func (*fix039NoReportSink) SupportsReporting() bool { return false }

func TestFix039ShutdownWithoutReportingSinkPersistsWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	reports := &batch2bReports{}
	s := batch2bService(reports)
	s.sink = &fix039NoReportSink{}
	k := &batch2bFinalKernel{fakeKernel: &fakeKernel{running: true}, bytes: 10}
	s.kernel = k
	s.tracker.EnablePersistence(path)
	ctx := context.Background()
	s.trackAndEnforce(ctx) // accrues {10,0} for user 1
	s.pushReportSync()     // sink cannot report: sample, stop (+7), sample, persist
	if k.running {
		t.Fatal("kernel was not stopped by shutdown")
	}
	batch := s.tracker.Unacked()
	if batch == nil {
		t.Fatal("traffic window was silently dropped on non-reporting shutdown")
	}
	if batch.Data[1] != [2]int64{17, 0} {
		t.Fatalf("persisted window = %v, want {17,0} (10 sampled + 7 during stop)", batch.Data[1])
	}
}

// ─── F-N-28-10: metrics omit the runtime fingerprint ───────────────────────

func TestFix039BuildMetricsOmitsRuntimeFingerprint(t *testing.T) {
	s := newTestService(&fakeKernel{running: true})
	s.tracker = tracker.New()
	s.source = batch1aPollSource{}
	status := monitor.Status{
		Uptime:     99,
		Goroutines: 42,
		CPUPerCore: []float64{1, 2},
		Load1:      1, Load5: 2, Load15: 3,
		NumGC: 7, LastPauseMS: 3,
	}
	m := s.buildMetrics(status)
	for _, key := range []string{"goroutines", "cpu_per_core", "load", "gc", "reload_scheduling"} {
		if _, ok := m[key]; ok {
			t.Fatalf("buildMetrics still reports fingerprint key %q", key)
		}
	}
	if _, ok := m["active_connections"]; !ok {
		t.Fatal("operational metrics were removed along with the fingerprint")
	}
	sl, ok := m["speed_limiter"].(map[string]interface{})
	if !ok || sl["bps_supported"] != true {
		t.Fatal("bps_supported capability marker (panel contract) was removed")
	}
}

// ─── F-N-28-11: unmarshalable configs must not hash-collide ────────────────

func TestFix039ComputeConfigHashUnmarshalable(t *testing.T) {
	bad1 := &model.NodeSpec{Protocol: "vless", TLSSettings: map[string]any{"k": func() {}}}
	bad2 := &model.NodeSpec{Protocol: "trojan", TLSSettings: map[string]any{"other": func() {}}}
	h1, h2 := computeConfigHash(bad1), computeConfigHash(bad2)
	emptyHash := hex.EncodeToString(func() []byte { b := sha256.Sum256(nil); return b[:] }())
	if h1 == emptyHash || h2 == emptyHash {
		t.Fatal("unmarshalable config hashed as the empty input (the F-N-28-11 bug)")
	}
	if h1 == h2 {
		t.Fatal("two different unmarshalable configs hash-collided; a real change would be swallowed")
	}
	if h1 == computeConfigHash(&model.NodeSpec{}) {
		t.Fatal("unmarshalable config collided with the empty config hash")
	}
	// Ordinary configs keep stable, distinct hashes.
	a := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	b := &model.NodeSpec{Protocol: "vless", ServerPort: 8443}
	if computeConfigHash(a) != computeConfigHash(a) || computeConfigHash(a) == computeConfigHash(b) {
		t.Fatal("ordinary config hashing regressed")
	}
}

// ─── F-N-28-12: runtime validation checks material, not non-emptiness ──────

func fix039SelfSignedPEM(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"node.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestFix039ValidateCertMaterial(t *testing.T) {
	cfg := &config.Config{}
	protocols := []string{"vless", "hysteria2"}
	noTLS := kernel.TLSCert{}
	certPEM, keyPEM := fix039SelfSignedPEM(t)

	cases := []struct {
		name    string
		spec    *model.NodeSpec
		wantErr bool
	}{
		{"file mode missing files", &model.NodeSpec{Protocol: "hysteria2", CertConfig: &config.CertConfig{
			CertMode: "file", CertFile: "/nonexistent/cert.pem", KeyFile: "/nonexistent/key.pem"}}, true},
		{"content mode garbage PEM", &model.NodeSpec{Protocol: "hysteria2", CertConfig: &config.CertConfig{
			CertMode: "content", CertContent: "not pem", KeyContent: "not pem"}}, true},
		{"content mode valid PEM", &model.NodeSpec{Protocol: "hysteria2", CertConfig: &config.CertConfig{
			CertMode: "content", CertContent: certPEM, KeyContent: keyPEM}}, false},
		{"dns mode without credentials", &model.NodeSpec{Protocol: "vless", CertConfig: &config.CertConfig{
			CertMode: "dns", Domain: "node.example", DNSProvider: "cloudflare"}}, true},
		{"dns mode with credentials", &model.NodeSpec{Protocol: "vless", CertConfig: &config.CertConfig{
			CertMode: "dns", Domain: "node.example", DNSProvider: "cloudflare",
			DNSEnv: map[string]string{"CF_API_TOKEN": "token"}}}, false},
		{"reality key not base64-32", &model.NodeSpec{Protocol: "vless", TLS: 2, TLSSettings: map[string]any{
			"private_key": "bogus!!", "server_name": "example.com"}}, true},
		{"reality key valid", &model.NodeSpec{Protocol: "vless", TLS: 2, TLSSettings: map[string]any{
			"private_key": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			"server_name": "example.com"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNodeRuntime(cfg, protocols, tc.spec, noTLS)
			if tc.wantErr && err == nil {
				t.Fatal("validation passed unusable material")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validation rejected usable material: %v", err)
			}
		})
	}

	// File mode with real files on disk passes.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := &model.NodeSpec{Protocol: "hysteria2", CertConfig: &config.CertConfig{
		CertMode: "file", CertFile: certPath, KeyFile: keyPath}}
	if err := validateNodeRuntime(cfg, protocols, spec, noTLS); err != nil {
		t.Fatalf("file mode with valid material rejected: %v", err)
	}
}
