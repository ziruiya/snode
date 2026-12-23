package xray

// Regression tests for fix-round2 batch R2-P2-027 (audit batch N-18):
// F-N-18-01, 02, 03, 04, 05, 08, 10, 11. Each test names the finding
// it discriminates; guards that pass on both versions say so.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"golang.org/x/time/rate"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-18-01: a missing LimitDispatcher must be an explicit error,
// never a silently ungoverned instance.
func TestCheckLimitDispatcherRejectsNil(t *testing.T) {
	if err := checkLimitDispatcher(nil); err == nil {
		t.Fatal("checkLimitDispatcher(nil) = nil, want error (F-N-18-01)")
	}
	if err := checkLimitDispatcher(newTestDispatcher()); err != nil {
		t.Fatalf("checkLimitDispatcher(ld) = %v, want nil", err)
	}
}

func reloadFixture(users []model.UserSpec) (*Xray, *LimitDispatcher) {
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = new(xrayCore.Instance)
	ld := newTestDispatcher()
	x.limitDispatcher = ld
	x.users = users
	x.running.Store(true)
	return x, ld
}

// F-N-18-02 (same-hash leg, guard): limits still refresh in place
// when the kernel configuration is unchanged.
func TestReloadSameHashAppliesLimitsWithoutRestart(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "vmess"}
	before := []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 1}}
	after := []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 3}}
	x, _ := reloadFixture(before)
	x.lastKernelHash = kernel.ComputeHash(nc, before)

	if err := x.Reload(nc, after, kernel.TLSCert{}); err != nil {
		t.Fatalf("Reload(same hash) error = %v", err)
	}
	// Merge note (train-node): ComputeHash has included DeviceLimit
	// since R2-P2-022's F-N-13-14 (hash every UserSpec field), so in
	// the merged tree a DeviceLimit-only change no longer qualifies
	// as same-hash — Reload takes the restart leg and the limits land
	// on the replacement dispatcher. The contract this test pins
	// (limits are refreshed by Reload, never silently dropped) is
	// asserted against the post-Reload dispatcher.
	if got := x.limitDispatcher.deviceLimits[userEmail(1)]; got != 3 {
		t.Fatalf("deviceLimits[email] = %d, want 3 after Reload", got)
	}
}

// F-N-18-02 (restart leg, discriminating): when the restart fails,
// dispatcher governance and the user snapshot must stay on the old
// set — the old kernel is still serving it.
func TestReloadFailedRestartKeepsOldGovernance(t *testing.T) {
	before := []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 1}}
	x, ld := reloadFixture(before)
	x.updateDispatcherLimits(before)
	x.lastKernelHash = "stale-hash"

	// The new set needs a full restart; a custom outbound with an
	// unknown protocol makes building the replacement instance fail
	// deterministically at config load. (A malformed vmess UUID and
	// an out-of-range listen port are NOT usable here: the xray
	// fork accepts both and Start succeeds — verified empirically.)
	badNC := &model.NodeSpec{Protocol: "vmess", CustomOutbounds: []model.OutboundConfig{{Protocol: "bogusproto", Tag: "bogus"}}}
	bad := []model.UserSpec{{ID: 2, UUID: "11111111-1111-1111-1111-111111111111", DeviceLimit: 9}}
	err := x.Reload(badNC, bad, kernel.TLSCert{})
	if err == nil {
		if x.IsRunning() {
			x.Stop()
		}
		t.Fatal("Reload() = nil, want Start failure for unknown outbound protocol")
	}
	if got := ld.deviceLimits[userEmail(1)]; got != 1 {
		t.Fatalf("deviceLimits[old user] = %d after failed Reload, want 1 (governance must not advance)", got)
	}
	if _, ok := ld.deviceLimits[userEmail(2)]; ok {
		t.Fatal("deviceLimits advanced to the failed user set (F-N-18-02)")
	}
	if len(x.users) != 1 || x.users[0].ID != 1 {
		t.Fatalf("x.users advanced after failed Reload: %v", x.users)
	}
}

// F-N-18-03: Stop must forget the kernel hash, or a later Reload
// with the same configuration takes the "unchanged" fast path and
// never restarts the stopped kernel.
func TestStopClearsKernelHash(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	x.lastKernelHash = "somehash"
	x.Stop()
	if x.lastKernelHash != "" {
		t.Fatalf("lastKernelHash = %q after Stop, want cleared (F-N-18-03)", x.lastKernelHash)
	}
}

// startProbeFeature is a feature whose Start can block and whose
// Close records whether it ran before Start returned.
type startProbeFeature struct {
	block       chan struct{}
	startErr    error
	returned    atomic.Bool
	closeCalls  atomic.Int32
	closedEarly atomic.Bool
}

func (f *startProbeFeature) Type() interface{} { return (*startProbeFeature)(nil) }

func (f *startProbeFeature) Start() error {
	if f.block != nil {
		<-f.block
	}
	f.returned.Store(true)
	return f.startErr
}

func (f *startProbeFeature) Close() error {
	if !f.returned.Load() {
		f.closedEarly.Store(true)
	}
	f.closeCalls.Add(1)
	return nil
}

// F-N-18-04 (error leg, discriminating): startWithTimeout is the
// single owner of Close on failure — exactly one Close, issued by
// the seam, after Start returned. The old seam never closed on this
// path (its caller did), so this fails on the old body.
func TestStartWithTimeoutStartErrorClosesOnce(t *testing.T) {
	inst := new(xrayCore.Instance)
	f := &startProbeFeature{startErr: errors.New("probe start failed")}
	if err := inst.AddFeature(f); err != nil {
		t.Fatalf("AddFeature: %v", err)
	}
	if err := startWithTimeout(inst, 5*time.Second); err == nil {
		t.Fatal("startWithTimeout = nil, want start error")
	}
	if got := f.closeCalls.Load(); got != 1 {
		t.Fatalf("closeCalls = %d, want exactly 1 (F-N-18-04)", got)
	}
	if f.closedEarly.Load() {
		t.Fatal("Close ran before Start returned (F-N-18-04)")
	}
}

// F-N-18-04 (timeout leg): while Start is still blocked, no Close
// may run; once Start returns, the deferred cleanup closes the
// instance exactly once.
func TestStartWithTimeoutTimeoutDefersCloseUntilStartReturns(t *testing.T) {
	inst := new(xrayCore.Instance)
	f := &startProbeFeature{block: make(chan struct{}), startErr: errors.New("late failure")}
	if err := inst.AddFeature(f); err != nil {
		t.Fatalf("AddFeature: %v", err)
	}
	err := startWithTimeout(inst, 50*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("startWithTimeout err = %v, want timeout", err)
	}
	if got := f.closeCalls.Load(); got != 0 {
		t.Fatalf("Close ran while Start was still blocked: %d calls (F-N-18-04)", got)
	}
	close(f.block)
	deadline := time.Now().Add(3 * time.Second)
	for f.closeCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := f.closeCalls.Load(); got != 1 {
		t.Fatalf("closeCalls after Start returned = %d, want exactly 1", got)
	}
	if f.closedEarly.Load() {
		t.Fatal("Close ran before Start returned (F-N-18-04)")
	}
}

// F-N-18-05: geodata preparation failure must surface as an error
// (Start fails), not a Warn that lets the node serve misrouted.
func TestEnsureGeoDataFailureIsReturned(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	x := New(config.KernelConfig{Type: "xray", GeoDataDir: filepath.Join(blocker, "geo")})
	nc := &model.NodeSpec{Routes: []model.RouteRule{{Match: []string{"geoip:private"}}}}
	if err := x.ensureGeoData(nc); err == nil {
		t.Fatal("ensureGeoData with uncreatable dir = nil, want error (F-N-18-05)")
	}
	// No geo routes → no-op regardless of the directory.
	if err := x.ensureGeoData(&model.NodeSpec{}); err != nil {
		t.Fatalf("ensureGeoData without geo routes = %v, want nil", err)
	}
}

// F-N-18-05 (success leg): with the data file already present, no
// download is attempted and the asset env is pointed at the dir.
func TestEnsureGeoDataSuccessSetsAssetEnv(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), []byte("dat"), 0o644); err != nil {
		t.Fatal(err)
	}
	old, had := os.LookupEnv("XRAY_LOCATION_ASSET")
	defer func() {
		if had {
			os.Setenv("XRAY_LOCATION_ASSET", old)
		} else {
			os.Unsetenv("XRAY_LOCATION_ASSET")
		}
	}()
	x := New(config.KernelConfig{Type: "xray", GeoDataDir: dir})
	nc := &model.NodeSpec{Routes: []model.RouteRule{{Match: []string{"geoip:private"}}}}
	if err := x.ensureGeoData(nc); err != nil {
		t.Fatalf("ensureGeoData = %v, want nil", err)
	}
	if got := os.Getenv("XRAY_LOCATION_ASSET"); got != dir {
		t.Fatalf("XRAY_LOCATION_ASSET = %q, want %q", got, dir)
	}
}

// F-N-18-08: cipher "none"/"plain" must be refused — it would create
// a shadowsocks account with no encryption at all.
func TestParseCipherTypeRefusesPlaintext(t *testing.T) {
	for _, c := range []string{"none", "plain"} {
		if _, err := parseCipherType(c); err == nil {
			t.Fatalf("parseCipherType(%q) = nil error, want refusal (F-N-18-08)", c)
		}
		nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: c}
		if _, err := toMemoryUser("shadowsocks", nc, model.UserSpec{ID: 1, UUID: "pw"}); err == nil {
			t.Fatalf("toMemoryUser with cipher %q = nil error, want refusal", c)
		}
	}
	ct, err := parseCipherType("aes-256-gcm")
	if err != nil || ct != shadowsocks.CipherType_AES_256_GCM {
		t.Fatalf("parseCipherType(aes-256-gcm) = %v, %v; want AES_256_GCM, nil", ct, err)
	}
	if _, err := toMemoryUser("shadowsocks", &model.NodeSpec{Protocol: "shadowsocks", Cipher: "aes-256-gcm"}, model.UserSpec{ID: 1, UUID: "pw"}); err != nil {
		t.Fatalf("toMemoryUser with aes-256-gcm = %v, want nil", err)
	}
}

// recordingBandwidthManager wraps the patched core's bandwidth
// manager and records contract violations by the node: nil limiters
// handed to SetUserLimiter (F-N-18-11) and Reset calls (F-N-18-10).
type recordingBandwidthManager struct {
	*featurebandwidth.Instance
	nilLimiterCalls atomic.Int32
	resetCalls      atomic.Int32
}

func (m *recordingBandwidthManager) Type() interface{} { return featurebandwidth.ManagerType() }

func (m *recordingBandwidthManager) SetUserLimiter(email string, lim *rate.Limiter) {
	if lim == nil {
		m.nilLimiterCalls.Add(1)
		return
	}
	m.Instance.SetUserLimiter(email, lim)
}

func (m *recordingBandwidthManager) Reset() {
	m.resetCalls.Add(1)
	m.Instance.Reset()
}

func newBandwidthXray(t *testing.T) (*Xray, *recordingBandwidthManager) {
	t.Helper()
	inst := new(xrayCore.Instance)
	bm := &recordingBandwidthManager{Instance: featurebandwidth.New()}
	if err := inst.AddFeature(bm); err != nil {
		t.Fatalf("AddFeature(bandwidth): %v", err)
	}
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = inst
	return x, bm
}

// F-N-18-11: a nil limiter from the speed-limit callback (the
// tracker's "no limit" signal) must never reach the manager.
func TestUpdateBandwidthLimitsNeverHandsNilLimiterToManager(t *testing.T) {
	x, bm := newBandwidthXray(t)
	x.speedLimitFunc = func(string) *rate.Limiter { return nil }
	x.updateBandwidthLimits([]model.UserSpec{{ID: 1, UUID: "uuid-1"}})
	if got := bm.nilLimiterCalls.Load(); got != 0 {
		t.Fatalf("manager received %d nil limiters (F-N-18-11)", got)
	}
	if lim := bm.GetUserLimiter(userEmail(1)); lim != nil {
		t.Fatalf("limiter = %v, want none for an unlimited user", lim)
	}
}

// F-N-18-10: updates must not Reset the manager (the all-unlimited
// window) — a bps user's existing limiter object is mutated in
// place, keeping its identity across updates.
func TestUpdateBandwidthLimitsUpdatesInPlaceWithoutReset(t *testing.T) {
	x, bm := newBandwidthXray(t)
	x.updateBandwidthLimits([]model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimitBps: 100000}})
	first := bm.GetUserLimiter(userEmail(1))
	if first == nil {
		t.Fatal("no limiter after first update")
	}
	x.updateBandwidthLimits([]model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimitBps: 200000}})
	second := bm.GetUserLimiter(userEmail(1))
	if second == nil {
		t.Fatal("no limiter after second update")
	}
	if second != first {
		t.Fatal("limiter object was replaced across a limit-only update (F-N-18-10)")
	}
	if got := second.Limit(); got != rate.Limit(200000) {
		t.Fatalf("limiter limit = %v, want 200000 after in-place update", got)
	}
	if got := bm.resetCalls.Load(); got != 0 {
		t.Fatalf("manager Reset called %d times during updates (F-N-18-10)", got)
	}
}

// F-N-18-10 (guard): after Stop, a bandwidth update is a no-op —
// the lifecycle lock makes it observe the retired (nil) instance.
func TestUpdateBandwidthLimitsAfterStopIsNoop(t *testing.T) {
	x, bm := newBandwidthXray(t)
	x.Stop()
	x.updateBandwidthLimits([]model.UserSpec{{ID: 1, UUID: "uuid-1", SpeedLimitBps: 100000}})
	if lim := bm.GetUserLimiter(userEmail(1)); lim != nil {
		t.Fatalf("limiter = %v after Stop, want none", lim)
	}
}
