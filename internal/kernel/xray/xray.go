package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	xrayProxy "github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"golang.org/x/time/rate"

	_ "github.com/xtls/xray-core/main/distro/all"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/kernel/geodata"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

const (
	// drainTimeout is how long Stop waits for in-flight connections to finish
	// before hard-killing the instance. Skipped during hot-reload for speed.
	drainTimeout = 5 * time.Second
	// startTimeout caps how long instance.Start() may block.
	startTimeout = 30 * time.Second
)

// Xray implements kernel.Kernel by embedding xray-core as a Go library.
//
// Lifecycle:  Start  →  running  →  Stop / Reload
//
// Lock discipline:
//   - mu is held only for brief field swaps (microseconds).
//   - instance.Start() and instance.Close() run OUTSIDE the lock.
//   - running (atomic) gates fast-path checks in IsRunning / GetConnections.
type Xray struct {
	cfg config.KernelConfig

	// Serialize instance installs against Stop joining retiring instances.
	lifecycleMu sync.Mutex

	// mu protects instance, limitDispatcher, users, protocol, inboundTag,
	// lastKernelHash, and cumTraffic. Never held during slow I/O.
	mu              sync.Mutex
	instance        *xrayCore.Instance
	limitDispatcher *LimitDispatcher
	users           []model.UserSpec
	nodeConfig      *model.NodeSpec
	tls             kernel.TLSCert
	protocol        string
	inboundTag      string
	lastKernelHash  string
	cumTraffic      map[int][2]int64
	retiring        sync.WaitGroup
	stopRetiring    chan struct{}
	speedLimitFunc  func(string) *rate.Limiter
	// stableSpeedLimitFunc, when set, is preferred over
	// speedLimitFunc: it returns persistent per-user handles whose
	// limit mirrors the current spec, which is what the
	// dispatcher's capture-at-dispatch writer needs in order to
	// observe governance transitions on existing connections.
	stableSpeedLimitFunc func(string) *rate.Limiter

	// running is set after a successful Start and cleared before shutdown.
	// Atomic so IsRunning / GetConnections never block.
	running atomic.Bool
}

func New(cfg config.KernelConfig) *Xray {
	return &Xray{
		cfg:        cfg,
		cumTraffic: make(map[int][2]int64),
	}
}

func (x *Xray) Name() string { return "xray" }

func (x *Xray) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  true,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       false,
	}
}

func (x *Xray) Protocols() []string {
	// Must mirror the inbound builders in config.go (buildInbound):
	// hysteria (v2) is served through the full-config path, and
	// socks/http inbounds are built there as well. Delta user updates
	// for protocols without a UserManager fall back to a restart.
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "socks", "http",
	}
}

// ─── Lifecycle ──────────────────────────────────────────────────────────────

// Start builds a new xray-core instance and atomically replaces the old
// one. The method is organised in five non-overlapping phases so that the
// kernel mutex is never held during slow operations (Start / Close).
// Crucially, the old instance stays alive until the new one is confirmed
// running — if StartNew fails, the old instance is untouched.
//
//	Phase 1 – Build:      generate protobuf config  (no lock, pure computation)
//	Phase 2 – Create:     xrayCore.New + capture LD (brief global lock)
//	Phase 3 – StartNew:   instance.Start            (no lock, potentially slow)
//	Phase 4 – Swap:       store new, extract old     (brief kernel lock)
//	Phase 5 – RecycleOld: close old in background    (non-blocking)
func (x *Xray) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	// ── Phase 1: Build config (no shared state) ─────────────────────────
	if err := x.ensureGeoData(nodeConfig); err != nil {
		return err
	}

	data, err := marshalConfig(x.cfg, nodeConfig, users, tls)
	if err != nil {
		return err
	}

	pbConfig, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parse xray config: %w", err)
	}

	// ── Phase 2: Create instance (global lock for LD capture) ───────────
	xrayCreationMu.Lock()
	inst, err := xrayCore.New(pbConfig)
	ld := globalLimitDispatcher.Load()
	xrayCreationMu.Unlock()
	if err != nil {
		return fmt.Errorf("create xray: %w", err)
	}
	// F-N-18-01: without the LimitDispatcher, device limits and
	// connection state would silently never be enforced for this
	// instance's whole lifetime. Fail the start instead of serving
	// ungoverned.
	if err := checkLimitDispatcher(ld); err != nil {
		inst.Close()
		return err
	}

	// ── Phase 3: Start new (no lock, potentially slow) ──────────────────
	// startWithTimeout owns inst.Close() on every failure path
	// (F-N-18-04); the caller must not close again.
	if err := startWithTimeout(inst, startTimeout); err != nil {
		return err
	}

	// ── Phase 4: Swap old → new (brief kernel lock) ─────────────────────
	x.mu.Lock()
	old := x.instance
	oldLD := x.limitDispatcher
	oldUsers := x.users
	x.instance = inst
	x.limitDispatcher = ld
	x.users = users
	x.nodeConfig = nodeConfig
	x.tls = tls
	x.protocol = nodeConfig.Protocol
	x.inboundTag = nodeConfig.Protocol + "-in"
	if x.stopRetiring == nil {
		x.stopRetiring = make(chan struct{})
	}
	x.lastKernelHash = kernel.ComputeHash(nodeConfig, users)
	x.running.Store(true)
	if old != nil {
		stopping := x.stopRetiring
		x.retiring.Go(func() {
			x.retireInstance(old, oldLD, oldUsers, 5*time.Minute, stopping)
		})
	}
	x.mu.Unlock()

	x.updateDispatcherLimits(users)
	x.updateBandwidthLimitsLocked(users)

	nlog.Core().Info("xray started",
		"users", len(users),
		"protocol", nodeConfig.Protocol,
	)
	return nil
}

// Reload updates dispatcher limits and handles configuration changes.
// Since Xray does not support granular inbound reconstruction without an
// instance restart for most transport/TLS settings, it triggers a full restart
// if any kernel-affecting fields (hash mismatch) have changed.
func (x *Xray) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	// F-N-18-02: decide FIRST whether a restart is needed, and only
	// advance dispatcher/bandwidth governance after that decision is
	// known to succeed. The previous order pushed the new user set
	// into the limiters before the hash check and before Start, so a
	// failed restart left the old kernel serving old credentials
	// while limits and device mappings already described the new
	// set — a removed user could escape governance entirely.
	newHash := kernel.ComputeHash(nodeConfig, users)

	x.mu.Lock()
	same := x.lastKernelHash == newHash && tlsEqual(x.tls, tls)
	if same {
		x.users = users
		x.mu.Unlock()
		// Configuration unchanged: applying the (possibly updated)
		// limits to the still-running kernel is the whole update.
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		nlog.Core().Debug("xray: limits updated, kernel configuration unchanged")
		return nil
	}
	x.mu.Unlock()

	nlog.Core().Info("xray: configuration changed, performing full restart")
	// Start swaps instance, snapshot and limits atomically on
	// success; on failure nothing has been advanced.
	return x.Start(nodeConfig, users, tls)
}

// Stop gracefully shuts down the kernel, draining active connections first.
func (x *Xray) Stop() {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.running.Store(false)

	x.mu.Lock()
	inst, ld, users := x.instance, x.limitDispatcher, x.users
	x.instance = nil
	x.limitDispatcher = nil
	// F-N-18-03: forget the kernel hash so a later Reload with the
	// same configuration performs a full restart instead of taking
	// the "unchanged" fast path against a stopped kernel.
	x.lastKernelHash = ""
	if x.stopRetiring != nil {
		close(x.stopRetiring)
		x.stopRetiring = nil
	}
	x.mu.Unlock()

	if inst != nil {
		x.retireInstance(inst, ld, users, drainTimeout, nil)
	}
	x.retiring.Wait()
}

func (x *Xray) IsRunning() bool { return x.running.Load() }

func tlsEqual(a, b kernel.TLSCert) bool {
	return bytes.Equal(a.CertPEM, b.CertPEM) && bytes.Equal(a.KeyPEM, b.KeyPEM)
}

// ─── Observability ──────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic from xray's built-in
// stats pipeline and connection state from the admission dispatcher when
// available. The dispatcher intentionally no longer wraps transport links,
// so traffic accounting must come from xray-core itself.
func (x *Xray) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	x.mu.Lock()
	ld := x.limitDispatcher
	if x.instance != nil {
		x.collectStats(statsManager(x.instance), x.users)
	}
	traffic = make(map[int][2]int64, len(x.cumTraffic))
	for uid, count := range x.cumTraffic {
		traffic[uid] = count
	}
	x.mu.Unlock()

	if ld != nil {
		aliveIPs, connCount = ld.GetConnectionState()
	}
	return traffic, aliveIPs, connCount, nil
}

// errForceCloseUnsupported is returned by the force-close methods:
// this kernel cannot terminate individual live connections, and a
// caller that does not check Capabilities (ForceCloseConnection /
// ForceCloseUser are false) must see a failure instead of a false
// success. User removal goes through RemoveUsers.
var errForceCloseUnsupported = errors.New("xray: force-closing connections is not supported by this kernel")

func (x *Xray) CloseConnection(_ context.Context, _ string) error {
	return errForceCloseUnsupported
}

func (x *Xray) CloseUserConnections(_ context.Context, _ string) error {
	return errForceCloseUnsupported
}

// SetSpeedLimitFunc wires the kernel bandwidth feature to the shared
// per-user limiter callback used by the service layer. Unlike the old no-op
// behavior, xray now consumes this callback to support dynamic speed updates.
func (x *Xray) SetSpeedLimitFunc(fn func(string) *rate.Limiter) {
	x.mu.Lock()
	x.speedLimitFunc = fn
	x.mu.Unlock()
	x.updateBandwidthLimits(nil)
}

// SetStableSpeedLimitFunc wires the stable-handle variant of the
// speed limit callback (SpeedTracker.StableLimiter). Optional
// kernel capability: the service layer sets it when the kernel
// exposes it.
func (x *Xray) SetStableSpeedLimitFunc(fn func(string) *rate.Limiter) {
	x.mu.Lock()
	x.stableSpeedLimitFunc = fn
	x.mu.Unlock()
	x.updateBandwidthLimits(nil)
}

// The three device-limit hooks below cannot take effect on this
// kernel: device limits are gate-kept by LimitDispatcher from the
// user specs themselves (updateDispatcherLimits), and this kernel
// keeps no cross-node global device table. They were previously
// silent no-ops, so the service layer believed panel device state
// had been applied when it had not; each now logs once per process.
var (
	deviceLimitFuncIgnoredOnce    sync.Once
	globalDevicesIgnoredOnce      sync.Once
	clearGlobalDevicesIgnoredOnce sync.Once
)

// SetDeviceLimitFunc is a no-op for xray — device limits are already
// gate-kept by LimitDispatcher.checkDeviceLimit at Dispatch time.
func (x *Xray) SetDeviceLimitFunc(_ func(string) (int, bool)) {
	deviceLimitFuncIgnoredOnce.Do(func() {
		nlog.Core().Warn("xray: SetDeviceLimitFunc ignored; device limits are gate-kept internally from user specs")
	})
}

// UpdateGlobalDevices is a no-op for xray — it keeps no global
// (cross-node) device table, so panel device syncs do not apply.
func (x *Xray) UpdateGlobalDevices(_ map[int][]string) {
	globalDevicesIgnoredOnce.Do(func() {
		nlog.Core().Warn("xray: UpdateGlobalDevices ignored; this kernel keeps no global device table, cross-node device sync is not applied")
	})
}

// ClearGlobalDevices is a no-op for xray (no global device table).
func (x *Xray) ClearGlobalDevices() {
	clearGlobalDevicesIgnoredOnce.Do(func() {
		nlog.Core().Warn("xray: ClearGlobalDevices ignored; this kernel keeps no global device table")
	})
}

// ─── User management (non-disruptive where possible) ────────────────────────

// AddUsers adds new users to the running kernel via xray's UserManager API.
// For protocols that support UserManager (vmess, vless, trojan, shadowsocks),
// this is truly hitless — no restart, no connection disruption.
// For unsupported protocols (socks, http), falls back to full restart.
//
// Delta "add" events also carry property updates (speed/device limits) for
// existing users, so this method always merges properties and refreshes the
// dispatcher limits — even when no brand-new users need to be added.
func (x *Xray) AddUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}

	// Merge: overwrite existing users' properties, collect truly new ones.
	userMap := make(map[int]model.UserSpec, len(x.users))
	for _, u := range x.users {
		userMap[u.ID] = u
	}
	var toAdd []model.UserSpec
	var rotated []model.UserSpec
	for _, u := range users {
		if old, exists := userMap[u.ID]; !exists {
			toAdd = append(toAdd, u)
		} else if old.UUID != u.UUID {
			// A credential rotation must revoke the old
			// identity before adding the new one — both share the
			// same ID-derived email, so a bare AddUser collides.
			rotated = append(rotated, u)
		}
		userMap[u.ID] = u // always overwrite properties
	}
	merged := make([]model.UserSpec, 0, len(userMap))
	for _, u := range userMap {
		merged = append(merged, u)
	}

	if len(toAdd) == 0 && len(rotated) == 0 {
		// No new kernel users, but properties (limits) may have changed.
		x.users = merged
		x.mu.Unlock()
		x.updateDispatcherLimits(merged)
		x.updateBandwidthLimits(merged)
		return 0, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: AddUsers fallback to restart", "reason", err)
		if err := x.Start(nc, merged, t); err != nil {
			return 0, err
		}
		return len(toAdd) + len(rotated), nil
	}

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	return x.applyAddUsersUM(um, proto, nc, toAdd, rotated, merged)
}

// applyAddUsersUM drives the running kernel to the merged user set
// for an incremental add: rotated users' old identities are revoked
// first (same ID-derived email), then new and rotated users are
// added through the same all-or-nothing seam as UpdateUsers.
//
// The previous implementation warned and
// continued on revoke/build/add failures, then advanced the snapshot
// anyway — the old credential could keep authenticating while
// bookkeeping claimed the new set. Here any failure is returned and
// x.users is NOT advanced; the caller falls back to a full rebuild,
// which converges kernel and snapshot together.
func (x *Xray) applyAddUsersUM(um xrayProxy.UserManager, proto string, nc *model.NodeSpec, toAdd, rotated, merged []model.UserSpec) (int, error) {
	all := make([]model.UserSpec, 0, len(toAdd)+len(rotated))
	all = append(all, toAdd...)
	all = append(all, rotated...)
	if err := applyUserSyncUM(context.Background(), um, proto, nc, all, rotated); err != nil {
		return 0, fmt.Errorf("xray: add users incomplete: %w", err)
	}

	// Update bookkeeping with full merged list (new users + updated properties).
	x.mu.Lock()
	x.users = merged
	x.mu.Unlock()
	x.updateDispatcherLimits(merged)
	x.updateBandwidthLimits(merged)

	nlog.Core().Info("xray: users added via UserManager", "added", len(all), "total", len(merged))
	return len(all), nil
}

// RemoveUsers removes users from the running kernel via xray's UserManager API.
// Truly hitless for supported protocols — remaining connections unaffected.
func (x *Xray) RemoveUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}
	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	removed := 0
	for _, u := range x.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		x.mu.Unlock()
		return 0, nil
	}

	if len(kept) == 0 {
		x.mu.Unlock()
		x.Stop()
		return removed, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: RemoveUsers fallback to restart", "reason", err)
		if err := x.Start(nc, kept, t); err != nil {
			return 0, err
		}
		return removed, nil
	}
	x.mu.Unlock()

	return x.applyRemoveUsersUM(um, users, kept)
}

// applyRemoveUsersUM drives the running kernel to remove users through
// the UserManager seam.
//
// FIX-N4 (F-N-15-5): the previous implementation logged a failed
// RemoveUser at Debug, continued, then unconditionally advanced the
// snapshot to kept and returned nil — a user whose credential was
// still live in the kernel disappeared from bookkeeping. Here any
// removal failure is collected and returned as an error, and the
// snapshot (x.users) plus dispatcher/bandwidth limits are NOT
// advanced: the failed user stays in the effective (snapshot) set so
// bookkeeping keeps matching the credential that may still
// authenticate, and the caller can fall back to a full rebuild, which
// converges kernel and snapshot together (same口径 as UpdateUsers /
// applyAddUsersUM).
func (x *Xray) applyRemoveUsersUM(um xrayProxy.UserManager, users, kept []model.UserSpec) (int, error) {
	ctx := context.Background()
	actualRemoved := 0
	var opErrs []error
	for _, u := range users {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Warn("xray: RemoveUser failed in RemoveUsers", "user", u.ID, "error", err)
			opErrs = append(opErrs, fmt.Errorf("remove user %d: %w", u.ID, err))
			continue
		}
		actualRemoved++
	}
	if len(opErrs) > 0 {
		return 0, fmt.Errorf("xray: remove users incomplete: %w", errors.Join(opErrs...))
	}

	x.mu.Lock()
	x.users = kept
	x.mu.Unlock()
	x.updateDispatcherLimits(kept)
	x.updateBandwidthLimits(kept)

	nlog.Core().Info("xray: users removed via UserManager", "removed", actualRemoved, "total", len(kept))
	return actualRemoved, nil
}

// UpdateUsers replaces the entire user set. If only speed/device limits
// changed, updates the dispatcher without restarting. Otherwise uses
// UserManager for hitless add/remove where supported.
func (x *Xray) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, 0, fmt.Errorf("not running")
	}
	toAdd, toRemove := kernel.UserDiff(x.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits changed — update dispatcher without restart.
		x.users = users
		x.mu.Unlock()
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		nlog.Core().Info("xray: limits updated, kernel unchanged")
		return 0, 0, nil
	}

	um, umErr := x.getUserManager()
	if umErr != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: UpdateUsers fallback to restart", "reason", umErr)
		if err = x.Start(nc, users, t); err != nil {
			return 0, 0, err
		}
		return
	}

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	if err := applyUserSyncUM(context.Background(), um, proto, nc, toAdd, toRemove); err != nil {
		// Do NOT advance the in-memory snapshot when the
		// running kernel's credential set was not actually driven to
		// the target state — the snapshot would claim the new set
		// while the old credentials keep authenticating. Returning an
		// error makes the caller fall back to a full kernel restart
		// with the new set, which converges both.
		return 0, 0, fmt.Errorf("xray: user sync incomplete: %w", err)
	}

	x.mu.Lock()
	x.users = users
	x.mu.Unlock()
	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	nlog.Core().Info("xray: users updated via UserManager", "added", added, "removed", removed, "total", len(users))
	return
}

var _ kernel.Kernel = (*Xray)(nil)

// applyUserSyncUM drives a UserManager to the target credential set:
// removals first, then additions (order matters for UUID changes on
// the same ID — UserDiff lists a rotated user in both sets, and the
// old credential, filed under the same ID-derived email, must be gone
// before the new one can be added. Any failure is returned
// so the caller can refuse to advance its snapshot and fall back to a
// full restart instead of silently keeping stale credentials valid.
func applyUserSyncUM(ctx context.Context, um xrayProxy.UserManager, proto string, nc *model.NodeSpec, toAdd, toRemove []model.UserSpec) error {
	var opErrs []error
	for _, u := range toRemove {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Warn("xray: RemoveUser failed in UpdateUsers", "user", u.ID, "error", err)
			opErrs = append(opErrs, fmt.Errorf("remove user %d: %w", u.ID, err))
		}
	}
	for _, u := range toAdd {
		mu, err := toMemoryUser(proto, nc, u)
		if err != nil {
			nlog.Core().Warn("xray: skip user in UpdateUsers", "user", u.ID, "error", err)
			opErrs = append(opErrs, fmt.Errorf("build user %d: %w", u.ID, err))
			continue
		}
		if err := um.AddUser(ctx, mu); err != nil {
			nlog.Core().Warn("xray: AddUser failed in UpdateUsers", "user", u.ID, "error", err)
			opErrs = append(opErrs, fmt.Errorf("add user %d: %w", u.ID, err))
		}
	}
	if len(opErrs) > 0 {
		return errors.Join(opErrs...)
	}
	return nil
}

// ─── Internal helpers ───────────────────────────────────────────────────────

// getUserManager extracts the UserManager from the running xray instance's
// inbound handler. Must be called with x.mu held.
// Returns error for protocols that don't support UserManager (socks, http).
func (x *Xray) getUserManager() (xrayProxy.UserManager, error) {
	if x.instance == nil {
		return nil, fmt.Errorf("instance is nil")
	}

	im := x.instance.GetFeature(inbound.ManagerType())
	if im == nil {
		return nil, fmt.Errorf("inbound manager not available")
	}
	inboundMgr, ok := im.(inbound.Manager)
	if !ok {
		return nil, fmt.Errorf("inbound manager type assertion failed")
	}

	handler, err := inboundMgr.GetHandler(context.Background(), x.inboundTag)
	if err != nil {
		return nil, fmt.Errorf("get handler %q: %w", x.inboundTag, err)
	}

	gi, ok := handler.(xrayProxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler does not implement GetInbound")
	}

	um, ok := gi.GetInbound().(xrayProxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not support UserManager", x.protocol)
	}

	return um, nil
}

// toMemoryUser converts a model.UserSpec into an xray protocol.MemoryUser for the
// given protocol. Each protocol needs a different Account type.
func toMemoryUser(proto string, nc *model.NodeSpec, u model.UserSpec) (*protocol.MemoryUser, error) {
	email := userEmail(u.ID)
	mu := &protocol.MemoryUser{Email: email, Level: 0}

	switch proto {
	case "vmess":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vmess UUID: %w", err)
		}
		mu.Account = &vmess.MemoryAccount{
			ID:       protocol.NewID(id),
			Security: protocol.SecurityType_AUTO,
		}

	case "vless":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vless UUID: %w", err)
		}
		account := &vless.MemoryAccount{
			ID:         protocol.NewID(id),
			Encryption: "none",
		}
		if nc.Flow != "" {
			account.Flow = nc.Flow
		}
		mu.Account = account

	case "trojan":
		mu.Account = &trojan.MemoryAccount{
			Password: u.UUID,
			Key:      trojanHexSha224(u.UUID),
		}

	case "shadowsocks":
		if strings.HasPrefix(nc.Cipher, "2022-blake3-") {
			// 2022-blake3 multi-user mode
			mu.Account = &ss2022.MemoryAccount{Key: u.UUID}
		} else {
			// Traditional SS — build via getCipher path
			ct, err := parseCipherType(nc.Cipher)
			if err != nil {
				return nil, err
			}
			cipherObj, err := (&shadowsocks.Account{CipherType: ct, Password: u.UUID}).AsAccount()
			if err != nil {
				return nil, fmt.Errorf("build ss account: %w", err)
			}
			mu.Account = cipherObj
		}

	default:
		return nil, fmt.Errorf("protocol %q does not support MemoryUser", proto)
	}

	return mu, nil
}

// parseCipherType maps a cipher name string to the xray CipherType
// enum. "none"/"plain" are refused (F-N-18-08, R2-P2-027): they would
// create a shadowsocks account with no encryption at all. Any other
// unknown cipher is likewise a panel configuration error and is
// reported as such (F-N-18-09, R2-P3-029): silently falling back to a
// default cipher would mask the misconfiguration and serve different
// encryption than the panel configured.
func parseCipherType(cipher string) (shadowsocks.CipherType, error) {
	switch cipher {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM, nil
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305, nil
	case "xchacha20-ietf-poly1305", "xchacha20-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305, nil
	case "none", "plain":
		return shadowsocks.CipherType_NONE, fmt.Errorf("shadowsocks cipher %q refused: no encryption", cipher)
	default:
		return shadowsocks.CipherType_UNKNOWN, fmt.Errorf("xray: unknown shadowsocks cipher %q", cipher)
	}
}

// trojanHexSha224 computes the SHA-224 hex key used by trojan protocol.
func trojanHexSha224(password string) []byte {
	// Replicates the exact logic from xray-core/proxy/trojan/config.go hexSha224
	h := sha256.New224()
	h.Write([]byte(password))
	buf := make([]byte, 56)
	hexEncode(buf, h.Sum(nil))
	return buf
}

// hexEncode is a minimal hex encoder (avoids importing encoding/hex).
func hexEncode(dst, src []byte) {
	const hextable = "0123456789abcdef"
	for i, v := range src {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
}

// geoEnvMu serialises geodata preparation across Xray instances in
// this process: XRAY_LOCATION_ASSET is process-global state, so one
// instance's Ensure + Setenv pair must not interleave with another
// instance's pair pointing at a different asset directory
// (F-N-18-05).
var geoEnvMu sync.Mutex

// ensureGeoData downloads geo databases when routes reference geoip/geosite.
//
// F-N-18-05: a preparation failure is returned, not warned away —
// Start must fail rather than serve with geo rules silently
// unresolvable. The Setenv error is likewise propagated instead of
// ignored.
func (x *Xray) ensureGeoData(nc *model.NodeSpec) error {
	needIP, needSite := kernel.NeedsGeoIP(nc.Routes), kernel.NeedsGeoSite(nc.Routes)
	if !needIP && !needSite {
		return nil
	}
	geoEnvMu.Lock()
	defer geoEnvMu.Unlock()
	dir := x.cfg.GeoDataDir
	if err := geodata.Ensure(dir, needIP, needSite, "xray"); err != nil {
		return fmt.Errorf("xray: geo database unavailable: %w", err)
	}
	if err := os.Setenv("XRAY_LOCATION_ASSET", dir); err != nil {
		return fmt.Errorf("xray: set XRAY_LOCATION_ASSET: %w", err)
	}
	return nil
}

// checkLimitDispatcher fails when the dispatcher factory did not
// install a LimitDispatcher for a freshly created instance
// (F-N-18-01): with a nil dispatcher, device limits and connection
// state would silently never be enforced.
func checkLimitDispatcher(ld *LimitDispatcher) error {
	if ld == nil {
		return fmt.Errorf("xray: limit dispatcher unavailable: device limits and connection state would not be enforced")
	}
	return nil
}

// marshalConfig builds the xray JSON config and returns the raw bytes.
func marshalConfig(cfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) ([]byte, error) {
	cfgMap := buildConfig(cfg, nc, users, tls)
	data, err := json.MarshalIndent(cfgMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	nlog.Core().Debug("xray config generated", "len", len(data))
	return data, nil
}

// startWithTimeout runs instance.Start() with a bounded deadline and
// owns the instance's Close on every failure path (F-N-18-04):
//
//   - Start error: the Start goroutine has finished, so the Close
//     here cannot race it.
//   - Timeout: the Start goroutine may still be running. Close is
//     deferred to a cleanup goroutine that waits for Start to return
//     first — Close never runs concurrently with Start, no goroutine
//     is left unaccounted for, and the instance is closed exactly
//     once. Callers must NOT Close again when startWithTimeout
//     returns an error.
func startWithTimeout(inst *xrayCore.Instance, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- inst.Start() }()

	select {
	case err := <-done:
		if err != nil {
			inst.Close()
			return fmt.Errorf("start xray: %w", err)
		}
		return nil
	case <-time.After(timeout):
		go func() {
			<-done
			inst.Close()
		}()
		return fmt.Errorf("start xray: timeout after %v", timeout)
	}
}

// retireInstance drains one instance and adds only its unread counter deltas.
func (x *Xray) retireInstance(inst *xrayCore.Instance, ld *LimitDispatcher, users []model.UserSpec, timeout time.Duration, stopping <-chan struct{}) {
	mgr := statsManager(inst)
	if ld != nil {
		drainConns(ld, timeout, stopping)
	}
	inst.Close()
	if ld != nil {
		ld.ResetConns()
	}
	x.mu.Lock()
	x.collectStats(mgr, users)
	x.mu.Unlock()
}

func drainConns(ld *LimitDispatcher, timeout time.Duration, stopping <-chan struct{}) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for ld.connCount.Load() != 0 {
		select {
		case <-stopping:
			return
		case <-deadline.C:
			return
		case <-tick.C:
		}
	}
}

func statsManager(inst *xrayCore.Instance) stats.Manager {
	mgr, _ := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	return mgr
}

// collectStats consumes deltas from a single instance's own counters.
// Caller holds x.mu.
func (x *Xray) collectStats(mgr stats.Manager, users []model.UserSpec) {
	if mgr == nil {
		return
	}
	for _, u := range users {
		email := userEmail(u.ID)
		var up, down int64
		if c := mgr.GetCounter(fmt.Sprintf("user>>>%s>>>traffic>>>uplink", email)); c != nil {
			up = c.Set(0)
		}
		if c := mgr.GetCounter(fmt.Sprintf("user>>>%s>>>traffic>>>downlink", email)); c != nil {
			down = c.Set(0)
		}
		if up > 0 || down > 0 {
			cum := x.cumTraffic[u.ID]
			x.cumTraffic[u.ID] = [2]int64{cum[0] + up, cum[1] + down}
		}
	}
}

// updateBandwidthLimits configures the kernel bandwidth feature
// with per-user speed limits in bytes per second.
//
// F-N-18-10: the update is serialised against Start/Stop via
// lifecycleMu, so it can never run against an instance that Stop is
// concurrently retiring, and entries are updated in place — the
// previous implementation called bm.Reset() first, which cleared
// every user's limiter and left an all-unlimited window until the
// per-user loop finished re-adding them. Within one instance's
// lifetime the governed user set only grows or keeps its members
// (a removal changes the kernel hash and forces a fresh instance),
// so in-place updates converge the manager to the same state.
func (x *Xray) updateBandwidthLimits(users []model.UserSpec) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.updateBandwidthLimitsLocked(users)
}

// updateBandwidthLimitsLocked is updateBandwidthLimits for callers
// that already hold lifecycleMu (Start).
func (x *Xray) updateBandwidthLimitsLocked(users []model.UserSpec) {
	x.mu.Lock()
	inst := x.instance
	fn := x.speedLimitFunc
	stableFn := x.stableSpeedLimitFunc
	currentUsers := x.users
	x.mu.Unlock()
	if inst == nil {
		return
	}
	feat := inst.GetFeature(featurebandwidth.ManagerType())
	if feat == nil {
		return
	}
	bm, ok := feat.(featurebandwidth.Manager)
	if !ok {
		return
	}
	if users == nil {
		users = currentUsers
	}
	for _, u := range users {
		email := userEmail(u.ID)
		if stableFn != nil {
			// Stable handles are never deleted by the manager
			// (rate.Inf while unlimited), so a writer wrapped at
			// dispatch time keeps following governance
			// transitions.
			if h := stableFn(u.UUID); h != nil {
				bm.SetUserLimiter(email, h)
				continue
			}
			// F-N-18-11: a nil handle means "no limit" — express
			// it via the bps rule below instead of handing a nil
			// limiter to the bandwidth manager.
		} else if fn != nil {
			if lim := fn(u.UUID); lim != nil {
				bm.SetUserLimiter(email, lim)
				continue
			}
			// F-N-18-11: the callback returned nil (SpeedTracker
			// .GetLimiter returns nil when no limit applies).
			// Fall through to the bps rule, which removes the
			// entry for unlimited users, instead of storing a
			// nil limiter the manager might dereference.
		}
		bm.SetUserLimit(email, u.EffectiveSpeedBps())
	}
}

// updateDispatcherLimits configures the LimitDispatcher with per-user
// device-limit admission metadata only. Speed limits are enforced by the
// kernel bandwidth feature.
func (x *Xray) updateDispatcherLimits(users []model.UserSpec) {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld == nil {
		return
	}

	emailToUID := make(map[string]int, len(users)*2)
	deviceLimits := make(map[string]int)

	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		emailToUID[u.UUID] = u.ID
		if u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
			deviceLimits[u.UUID] = u.DeviceLimit
		}
	}

	ld.UpdateLimits(emailToUID, deviceLimits)
}

// xrayCreationMu serialises xrayCore.New() + globalLimitDispatcher capture
// so that concurrent Xray instances in multi-node mode each capture their
// own LimitDispatcher.
var xrayCreationMu sync.Mutex
