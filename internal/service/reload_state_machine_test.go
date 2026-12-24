package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/controlplane"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// reloadReceipt is one recorded Reload invocation: exactly what the kernel
// was handed, deep-copied so later mutation of the caller's values cannot
// rewrite the receipt.
type reloadReceipt struct {
	candidate *model.NodeSpec
	users     []model.UserSpec
	tls       kernel.TLSCert
}

type stateMachineKernel struct {
	*fakeKernel
	// mu guards reloads/reject/failErr/receipts (F-N-27-09, extended
	// by the train merge to the R2-P3-036 receipts): Reload can run
	// on the async pull goroutine while the test goroutine asserts,
	// and the previous fixture's -race safety rested on the current
	// tests happening to be serial, unlike schedRecordingKernel
	// which deliberately synchronizes the same bookkeeping.
	mu      sync.Mutex
	reloads int
	reject  bool
	// failErr, when non-nil, is returned verbatim by Reload
	// (F-N-27-10: a general Reload failure, distinct from the
	// ErrReloadKeepsRunning sentinel that reject mode produces).
	failErr  error
	receipts []reloadReceipt
}

// deepCopyNodeSpecForReceipt returns a true deep copy of candidate: every
// nested reference field of model.NodeSpec is cloned so the copy shares no
// mutable state with the caller's object. Field inventory (model.NodeSpec):
// NetworkSettings and TLSSettings (map[string]any, values cloned
// recursively), Routes ([]RouteRule, each Match slice), CustomOutbounds
// ([]OutboundConfig, each Settings map cloned recursively), CustomRoutes
// ([]map[string]any, cloned recursively), CustomRouteRules
// ([]CustomRouteRule, every RouteMatch slice), CertConfig (*config.CertConfig,
// DNSEnv map) and Multiplex (*MultiplexConfig, nested *BrutalConfig).
// users need no deeper copy (model.UserSpec is all scalars, so slices.Clone
// in Reload already detaches them) and kernel.TLSCert is two []byte fields,
// already cloned byte-wise in Reload; neither has the shared-nested-state
// defect candidate had.
func deepCopyNodeSpecForReceipt(src *model.NodeSpec) *model.NodeSpec {
	if src == nil {
		return nil
	}
	copied := *src
	copied.NetworkSettings = cloneReceiptAnyMap(src.NetworkSettings)
	copied.TLSSettings = cloneReceiptAnyMap(src.TLSSettings)
	if src.Routes != nil {
		routes := make([]model.RouteRule, len(src.Routes))
		for i, route := range src.Routes {
			route.Match = slices.Clone(route.Match)
			routes[i] = route
		}
		copied.Routes = routes
	}
	if src.CustomOutbounds != nil {
		outbounds := make([]model.OutboundConfig, len(src.CustomOutbounds))
		for i, outbound := range src.CustomOutbounds {
			outbound.Settings = cloneReceiptAnyMap(outbound.Settings)
			outbounds[i] = outbound
		}
		copied.CustomOutbounds = outbounds
	}
	if src.CustomRoutes != nil {
		routes := make([]map[string]any, len(src.CustomRoutes))
		for i, route := range src.CustomRoutes {
			routes[i] = cloneReceiptAnyMap(route)
		}
		copied.CustomRoutes = routes
	}
	if src.CustomRouteRules != nil {
		rules := make([]model.CustomRouteRule, len(src.CustomRouteRules))
		for i, rule := range src.CustomRouteRules {
			rule.Match.Domains = slices.Clone(rule.Match.Domains)
			rule.Match.DomainSuffixes = slices.Clone(rule.Match.DomainSuffixes)
			rule.Match.IPCIDRs = slices.Clone(rule.Match.IPCIDRs)
			rule.Match.Ports = slices.Clone(rule.Match.Ports)
			rule.Match.Networks = slices.Clone(rule.Match.Networks)
			rule.Match.SourceCIDRs = slices.Clone(rule.Match.SourceCIDRs)
			rule.Match.SourcePorts = slices.Clone(rule.Match.SourcePorts)
			rules[i] = rule
		}
		copied.CustomRouteRules = rules
	}
	if src.CertConfig != nil {
		cert := *src.CertConfig
		cert.DNSEnv = maps.Clone(src.CertConfig.DNSEnv)
		copied.CertConfig = &cert
	}
	if src.Multiplex != nil {
		mux := *src.Multiplex
		if src.Multiplex.Brutal != nil {
			brutal := *src.Multiplex.Brutal
			mux.Brutal = &brutal
		}
		copied.Multiplex = &mux
	}
	return &copied
}

// cloneReceiptAnyMap deep-clones a map[string]any value: nested maps and
// slices stored in any values are cloned recursively so no mutable state is
// shared with the source. Scalar values are copied as-is.
func cloneReceiptAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for key, value := range src {
		out[key] = cloneReceiptAnyValue(value)
	}
	return out
}

func cloneReceiptAnyValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return cloneReceiptAnyMap(v)
	case map[string]string:
		return maps.Clone(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = cloneReceiptAnyValue(item)
		}
		return out
	case []string:
		return slices.Clone(v)
	case []map[string]any:
		out := make([]map[string]any, len(v))
		for i, item := range v {
			out[i] = cloneReceiptAnyMap(item)
		}
		return out
	default:
		return value
	}
}

func (k *stateMachineKernel) Reload(candidate *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	receipt := reloadReceipt{
		users: slices.Clone(users),
		tls: kernel.TLSCert{
			CertPEM: slices.Clone(tls.CertPEM),
			KeyPEM:  slices.Clone(tls.KeyPEM),
		},
	}
	if candidate != nil {
		receipt.candidate = deepCopyNodeSpecForReceipt(candidate)
	}
	// Merge ruling (R2-P3-038 review): the receipts append lives in
	// the same mu critical section as the counter and the mode
	// snapshot, so a reader can never observe one without the other.
	k.mu.Lock()
	k.reloads++
	k.receipts = append(k.receipts, receipt)
	reject, failErr := k.reject, k.failErr
	k.mu.Unlock()
	if failErr != nil {
		return failErr
	}
	if reject {
		return kernel.ErrReloadKeepsRunning
	}
	return nil
}

// lastReloadReceipt returns the most recent Reload receipt, if any.
func (k *stateMachineKernel) lastReloadReceipt() (reloadReceipt, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.receipts) == 0 {
		return reloadReceipt{}, false
	}
	return k.receipts[len(k.receipts)-1], true
}

// requireLastReload asserts the kernel's most recent Reload received exactly
// the given candidate (by config hash and port), user set and TLS material.
func requireLastReload(t *testing.T, s *Service, k *stateMachineKernel, wantCandidate *model.NodeSpec, wantUsers []model.UserSpec) {
	t.Helper()
	receipt, ok := k.lastReloadReceipt()
	if !ok {
		t.Fatal("kernel received no Reload to inspect")
	}
	if receipt.candidate == nil || computeConfigHash(receipt.candidate) != computeConfigHash(wantCandidate) ||
		receipt.candidate.ServerPort != wantCandidate.ServerPort {
		t.Fatalf("kernel Reload candidate = %+v, want port %d with hash %s", receipt.candidate, wantCandidate.ServerPort, computeConfigHash(wantCandidate))
	}
	if !slices.Equal(receipt.users, wantUsers) {
		t.Fatalf("kernel Reload users = %v, want %v", receipt.users, wantUsers)
	}
	wantTLS := s.cert.TLSCert()
	if !slices.Equal(receipt.tls.CertPEM, wantTLS.CertPEM) || !slices.Equal(receipt.tls.KeyPEM, wantTLS.KeyPEM) {
		t.Fatalf("kernel Reload TLS = cert %d bytes / key %d bytes, want cert %d bytes / key %d bytes",
			len(receipt.tls.CertPEM), len(receipt.tls.KeyPEM), len(wantTLS.CertPEM), len(wantTLS.KeyPEM))
	}
}

// reloadReceipts returns a copy of the recorded Reload receipts.
func (k *stateMachineKernel) reloadReceipts() []reloadReceipt {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.receipts)
}

// reloadCount reads the Reload counter under the fixture mutex.
func (k *stateMachineKernel) reloadCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reloads
}

func (k *stateMachineKernel) setReject(reject bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reject = reject
}

func (k *stateMachineKernel) setFailErr(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failErr = err
}

func stateMachineService(t *testing.T, running bool) (*Service, *stateMachineKernel) {
	t.Helper()
	k := &stateMachineKernel{fakeKernel: &fakeKernel{running: running}}
	s := newTestService(k.fakeKernel)
	s.kernel = k
	s.cfg = &config.Config{}
	s.pullResults = make(chan pullResult, 1)
	if running {
		base := &model.NodeSpec{Protocol: "vless", ServerPort: 1000}
		users := []model.UserSpec{{ID: 1, UUID: "a"}}
		if s.applyConfig(context.Background(), base, computeConfigHash(base), users, nil) != configApplyApplied {
			t.Fatal("initial apply failed")
		}
		requireLastReload(t, s, k, base, users)
		s.debounceWindow = time.Hour // Tests deliver timer callbacks on demand.
		s.appliedConfigRevision, s.appliedUserRevision = revision(1), revision(1)
	}
	t.Cleanup(func() { s.cancelPendingApply() })
	return s, k
}

// checkEq is the F-N-27-15 diagnostic assertion: one field per call,
// with the actual and wanted values in the failure message. It
// replaces the file's multi-clause compound t.Fatal blocks, where a
// single parameterless message could not say WHICH of up to eight
// state clauses had diverged.
func checkEq[T comparable](t *testing.T, field string, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %v, want %v", field, got, want)
	}
}

func checkSliceEq[T comparable](t *testing.T, field string, got, want []T) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s = %v, want %v", field, got, want)
	}
}

type validatorStore struct {
	config, users string
	configCommits []string
}

func (v *validatorStore) snapshot(port int, rev uint64, tag string) controlplane.Snapshot {
	return controlplane.Snapshot{
		Config:         &model.NodeSpec{Protocol: "vless", ServerPort: port},
		ConfigRevision: revision(rev),
		ConfigETag:     &tag,
		CommitConfig: func(applied bool) {
			if applied {
				v.config = tag
				v.configCommits = append(v.configCommits, tag)
			}
		},
	}
}

func stateMachinePull(t *testing.T, s *Service, source controlplane.Source) {
	t.Helper()
	s.source = source
	ctx := context.Background()
	s.pullViaAPIAsync(ctx)
	s.applyPullResult(ctx, receiveBatch1APoll(t, s))
}

func stateMachineSnapshot(t *testing.T, s *Service, snapshot controlplane.Snapshot) {
	t.Helper()
	stateMachinePull(t, s, batch1aPollSource{poll: func(context.Context) (controlplane.Snapshot, error) {
		return snapshot, nil
	}})
}

func deliverStateMachineTimer(t *testing.T, s *Service) *pendingConfigApply {
	t.Helper()
	// F-N-27-11: capture the armed snapshot's identity first, refuse
	// to start from a channel that already holds a leftover, and
	// verify the delivered snapshot is exactly the armed one — the
	// previous helper returned whatever came off the channel, so a
	// stale snapshot from an earlier step could be handed to
	// handleDebouncedApply and pass on count coincidences.
	ch := s.debouncedApplyChannel()
	if n := len(ch); n != 0 {
		leftover := <-ch
		t.Fatalf("channel already holds %d leftover snapshot(s); first leftover epoch=%d port=%d is not this step's delivery",
			n, leftover.epoch, leftover.candidate.ServerPort)
	}
	s.applyMu.Lock()
	if s.pendingApply == nil || s.applyTimer == nil {
		s.applyMu.Unlock()
		t.Fatal("expected an armed config apply")
	}
	want := s.pendingApply
	epoch := want.epoch
	s.applyTimer.Stop()
	s.applyMu.Unlock()
	s.firePendingApply(epoch)
	select {
	case pending := <-ch:
		if pending != want {
			t.Fatalf("timer delivered epoch=%d port=%d, want the armed snapshot epoch=%d port=%d",
				pending.epoch, pending.candidate.ServerPort, want.epoch, want.candidate.ServerPort)
		}
		return pending
	default:
		t.Fatal("timer failed to deliver the queued apply")
		return nil
	}
}

func TestConfigStateMachineDebounceCommitsOnlyAfterApply(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old", users: "old-users"}
	s.configRevision, s.userRevision = 2, 3
	next := v.snapshot(1001, 2, "new")
	next.Users = []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "b"}}
	next.UserRevision, next.UserETag = revision(2), new("new-users")
	next.CommitUsers = func(applied bool) {
		if applied {
			v.users = *next.UserETag
		}
	}
	stateMachineSnapshot(t, s, next)
	// Nothing may be published before the kernel apply.
	checkEq(t, "validator config before apply", v.config, "old")
	checkEq(t, "validator users before apply", v.users, "old-users")
	checkEq(t, "reloads before apply", k.reloadCount(), 1)
	checkEq(t, "appliedConfigRevision before apply", *s.appliedConfigRevision, uint64(1))
	checkEq(t, "appliedUserRevision before apply", *s.appliedUserRevision, uint64(1))
	checkEq(t, "polledConfigRevision before apply", s.polledConfigRevision, uint64(0))
	checkEq(t, "polledUserRevision before apply", s.polledUserRevision, uint64(0))
	pending := deliverStateMachineTimer(t, s)
	s.handleDebouncedApply(pending)
	// F-N-27-12: lock the state after the FIRST delivery before
	// simulating the duplicate, so the second call's disposition is
	// distinguishable from a silent no-op for the wrong reason.
	checkEq(t, "validator config after apply", v.config, "new")
	checkEq(t, "validator users after apply", v.users, "new-users")
	checkSliceEq(t, "config commits after apply", v.configCommits, []string{"new"})
	checkEq(t, "reloads after apply", k.reloadCount(), 2)
	checkEq(t, "appliedConfigRevision after apply", *s.appliedConfigRevision, uint64(2))
	checkEq(t, "appliedUserRevision after apply", *s.appliedUserRevision, uint64(2))
	checkEq(t, "polledConfigRevision after apply", s.polledConfigRevision, uint64(2))
	checkEq(t, "polledUserRevision after apply", s.polledUserRevision, uint64(3))
	staleBefore := s.reloadStaleDropped.Load()
	s.handleDebouncedApply(pending)
	if got := s.reloadStaleDropped.Load(); got != staleBefore+1 {
		t.Fatalf("duplicate delivery: stale_dropped = %d, want %d (dropped by the epoch gate, not a silent no-op)", got, staleBefore+1)
	}
	checkEq(t, "reloads after duplicate delivery", k.reloadCount(), 2)
	checkSliceEq(t, "config commits after duplicate delivery", v.configCommits, []string{"new"})
	checkEq(t, "appliedConfigRevision after duplicate delivery", *s.appliedConfigRevision, uint64(2))
	checkEq(t, "appliedUserRevision after duplicate delivery", *s.appliedUserRevision, uint64(2))
	if s.hasPendingConfig() {
		t.Fatal("duplicate delivery left a pending snapshot behind")
	}
	requireLastReload(t, s, k, next.Config, next.Users)
}

func TestConfigStateMachineDelayedFailureForcesFullPoll(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old"}
	next := v.snapshot(1001, 2, "retry")
	k.setReject(true)
	stateMachineSnapshot(t, s, next)
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	checkEq(t, "validator config after failed apply", v.config, "old")
	checkEq(t, "config commits after failed apply", len(v.configCommits), 0)
	checkEq(t, "configFullSyncNeeded after failed apply", s.configFullSyncNeeded, true)
	checkEq(t, "appliedConfigRevision after failed apply", *s.appliedConfigRevision, uint64(1))

	k.setReject(false)
	var full bool
	stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
		full = controlplane.IsFullPoll(ctx)
		return next, nil
	}})
	checkEq(t, "retry was a full poll", full, true)
	checkEq(t, "configFullSyncNeeded while retry queued", s.configFullSyncNeeded, true)
	checkEq(t, "validator config while retry queued", v.config, "old")
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	checkEq(t, "configFullSyncNeeded after successful retry", s.configFullSyncNeeded, false)
	checkEq(t, "validator config after successful retry", v.config, "retry")
	checkEq(t, "appliedConfigRevision after successful retry", *s.appliedConfigRevision, uint64(2))
	checkEq(t, "reloads after successful retry", k.reloadCount(), 3)
	requireLastReload(t, s, k, next.Config, []model.UserSpec{{ID: 1, UUID: "a"}})
}

// TestConfigStateMachineDelayedGenericFailureConverges covers the
// OTHER Reload failure path of applyConfigNow (F-N-27-10): a general
// (non-sentinel) error means the previous kernel may be partially
// torn down, so production stops it and starts a fresh kernel with
// the new state — unlike ErrReloadKeepsRunning, which keeps the old
// kernel and restores the user state (TestConfigStateMachineDelayedFailureForcesFullPoll).
func TestConfigStateMachineDelayedGenericFailureConverges(t *testing.T) {
	t.Run("restart_succeeds_and_commits", func(t *testing.T) {
		s, k := stateMachineService(t, true)
		v := validatorStore{config: "old"}
		next := v.snapshot(1001, 2, "new")
		k.setFailErr(errors.New("kernel exploded mid-reload"))
		stateMachineSnapshot(t, s, next)
		startsBefore := k.startCalls
		s.handleDebouncedApply(deliverStateMachineTimer(t, s))
		checkEq(t, "validator config after restart convergence", v.config, "new")
		checkSliceEq(t, "config commits after restart convergence", v.configCommits, []string{"new"})
		if k.startCalls != startsBefore+1 {
			t.Fatalf("kernel start calls = %d, want %d (exactly one restart)", k.startCalls, startsBefore+1)
		}
		if !k.IsRunning() {
			t.Fatal("kernel not running after the restart fallback")
		}
		if s.configFullSyncNeeded {
			t.Fatal("successful restart left a full-sync requirement behind")
		}
		checkEq(t, "appliedConfigRevision after restart convergence", *s.appliedConfigRevision, uint64(2))
		checkEq(t, "reloads after restart convergence", k.reloadCount(), 2)
	})

	t.Run("restart_failure_forces_full_poll_and_retry_converges", func(t *testing.T) {
		s, k := stateMachineService(t, true)
		v := validatorStore{config: "old"}
		next := v.snapshot(1001, 2, "retry")
		k.setFailErr(errors.New("kernel exploded mid-reload"))
		k.startErr = errors.New("kernel cannot start")
		stateMachineSnapshot(t, s, next)
		s.handleDebouncedApply(deliverStateMachineTimer(t, s))
		checkEq(t, "validator config after failed restart", v.config, "old")
		checkEq(t, "config commits after failed restart", len(v.configCommits), 0)
		checkEq(t, "configFullSyncNeeded after failed restart", s.configFullSyncNeeded, true)
		checkEq(t, "appliedConfigRevision after failed restart", *s.appliedConfigRevision, uint64(1))
		k.setFailErr(nil)
		k.startErr = nil
		var full bool
		stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
			full = controlplane.IsFullPoll(ctx)
			return next, nil
		}})
		// Mechanism (verified in applyConfig/applyPullResult): the
		// failed restart STOPPED the kernel, so the retry does not
		// queue at all — applyConfig's not-running branch applies
		// immediately via Start during the pull itself, and
		// finishPull clears the full-sync requirement on the spot.
		// This is where the generic path observably diverges from
		// the ErrReloadKeepsRunning path above, whose kernel is
		// still running and whose retry stays queued until delivery.
		checkEq(t, "retry was a full poll", full, true)
		checkEq(t, "validator config after full-poll retry", v.config, "retry")
		checkEq(t, "configFullSyncNeeded after full-poll retry", s.configFullSyncNeeded, false)
		checkEq(t, "appliedConfigRevision after full-poll retry", *s.appliedConfigRevision, uint64(2))
		checkEq(t, "hasPendingConfig after full-poll retry", s.hasPendingConfig(), false)
		checkEq(t, "reloads after full-poll retry", k.reloadCount(), 2)
		checkEq(t, "kernel start calls after full-poll retry", k.startCalls, 2)
	})
}

func TestConfigStateMachineContinuousOverwriteCommitsOnlyLatest(t *testing.T) {
	for _, inFlight := range []bool{false, true} {
		t.Run(fmt.Sprintf("first_timer_delivered=%t", inFlight), func(t *testing.T) {
			s, k := stateMachineService(t, true)
			v := validatorStore{config: "old"}
			a, b := v.snapshot(1001, 2, "EA"), v.snapshot(1002, 3, "EB")
			stateMachineSnapshot(t, s, a)
			var stale *pendingConfigApply
			if inFlight {
				stale = deliverStateMachineTimer(t, s)
			}
			stateMachineSnapshot(t, s, b)
			s.handleDebouncedApply(stale)
			s.handleDebouncedApply(deliverStateMachineTimer(t, s))
			checkSliceEq(t, "config commits (only B may apply)", v.configCommits, []string{"EB"})
			checkEq(t, "lastConfigHash (only B applied)", s.lastConfigHash, computeConfigHash(b.Config))
			checkEq(t, "reloads (only B applied)", k.reloadCount(), 2)
			requireLastReload(t, s, k, b.Config, []model.UserSpec{{ID: 1, UUID: "a"}})
			for _, receipt := range k.reloadReceipts()[1:] {
				if receipt.candidate != nil && receipt.candidate.ServerPort == a.Config.ServerPort {
					t.Fatalf("superseded config A reached the kernel: %+v", receipt.candidate)
				}
			}
		})
	}
}

func TestConfigStateMachineFullPollWSInterleave(t *testing.T) {
	for _, wsFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("ws_first=%t", wsFirst), func(t *testing.T) {
			s, k := stateMachineService(t, true)
			v := validatorStore{config: "old"}
			httpSnapshot := v.snapshot(1001, 2, "http")
			ws := controlplane.Event{Type: controlplane.EventSyncConfig, Session: 1, StateRevision: revision(3),
				Config: &model.NodeSpec{Protocol: "vless", ServerPort: 1002}}
			s.wsResyncPending = true
			poll := func() {
				var full bool
				stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
					full = controlplane.IsFullPoll(ctx)
					return httpSnapshot, nil
				}})
				if !full {
					t.Fatal("expected a full poll")
				}
			}
			var stale *pendingConfigApply
			if wsFirst {
				s.handleWSEvent(context.Background(), ws)
				poll()
			} else {
				poll()
				stale = deliverStateMachineTimer(t, s)
				s.handleWSEvent(context.Background(), ws)
			}
			s.handleDebouncedApply(stale)
			checkEq(t, "appliedConfigRevision after stale delivery", *s.appliedConfigRevision, uint64(1))
			checkEq(t, "wsConfigBaseline after stale delivery", s.wsConfigBaseline, uint64(0))
			checkEq(t, "config commits after stale delivery", len(v.configCommits), 0)
			checkEq(t, "wsResyncPending after stale delivery", s.wsResyncPending, true)
			s.handleDebouncedApply(deliverStateMachineTimer(t, s))
			checkEq(t, "appliedConfigRevision after WS apply", *s.appliedConfigRevision, uint64(3))
			checkEq(t, "wsConfigBaseline after WS apply", s.wsConfigBaseline, uint64(1))
			checkEq(t, "config commits after WS apply", len(v.configCommits), 0)
			checkEq(t, "lastConfigHash after WS apply", s.lastConfigHash, computeConfigHash(ws.Config))
			checkEq(t, "reloads after WS apply", k.reloadCount(), 2)
			requireLastReload(t, s, k, ws.Config, []model.UserSpec{{ID: 1, UUID: "a"}})

			// An HTTP copy of the already applied WS config can commit its own
			// validator without touching the kernel.
			stateMachineSnapshot(t, s, v.snapshot(1002, 3, "ws-copy"))
			checkSliceEq(t, "config commits after HTTP reconciliation", v.configCommits, []string{"ws-copy"})
			checkEq(t, "reloads after HTTP reconciliation", k.reloadCount(), 2)
		})
	}

	t.Run("session_changed_before_delivery", func(t *testing.T) {
		s, k := stateMachineService(t, true)
		ctx := context.Background()
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Session: 1, StateRevision: revision(2),
			Config: &model.NodeSpec{Protocol: "vless", ServerPort: 1001}})
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, Session: 2})
		s.handleDebouncedApply(deliverStateMachineTimer(t, s))
		checkEq(t, "appliedConfigRevision for obsolete WS session", *s.appliedConfigRevision, uint64(1))
		checkEq(t, "wsConfigBaseline for obsolete WS session", s.wsConfigBaseline, uint64(0))
		checkEq(t, "reloads for obsolete WS session", k.reloadCount(), 1)
		requireLastReload(t, s, k, &model.NodeSpec{Protocol: "vless", ServerPort: 1000}, []model.UserSpec{{ID: 1, UUID: "a"}})
	})
}

func TestConfigStateMachinePostSuccess304DoesNotReapply(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old"}
	next := v.snapshot(1001, 2, "new")
	var sent []string
	source := batch1aPollSource{poll: func(context.Context) (controlplane.Snapshot, error) {
		sent = append(sent, v.config)
		if v.config == "new" {
			return controlplane.Snapshot{}, nil
		}
		return next, nil
	}}
	stateMachinePull(t, s, source)
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	stateMachinePull(t, s, source)
	checkSliceEq(t, "sent validators across 304", sent, []string{"old", "new"})
	checkEq(t, "reloads across 304", k.reloadCount(), 2)
	checkEq(t, "hasPendingConfig after 304", s.hasPendingConfig(), false)
	checkEq(t, "appliedConfigRevision after 304", *s.appliedConfigRevision, uint64(2))
	requireLastReload(t, s, k, next.Config, []model.UserSpec{{ID: 1, UUID: "a"}})
}

// Scope note (F-N-27-14): this test models a restart as a FRESH
// Service struct whose kernel has never started, re-pulling the
// latest snapshot through the Start path — the strongest restart
// model this fixture layer supports. It does not drive a real
// Service.Run stop/start cycle (no runEvents loop is stopped and
// rebuilt), so state loss/recovery behaviour unique to the live
// loop remains outside this test's coverage and is not claimed here.
func TestConfigStateMachineRestartWhilePendingConverges(t *testing.T) {
	first, _ := stateMachineService(t, true)
	second, k := stateMachineService(t, false)
	v := validatorStore{config: "old"}
	latest := v.snapshot(1001, 2, "latest")
	latest.Users = []model.UserSpec{{ID: 1, UUID: "a"}}
	var sent []string
	source := batch1aPollSource{poll: func(context.Context) (controlplane.Snapshot, error) {
		sent = append(sent, v.config)
		if v.config == "latest" {
			return controlplane.Snapshot{}, nil
		}
		return latest, nil
	}}
	stateMachinePull(t, first, source)
	if !first.hasPendingConfig() || v.config != "old" {
		t.Fatal("the original service did not leave a pending, uncommitted config")
	}
	// The old service's shutdown half: cancelling must disarm the
	// timer and clear the slot, so nothing from the pre-restart
	// service can fire into the post-restart one.
	first.cancelPendingApply()
	if first.hasPendingConfig() {
		t.Fatal("cancelled pre-restart service still holds a pending config")
	}
	first.applyMu.Lock()
	timerArmed := first.applyTimer != nil
	first.applyMu.Unlock()
	if timerArmed {
		t.Fatal("cancelled pre-restart service left its debounce timer armed")
	}
	if k.IsRunning() {
		t.Fatal("fresh service's kernel is already running before its first apply")
	}
	stateMachinePull(t, second, source)
	checkSliceEq(t, "sent validators across restart", sent, []string{"old", "old"})
	checkSliceEq(t, "config commits across restart", v.configCommits, []string{"latest"})
	checkEq(t, "fresh service lastConfigHash", second.lastConfigHash, computeConfigHash(latest.Config))
	checkEq(t, "fresh service kernel start calls", k.startCalls, 1)
	if !k.IsRunning() {
		t.Fatal("fresh service's kernel not running after the Start-path apply")
	}
}

func TestConfigStateMachineQueuedConfigDoesNotDelayIndependentUsers(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old", users: "old-users"}
	next := v.snapshot(1001, 2, "new")
	next.Users = slices.Clone(s.lastUsers)
	next.UserRevision, next.UserETag = revision(2), new("new-users")
	userCommits := 0
	next.CommitUsers = func(applied bool) {
		if applied {
			v.users = *next.UserETag
			userCommits++
		}
	}
	stateMachineSnapshot(t, s, next)
	checkEq(t, "validator config while config queued", v.config, "old")
	checkEq(t, "validator users while config queued", v.users, "new-users")
	checkEq(t, "appliedConfigRevision while config queued", *s.appliedConfigRevision, uint64(1))
	checkEq(t, "appliedUserRevision while config queued", *s.appliedUserRevision, uint64(2))
	// F-N-27-13 kernel side: this snapshot's user set is
	// byte-identical to the applied set (only its ETag/revision
	// advanced), so production correctly makes NO UpdateUsers call
	// — the kernel-side facts to lock are that no spurious user
	// push happens while the config is queued and that the config
	// itself has not reloaded yet. (The companion test
	// QueuedUsersCannotUndoNewerWSUsers covers the case where a
	// genuinely changed user set must reach the kernel exactly
	// once.)
	checkEq(t, "kernel UpdateUsers calls while config queued", k.updateCalls, 0)
	checkEq(t, "kernel reloads while config queued", k.reloadCount(), 1)
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	checkEq(t, "validator config after deferred apply", v.config, "new")
	checkEq(t, "user commits after deferred apply", userCommits, 1)
	checkEq(t, "reloads after deferred apply", k.reloadCount(), 2)
	checkEq(t, "UpdateUsers calls after deferred apply", k.updateCalls, 0)
	requireLastReload(t, s, k, next.Config, next.Users)
}

func TestConfigStateMachineQueuedUsersCannotUndoNewerWSUsers(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old", users: "old-users"}
	next := v.snapshot(1001, 2, "new")
	next.Users = []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "b"}}
	next.UserRevision, next.UserETag = revision(2), new("stale-users")
	next.CommitUsers = func(applied bool) {
		if applied {
			v.users = *next.UserETag
		}
	}
	stateMachineSnapshot(t, s, next)
	users := []model.UserSpec{{ID: 1, UUID: "rotated"}}
	s.handleWSEvent(context.Background(), controlplane.Event{Type: controlplane.EventSyncUsers, Users: users, StateRevision: revision(3)})
	// F-N-27-13: the WS user set must have reached the kernel
	// (exactly one UpdateUsers call) before the deferred config is
	// handled; the deferred Reload then carries that newer set, so
	// no second UpdateUsers may appear and exactly one Reload fires.
	checkEq(t, "kernel UpdateUsers calls after WS users", k.updateCalls, 1)
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	checkEq(t, "validator config after deferred apply", v.config, "new")
	checkEq(t, "validator users after deferred apply", v.users, "old-users")
	checkEq(t, "appliedUserRevision after deferred apply", *s.appliedUserRevision, uint64(3))
	checkEq(t, "lastUserHash after deferred apply", s.lastUserHash, computeUserHash(users))
	checkEq(t, "reloads after deferred apply", k.reloadCount(), 2)
	checkEq(t, "UpdateUsers calls after deferred apply", k.updateCalls, 1)
	requireLastReload(t, s, k, next.Config, users)
}

func TestConfigStateMachineSkippedUsersForceAuthoritativeResync(t *testing.T) {
	s, k := stateMachineService(t, true)
	s.configRevision, s.userRevision = 2, 2
	oldUsers := []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "still-valid"}}
	latestUsers := []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "local"}}
	v := validatorStore{config: "old", users: "old-users"}
	next := v.snapshot(1001, 2, "new-config")
	next.Users = oldUsers
	next.UserRevision, next.UserETag = revision(2), new("old-users")
	userCommitted := false
	next.CommitUsers = func(applied bool) {
		if applied {
			userCommitted = true
			v.users = *next.UserETag
		}
	}

	stateMachineSnapshot(t, s, next)
	checkEq(t, "hasPendingConfig for combined snapshot", s.hasPendingConfig(), true)
	checkEq(t, "validator config for combined snapshot", v.config, "old")
	checkEq(t, "user committed for combined snapshot", userCommitted, false)

	s.handleWSEvent(context.Background(), controlplane.Event{
		Type: controlplane.EventSyncUsers, Users: latestUsers, StateRevision: revision(3),
	})
	checkEq(t, "lastUserHash after newer local users", s.lastUserHash, computeUserHash(latestUsers))

	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	checkEq(t, "validator config after convergence", v.config, "new-config")
	checkSliceEq(t, "config commits after convergence", v.configCommits, []string{"new-config"})
	checkEq(t, "user committed after convergence", userCommitted, false)
	checkEq(t, "userFullSyncNeeded after convergence", s.userFullSyncNeeded, true)
	checkEq(t, "configFullSyncNeeded after convergence", s.configFullSyncNeeded, false)
	checkEq(t, "lastUserHash after convergence", s.lastUserHash, computeUserHash(latestUsers))
	checkEq(t, "UpdateUsers calls after convergence", k.updateCalls, 1)
	requireLastReload(t, s, k, next.Config, latestUsers)

	var fullPoll bool
	authoritative := controlplane.Snapshot{
		Users: latestUsers, UserRevision: revision(4), UserETag: new("latest-users"),
		CommitUsers: func(applied bool) {
			if applied {
				userCommitted = true
				v.users = "latest-users"
			}
		},
	}
	stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
		fullPoll = controlplane.IsFullPoll(ctx)
		return authoritative, nil
	}})
	checkEq(t, "authoritative resync was a full poll", fullPoll, true)
	checkEq(t, "userFullSyncNeeded after authoritative resync", s.userFullSyncNeeded, false)
	checkEq(t, "user committed after authoritative resync", userCommitted, true)
	checkEq(t, "validator users after authoritative resync", v.users, "latest-users")
	checkEq(t, "lastUserHash after authoritative resync", s.lastUserHash, computeUserHash(latestUsers))
	checkEq(t, "UpdateUsers calls after authoritative resync", k.updateCalls, 1)
}

// TestStateMachineKernelReloadReceiptDeepCopyIsolation is the regression
// test for the R2-P2-036 rework: the recorded receipt must be fully detached
// from the caller's candidate (and users/TLS), so mutating every nested
// reference field of the original after Reload cannot rewrite the receipt
// or its config hash. On the previous struct-value-copy implementation the
// nested mutations below penetrate the receipt and this test fails.
func TestStateMachineKernelReloadReceiptDeepCopyIsolation(t *testing.T) {
	k := &stateMachineKernel{fakeKernel: &fakeKernel{running: true}}
	candidate := &model.NodeSpec{
		Protocol:        "vless",
		ServerPort:      1000,
		NetworkSettings: map[string]any{"transport": "ws", "nested": map[string]any{"levels": []any{"a", "b"}}, "ports": []any{1, 2}},
		TLSSettings:     map[string]any{"server_name": "orig.example", "alpn": []any{"h2"}},
		Routes:          []model.RouteRule{{ID: 1, Match: []string{"a.example"}, Action: "direct"}},
		CustomOutbounds: []model.OutboundConfig{{Tag: "out", Protocol: "freedom", Settings: map[string]any{"level": "1", "nested": map[string]any{"x": "y"}}}},
		CustomRoutes:    []map[string]any{{"type": "field", "outbound": "direct", "domain": []any{"a.example"}}},
		CustomRouteRules: []model.CustomRouteRule{{Name: "r1", Match: model.RouteMatch{
			Domains: []string{"a.example"}, DomainSuffixes: []string{".a.example"}, IPCIDRs: []string{"10.0.0.0/8"},
			Ports: []string{"443"}, Networks: []string{"tcp"}, SourceCIDRs: []string{"192.168.0.0/16"}, SourcePorts: []string{"10000"},
		}, Action: model.RouteAction{Type: "route", Target: "out"}}},
		CertConfig: &config.CertConfig{Domain: "orig.example", DNSEnv: map[string]string{"CF_API_TOKEN": "orig-token"}},
		Multiplex:  &model.MultiplexConfig{Enabled: true, Protocol: "smux", MaxConnections: 4, Brutal: &model.BrutalConfig{Enabled: true, UpMbps: 10, DownMbps: 20}},
	}
	users := []model.UserSpec{{ID: 1, UUID: "a"}}
	tlsCert := kernel.TLSCert{CertPEM: []byte("cert-pem"), KeyPEM: []byte("key-pem")}
	wantHash := computeConfigHash(candidate)
	if err := k.Reload(candidate, users, tlsCert); err != nil {
		t.Fatalf("Reload returned error: %v", err)
	}

	// Mutate the caller's objects in every nested reference field.
	candidate.ServerPort = 9999
	candidate.NetworkSettings["transport"] = "mutated"
	candidate.NetworkSettings["nested"].(map[string]any)["levels"].([]any)[0] = "mutated"
	candidate.NetworkSettings["ports"].([]any)[0] = 99
	candidate.TLSSettings["server_name"] = "mutated.example"
	candidate.TLSSettings["alpn"].([]any)[0] = "mutated"
	candidate.Routes[0].Match[0] = "mutated.example"
	candidate.CustomOutbounds[0].Settings["level"] = "mutated"
	candidate.CustomOutbounds[0].Settings["nested"].(map[string]any)["x"] = "mutated"
	candidate.CustomRoutes[0]["outbound"] = "mutated"
	candidate.CustomRoutes[0]["domain"].([]any)[0] = "mutated.example"
	candidate.CustomRouteRules[0].Match.Domains[0] = "mutated.example"
	candidate.CustomRouteRules[0].Match.DomainSuffixes[0] = ".mutated.example"
	candidate.CustomRouteRules[0].Match.IPCIDRs[0] = "203.0.113.0/24"
	candidate.CustomRouteRules[0].Match.Ports[0] = "8443"
	candidate.CustomRouteRules[0].Match.Networks[0] = "udp"
	candidate.CustomRouteRules[0].Match.SourceCIDRs[0] = "198.51.100.0/24"
	candidate.CustomRouteRules[0].Match.SourcePorts[0] = "20000"
	candidate.CertConfig.Domain = "mutated.example"
	candidate.CertConfig.DNSEnv["CF_API_TOKEN"] = "mutated-token"
	candidate.Multiplex.Protocol = "mutated"
	candidate.Multiplex.Brutal.UpMbps = 999
	users[0].UUID = "mutated"
	tlsCert.CertPEM[0] = 'X'
	tlsCert.KeyPEM[0] = 'X'

	receipt, ok := k.lastReloadReceipt()
	if !ok {
		t.Fatal("kernel received no Reload to inspect")
	}
	got := receipt.candidate
	if got == nil {
		t.Fatal("receipt candidate is nil")
	}
	if hash := computeConfigHash(got); hash != wantHash {
		t.Fatalf("receipt candidate hash = %s, want %s (receipt was rewritten by caller mutation)", hash, wantHash)
	}
	if got.ServerPort != 1000 || got.NetworkSettings["transport"] != "ws" ||
		got.NetworkSettings["nested"].(map[string]any)["levels"].([]any)[0] != "a" ||
		got.NetworkSettings["ports"].([]any)[0] != 1 ||
		got.TLSSettings["server_name"] != "orig.example" || got.TLSSettings["alpn"].([]any)[0] != "h2" ||
		got.Routes[0].Match[0] != "a.example" ||
		got.CustomOutbounds[0].Settings["level"] != "1" ||
		got.CustomOutbounds[0].Settings["nested"].(map[string]any)["x"] != "y" ||
		got.CustomRoutes[0]["outbound"] != "direct" || got.CustomRoutes[0]["domain"].([]any)[0] != "a.example" ||
		got.CustomRouteRules[0].Match.Domains[0] != "a.example" ||
		got.CustomRouteRules[0].Match.DomainSuffixes[0] != ".a.example" ||
		got.CustomRouteRules[0].Match.IPCIDRs[0] != "10.0.0.0/8" ||
		got.CustomRouteRules[0].Match.Ports[0] != "443" ||
		got.CustomRouteRules[0].Match.Networks[0] != "tcp" ||
		got.CustomRouteRules[0].Match.SourceCIDRs[0] != "192.168.0.0/16" ||
		got.CustomRouteRules[0].Match.SourcePorts[0] != "10000" ||
		got.CertConfig.Domain != "orig.example" || got.CertConfig.DNSEnv["CF_API_TOKEN"] != "orig-token" ||
		got.Multiplex.Protocol != "smux" || got.Multiplex.Brutal.UpMbps != 10 {
		t.Fatalf("receipt candidate was rewritten by caller mutation: %+v", got)
	}
	if !slices.Equal(receipt.users, []model.UserSpec{{ID: 1, UUID: "a"}}) {
		t.Fatalf("receipt users = %v, want [{1 a}] (receipt was rewritten by caller mutation)", receipt.users)
	}
	if string(receipt.tls.CertPEM) != "cert-pem" || string(receipt.tls.KeyPEM) != "key-pem" {
		t.Fatalf("receipt TLS = %q / %q, want cert-pem / key-pem", receipt.tls.CertPEM, receipt.tls.KeyPEM)
	}
}
