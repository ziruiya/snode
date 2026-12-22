package service

import (
	"context"
	"fmt"
	"maps"
	"slices"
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
	reloads  int
	reject   bool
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
	k.reloads++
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
	k.receipts = append(k.receipts, receipt)
	if k.reject {
		return kernel.ErrReloadKeepsRunning
	}
	return nil
}

// lastReloadReceipt returns the most recent Reload receipt, if any.
func (k *stateMachineKernel) lastReloadReceipt() (reloadReceipt, bool) {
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
	s.applyMu.Lock()
	if s.pendingApply == nil || s.applyTimer == nil {
		s.applyMu.Unlock()
		t.Fatal("expected an armed config apply")
	}
	epoch := s.pendingApply.epoch
	s.applyTimer.Stop()
	s.applyMu.Unlock()
	s.firePendingApply(epoch)
	select {
	case pending := <-s.debouncedApplyChannel():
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
	if v.config != "old" || v.users != "old-users" || k.reloads != 1 || *s.appliedConfigRevision != 1 ||
		*s.appliedUserRevision != 1 || s.polledConfigRevision != 0 || s.polledUserRevision != 0 {
		t.Fatal("queueing published config or users before the kernel apply")
	}
	pending := deliverStateMachineTimer(t, s)
	s.handleDebouncedApply(pending)
	s.handleDebouncedApply(pending)
	if v.config != "new" || v.users != "new-users" || !slices.Equal(v.configCommits, []string{"new"}) ||
		k.reloads != 2 || *s.appliedConfigRevision != 2 || *s.appliedUserRevision != 2 ||
		s.polledConfigRevision != 2 || s.polledUserRevision != 3 {
		t.Fatal("successful delayed apply did not publish exactly the queued identity")
	}
	requireLastReload(t, s, k, next.Config, next.Users)
}

func TestConfigStateMachineDelayedFailureForcesFullPoll(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old"}
	next := v.snapshot(1001, 2, "retry")
	k.reject = true
	stateMachineSnapshot(t, s, next)
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "old" || len(v.configCommits) != 0 || !s.configFullSyncNeeded || *s.appliedConfigRevision != 1 {
		t.Fatal("failed delayed apply advanced state or lost the full poll requirement")
	}

	k.reject = false
	var full bool
	stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
		full = controlplane.IsFullPoll(ctx)
		return next, nil
	}})
	if !full || !s.configFullSyncNeeded || v.config != "old" {
		t.Fatal("retry was conditional or cleared the requirement while still queued")
	}
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if s.configFullSyncNeeded || v.config != "retry" || *s.appliedConfigRevision != 2 || k.reloads != 3 {
		t.Fatal("successful full poll did not apply, commit, and clear the requirement")
	}
	requireLastReload(t, s, k, next.Config, []model.UserSpec{{ID: 1, UUID: "a"}})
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
			if !slices.Equal(v.configCommits, []string{"EB"}) || s.lastConfigHash != computeConfigHash(b.Config) || k.reloads != 2 {
				t.Fatalf("expected only B to apply and commit, commits=%v reloads=%d", v.configCommits, k.reloads)
			}
			requireLastReload(t, s, k, b.Config, []model.UserSpec{{ID: 1, UUID: "a"}})
			for _, receipt := range k.receipts[1:] {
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
			if *s.appliedConfigRevision != 1 || s.wsConfigBaseline != 0 || len(v.configCommits) != 0 || !s.wsResyncPending {
				t.Fatal("queueing or stale delivery published a validator or revision, or cleared resync")
			}
			s.handleDebouncedApply(deliverStateMachineTimer(t, s))
			if *s.appliedConfigRevision != 3 || s.wsConfigBaseline != 1 || len(v.configCommits) != 0 ||
				s.lastConfigHash != computeConfigHash(ws.Config) || k.reloads != 2 {
				t.Fatal("WS did not apply exactly once with zero validator commits")
			}
			requireLastReload(t, s, k, ws.Config, []model.UserSpec{{ID: 1, UUID: "a"}})

			// An HTTP copy of the already applied WS config can commit its own
			// validator without touching the kernel.
			stateMachineSnapshot(t, s, v.snapshot(1002, 3, "ws-copy"))
			if !slices.Equal(v.configCommits, []string{"ws-copy"}) || k.reloads != 2 {
				t.Fatal("HTTP reconciliation did not commit the unchanged WS config")
			}
		})
	}

	t.Run("session_changed_before_delivery", func(t *testing.T) {
		s, k := stateMachineService(t, true)
		ctx := context.Background()
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Session: 1, StateRevision: revision(2),
			Config: &model.NodeSpec{Protocol: "vless", ServerPort: 1001}})
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, Session: 2})
		s.handleDebouncedApply(deliverStateMachineTimer(t, s))
		if *s.appliedConfigRevision != 1 || s.wsConfigBaseline != 0 || k.reloads != 1 {
			t.Fatal("obsolete WS session applied its queued config")
		}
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
	if !slices.Equal(sent, []string{"old", "new"}) || k.reloads != 2 ||
		s.hasPendingConfig() || *s.appliedConfigRevision != 2 {
		t.Fatalf("304 did not retain the applied config, sent validators=%v reloads=%d", sent, k.reloads)
	}
	requireLastReload(t, s, k, next.Config, []model.UserSpec{{ID: 1, UUID: "a"}})
}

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
	first.cancelPendingApply()
	stateMachinePull(t, second, source)
	if !slices.Equal(sent, []string{"old", "old"}) || !slices.Equal(v.configCommits, []string{"latest"}) ||
		second.lastConfigHash != computeConfigHash(latest.Config) || k.startCalls != 1 {
		t.Fatal("fresh service did not fetch and apply the latest config")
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
	if v.config != "old" || v.users != "new-users" || *s.appliedConfigRevision != 1 || *s.appliedUserRevision != 2 {
		t.Fatal("independent user validator and revision did not commit while config was queued")
	}
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "new" || userCommits != 1 {
		t.Fatal("deferred config committed the independently applied users again")
	}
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
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "new" || v.users != "old-users" || *s.appliedUserRevision != 3 || s.lastUserHash != computeUserHash(users) {
		t.Fatal("deferred config restored or committed obsolete users")
	}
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
	if !s.hasPendingConfig() || v.config != "old" || userCommitted {
		t.Fatal("combined snapshot did not remain pending without committing either validator")
	}

	s.handleWSEvent(context.Background(), controlplane.Event{
		Type: controlplane.EventSyncUsers, Users: latestUsers, StateRevision: revision(3),
	})
	if s.lastUserHash != computeUserHash(latestUsers) {
		t.Fatal("newer local users were not applied while the combined snapshot was pending")
	}

	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "new-config" || !slices.Equal(v.configCommits, []string{"new-config"}) ||
		userCommitted || !s.userFullSyncNeeded || s.configFullSyncNeeded {
		t.Fatalf("config/user convergence state = config %q commits=%v user committed %v resync=%v config-resync=%v",
			v.config, v.configCommits, userCommitted, s.userFullSyncNeeded, s.configFullSyncNeeded)
	}
	if s.lastUserHash != computeUserHash(latestUsers) || k.updateCalls != 1 {
		t.Fatal("the skipped stale users were applied over the newer local snapshot")
	}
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
	if !fullPoll || s.userFullSyncNeeded || !userCommitted || v.users != "latest-users" ||
		s.lastUserHash != computeUserHash(latestUsers) || k.updateCalls != 1 {
		t.Fatalf("authoritative user resync failed: full=%v pending=%v committed=%v etag=%q users=%v updates=%d",
			fullPoll, s.userFullSyncNeeded, userCommitted, v.users, s.lastUsers, k.updateCalls)
	}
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
