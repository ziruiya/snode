package controlplane

import (
	"sync"

	"github.com/ziruiya/xboard-node/internal/model"
)

// MailboxState is the coalesced snapshot drained from a NodeMailbox.
type MailboxState struct {
	Events         []Event
	Config         *model.NodeSpec
	Users          []model.UserSpec
	DeviceUsers    map[int][]string
	HasConfig      bool
	HasUsers       bool
	HasDevices     bool
	NeedsReconcile bool
}

// NodeMailbox buffers WS events for a machine-mode node service that is not
// yet ready to process them. Events are coalesced (latest-wins) and drained
// as a single snapshot once the service marks the mailbox as ready.
type NodeMailbox struct {
	events           []Event
	mu               sync.Mutex
	ready            bool
	config           *model.NodeSpec
	users            []model.UserSpec
	deviceUsers      map[int][]string
	dirtyConfig      bool
	dirtyUsers       bool
	dirtyDevices     bool
	needsReconcile   bool
	hasFullUserState bool
	notifyCh         chan struct{}
}

func NewNodeMailbox() *NodeMailbox {
	return &NodeMailbox{notifyCh: make(chan struct{}, 1)}
}

func (m *NodeMailbox) MarkReady() {
	m.mu.Lock()
	m.ready = true
	m.mu.Unlock()
	m.notify()
}

// SeedBaseline initializes the mailbox from the REST startup snapshot.
func (m *NodeMailbox) SeedBaseline(users []model.UserSpec, config *model.NodeSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if users != nil && !m.hasFullUserState {
		m.users = cloneUsers(users)
		m.hasFullUserState = true
	}
	if config != nil && m.config == nil {
		m.config = cloneNodeSpec(config)
	}
}

// SyncBaseline replaces the stored full-state baseline with a set the
// service has just applied from an authoritative REST snapshot
// (NODE-011). SeedBaseline only ever ran at startup, so after a REST
// reconciliation removed a user, the mailbox kept merging later WS
// deltas into the stale baseline and the drained full set wrote the
// removed user's authorization back into the kernel.
//
// If a WS-driven update is still waiting to drain it may be newer
// than the snapshot: the baseline is then left untouched and a
// reconcile is requested, so the drain is followed by a fresh REST
// snapshot that re-orders the two sources by panel state.
func (m *NodeMailbox) SyncBaseline(users []model.UserSpec, config *model.NodeSpec) {
	m.mu.Lock()
	changed := false
	if users != nil {
		if m.dirtyUsers {
			if !m.needsReconcile {
				m.needsReconcile = true
				changed = true
			}
		} else {
			m.users = cloneUsers(users)
			m.hasFullUserState = true
		}
	}
	if config != nil {
		if m.dirtyConfig {
			// Mirror the users branch: a pending WS config may be
			// newer than this REST snapshot, so keep it — but a
			// reconcile must follow the drain so the two sources
			// are re-ordered by a fresh authoritative snapshot.
			if !m.needsReconcile {
				m.needsReconcile = true
				changed = true
			}
		} else {
			m.config = cloneNodeSpec(config)
		}
	}
	m.mu.Unlock()

	if changed {
		m.notify()
	}
}

func (m *NodeMailbox) Apply(event Event) {
	m.mu.Lock()
	changed := false

	switch {
	case (event.Session != 0 || event.StateRevision != nil || event.BaseRevision != nil) &&
		(event.Type == EventSyncConfig || event.Type == EventSyncUsers || event.Type == EventSyncUserDelta):
		// Preserve wire order through the service's commit point. Bound the
		// backlog while the service is starting or applying a snapshot.
		if len(m.events) == 256 {
			m.events = nil
			m.needsReconcile = true
		}
		event.Config = cloneNodeSpec(event.Config)
		event.Users = cloneUsers(event.Users)
		event.DeltaUsers = cloneUsers(event.DeltaUsers)
		event.DeviceUsers = cloneDeviceUsers(event.DeviceUsers)
		m.events = append(m.events, event)
		changed = true
	case event.Type == EventSyncConfig:
		if event.Config != nil {
			m.config = cloneNodeSpec(event.Config)
			m.dirtyConfig = true
			changed = true
		}
	case event.Type == EventSyncUsers:
		if event.Users != nil {
			m.users = cloneUsers(event.Users)
			m.dirtyUsers = true
			m.hasFullUserState = true
			changed = true
		}
	case event.Type == EventSyncDevices:
		if event.DeviceUsers != nil {
			m.deviceUsers = cloneDeviceUsers(event.DeviceUsers)
			m.dirtyDevices = true
			changed = true
		}
	case event.Type == EventSyncUserDelta:
		// Legacy deltas carry no base revision, even with a full local baseline.
		m.needsReconcile = true
		changed = true
	default:
		// Unknown event types must not be silently dropped: the local
		// state may be stale, so request a reconcile and wake the
		// service loop instead of running on old config/users forever.
		m.needsReconcile = true
		changed = true
	}
	m.mu.Unlock()

	if changed {
		m.notify()
	}
}

func (m *NodeMailbox) notify() {
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
}

func (m *NodeMailbox) NotifyCh() <-chan struct{} { return m.notifyCh }

func (m *NodeMailbox) DrainIfReady() MailboxState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return MailboxState{}
	}
	state := MailboxState{NeedsReconcile: m.needsReconcile, Events: m.events}
	m.events = nil
	if m.dirtyConfig && m.config != nil {
		state.Config = cloneNodeSpec(m.config)
		state.HasConfig = true
		m.dirtyConfig = false
	}
	if m.dirtyUsers {
		state.Users = cloneUsers(m.users)
		state.HasUsers = true
		m.dirtyUsers = false
	}
	if m.dirtyDevices && m.deviceUsers != nil {
		state.DeviceUsers = cloneDeviceUsers(m.deviceUsers)
		state.HasDevices = true
		m.dirtyDevices = false
	}
	m.needsReconcile = false
	return state
}

func cloneNodeSpec(spec *model.NodeSpec) *model.NodeSpec {
	if spec == nil {
		return nil
	}
	clone := *spec
	if spec.NetworkSettings != nil {
		clone.NetworkSettings = make(map[string]interface{}, len(spec.NetworkSettings))
		for k, v := range spec.NetworkSettings {
			clone.NetworkSettings[k] = cloneAnyValue(v)
		}
	}
	if spec.TLSSettings != nil {
		clone.TLSSettings = make(map[string]interface{}, len(spec.TLSSettings))
		for k, v := range spec.TLSSettings {
			clone.TLSSettings[k] = cloneAnyValue(v)
		}
	}
	if spec.Routes != nil {
		clone.Routes = make([]model.RouteRule, len(spec.Routes))
		for i, route := range spec.Routes {
			copied := route
			if route.Match != nil {
				copied.Match = append([]string(nil), route.Match...)
			}
			clone.Routes[i] = copied
		}
	}
	if spec.CustomOutbounds != nil {
		clone.CustomOutbounds = make([]model.OutboundConfig, len(spec.CustomOutbounds))
		for i, outbound := range spec.CustomOutbounds {
			copied := outbound
			if outbound.Settings != nil {
				copied.Settings = make(map[string]any, len(outbound.Settings))
				for k, v := range outbound.Settings {
					copied.Settings[k] = cloneAnyValue(v)
				}
			}
			clone.CustomOutbounds[i] = copied
		}
	}
	if spec.CustomRoutes != nil {
		clone.CustomRoutes = make([]map[string]any, len(spec.CustomRoutes))
		for i, route := range spec.CustomRoutes {
			if route == nil {
				continue
			}
			copied := make(map[string]any, len(route))
			for k, v := range route {
				copied[k] = cloneAnyValue(v)
			}
			clone.CustomRoutes[i] = copied
		}
	}
	if spec.CustomRouteRules != nil {
		clone.CustomRouteRules = make([]model.CustomRouteRule, len(spec.CustomRouteRules))
		for i, rule := range spec.CustomRouteRules {
			copied := rule
			copied.Match.Domains = append([]string(nil), rule.Match.Domains...)
			copied.Match.DomainSuffixes = append([]string(nil), rule.Match.DomainSuffixes...)
			copied.Match.IPCIDRs = append([]string(nil), rule.Match.IPCIDRs...)
			copied.Match.Ports = append([]string(nil), rule.Match.Ports...)
			copied.Match.Networks = append([]string(nil), rule.Match.Networks...)
			copied.Match.SourceCIDRs = append([]string(nil), rule.Match.SourceCIDRs...)
			copied.Match.SourcePorts = append([]string(nil), rule.Match.SourcePorts...)
			clone.CustomRouteRules[i] = copied
		}
	}
	if spec.CertConfig != nil {
		certCopy := *spec.CertConfig
		if spec.CertConfig.DNSEnv != nil {
			certCopy.DNSEnv = make(map[string]string, len(spec.CertConfig.DNSEnv))
			for k, v := range spec.CertConfig.DNSEnv {
				certCopy.DNSEnv[k] = v
			}
		}
		clone.CertConfig = &certCopy
	}
	if spec.Multiplex != nil {
		muxCopy := *spec.Multiplex
		if spec.Multiplex.Brutal != nil {
			brutalCopy := *spec.Multiplex.Brutal
			muxCopy.Brutal = &brutalCopy
		}
		clone.Multiplex = &muxCopy
	}
	return &clone
}

// cloneAnyValue deep-copies JSON-shaped values (nested maps and
// slices) so a cloned NodeSpec shares no mutable backing storage with
// the original. Scalars are returned as-is.
func cloneAnyValue(v any) any {
	switch value := v.(type) {
	case map[string]any:
		copied := make(map[string]any, len(value))
		for k, elem := range value {
			copied[k] = cloneAnyValue(elem)
		}
		return copied
	case []any:
		copied := make([]any, len(value))
		for i, elem := range value {
			copied[i] = cloneAnyValue(elem)
		}
		return copied
	case []string:
		return append([]string(nil), value...)
	default:
		return v
	}
}

func cloneUsers(users []model.UserSpec) []model.UserSpec {
	if users == nil {
		return nil
	}
	cloned := make([]model.UserSpec, len(users))
	copy(cloned, users)
	return cloned
}

func cloneDeviceUsers(devices map[int][]string) map[int][]string {
	if devices == nil {
		return nil
	}
	cloned := make(map[int][]string, len(devices))
	for uid, ips := range devices {
		dup := make([]string, len(ips))
		copy(dup, ips)
		cloned[uid] = dup
	}
	return cloned
}
