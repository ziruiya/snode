package controlplane

import (
	"context"
	"fmt"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/nlog"
	"github.com/ziruiya/xboard-node/internal/panel"
)

// MachinePanelControlPlane implements ControlPlane for a single node running
// under the machine orchestrator. REST calls go through a per-node panel.Client
// with machine-level auth; WS events are delivered via an externally-managed
// PushClient supplied by the machine WS mux.
type MachinePanelControlPlane struct {
	client *panel.Client
	kcfg   config.KernelConfig
	push   PushClient // virtual push client from WS mux (may be nil)

	registerFn func(statuses chan<- StatusChange) *NodeMailbox
}

// NewMachinePanelControlPlane creates a per-node control plane for machine mode.
// push may be nil if WS is unavailable.
// registerFn is called during Initial() to wire machine mailbox access and status
// updates into the service loop. It may be nil when WS is not used.
func NewMachinePanelControlPlane(
	client *panel.Client,
	kcfg config.KernelConfig,
	push PushClient,
	registerFn func(statuses chan<- StatusChange) *NodeMailbox,
) *MachinePanelControlPlane {
	return &MachinePanelControlPlane{
		client:     client,
		kcfg:       kcfg,
		push:       push,
		registerFn: registerFn,
	}
}

func (p *MachinePanelControlPlane) SupportsPolling() bool       { return true }
func (p *MachinePanelControlPlane) SupportsDiscovery() bool     { return false }
func (p *MachinePanelControlPlane) SupportsReporting() bool     { return true }
func (p *MachinePanelControlPlane) SupportsDeviceReports() bool { return p.push != nil }

// Initial fetches the per-node REST snapshot. The metricsFn and events
// parameters are intentionally unused (F-N-05-11): in machine mode the
// orchestrator owns the shared WS connection, metrics and event fan-out,
// so there is nothing per-node to wire them to. They are part of the
// Source interface signature; statuses is the one channel Initial does
// consume, via registerFn. Do not read the blank parameters as a missing
// metrics/event hookup.
func (p *MachinePanelControlPlane) Initial(
	ctx context.Context,
	_ func() map[string]interface{},
	_ chan<- Event,
	statuses chan<- StatusChange,
) (Bootstrap, error) {
	// In machine mode the orchestrator handles the shared WS handshake, but each
	// node service still needs one initial REST snapshot so newly discovered nodes
	// can start immediately instead of waiting for a subsequent WS full-sync.
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Bootstrap{}, err
	}
	hs, err := p.client.HandshakeContext(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return Bootstrap{}, ctx.Err()
		}
		nlog.Core().Debug("machine node handshake skipped, using REST", "error", err)
	}

	bootstrap := Bootstrap{}
	if hs != nil {
		bootstrap.PushInterval = hs.Settings.PushInterval
		bootstrap.PullInterval = hs.Settings.PullInterval
	}

	if err := ctx.Err(); err != nil {
		return Bootstrap{}, err
	}
	configSnapshot, err := p.client.GetConfigContext(ctx)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial config: %w", err)
	}
	if configSnapshot == nil {
		return Bootstrap{}, fmt.Errorf("machine initial config is nil")
	}
	if err := ctx.Err(); err != nil {
		return Bootstrap{}, err
	}
	users, err := p.client.GetUsersWithRevisionContext(ctx, &bootstrap.UserRevision)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial users: %w", err)
	}
	bootstrap.Config, err = model.NodeSpecFromPanelValidated(configSnapshot, p.kcfg)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial config normalize: %w", err)
	}
	bootstrap.ConfigRevision = configSnapshot.StateRevision
	bootstrap.Users = model.UserSpecsFromPanel(users)

	// Register mailbox access after the initial snapshot is prepared, so the
	// Service can start the kernel immediately and only then drain coalesced WS
	// state from the machine mailbox.
	if p.push != nil {
		if p.registerFn != nil {
			bootstrap.Mailbox = p.registerFn(statuses)
		}
		bootstrap.Push = p.push
	}

	return bootstrap, nil
}

func (p *MachinePanelControlPlane) Poll(ctx context.Context) (Snapshot, error) {
	snapshot, err := pollPanelSnapshot(ctx, p.client, p.kcfg)
	if err != nil {
		return Snapshot{}, fmt.Errorf("machine %w", err)
	}
	return snapshot, nil
}

func (p *MachinePanelControlPlane) Discover(
	ctx context.Context,
	metricsFn func() map[string]interface{},
	events chan<- Event,
	statuses chan<- StatusChange,
) (PushClient, error) {
	return nil, nil
}

func (p *MachinePanelControlPlane) Report(payload ReportPayload) error {
	return p.client.ReportContext(payload.Context,
		payload.Traffic, payload.Alive, payload.Online,
		payload.CPU, payload.Mem, payload.Swap, payload.Disk,
		payload.Metrics,
		toPanelBatchMeta(payload.TrafficBatch),
	)
}

// ReportDevices sends through the mux-owned push client (p.push), the
// same field SupportsDeviceReports reports on (F-N-05-12). The caller-
// supplied push argument is deliberately ignored: gating on one client
// while sending on another made the declared capability and the actual
// send path disagree (declared unsupported yet sending, or declared
// supported yet silently dropping when the argument was nil).
func (p *MachinePanelControlPlane) ReportDevices(_ PushClient, devices map[int][]string) {
	if p.push != nil {
		p.push.SendDeviceReport(devices)
	}
}

func (p *MachinePanelControlPlane) Metrics() APIMetrics {
	api := p.client.SnapshotMetrics()
	return APIMetrics{Success: api.Success, Failure: api.Failure}
}
