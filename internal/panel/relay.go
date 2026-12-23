package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// SB-RELAY-01 agent channel (relay.config.v1).
//
// The panel side implements this under
// POST /api/v2/server/machine/relay/{config,ack,traffic}, authenticated
// with the same machine_id + token pair as the other machine endpoints.
// Field names mirror the panel-side relay service contract verbatim —
// do not rename.

// RelayRule is one rule entry inside a relay.config.v1 document.
type RelayRule struct {
	RuleCode          string   `json:"rule_code"`
	Name              string   `json:"name"`
	Transport         string   `json:"transport"`
	ListenIP          string   `json:"listen_ip"`
	ListenPort        int      `json:"listen_port"`
	TargetType        string   `json:"target_type"` // NODE | MANUAL
	TargetNodeID      *int     `json:"target_node_id"`
	TargetHost        string   `json:"target_host"`
	TargetPort        int      `json:"target_port"`
	TargetResolveMode string   `json:"target_resolve_mode"`
	AllowlistCIDRs    []string `json:"allowlist_cidrs"`
	MaxConnections    int      `json:"max_connections"`
	UDPMaxSessions    int      `json:"udp_max_sessions"`
	UDPIdleTimeoutSec int      `json:"udp_idle_timeout_sec"`
	DrainTimeoutSec   int      `json:"drain_timeout_sec"`
	BufferBytes       int      `json:"buffer_bytes"`
	RateInBps         *int64   `json:"rate_in_bps"`
	RateOutBps        *int64   `json:"rate_out_bps"`
	BurstBytes        *int64   `json:"burst_bytes"`
}

// RelayDocument is the full config document the panel publishes per
// version (Outbox pattern: monotonically increasing version, whole
// document every time, rollback = old content at a new higher version).
type RelayDocument struct {
	Protocol      string      `json:"protocol"`
	MachineID     int         `json:"machine_id"`
	RelayEnabled  bool        `json:"relay_enabled"`
	MachineStatus string      `json:"machine_status"` // ENABLED | DRAINING | DISABLED
	GeneratedAt   string      `json:"generated_at"`
	Version       int         `json:"version"`
	Rules         []RelayRule `json:"rules"`
}

// RelayConfigResponse is the relay/config endpoint payload. Config is
// null (and Version 0) when the panel has never published for this
// machine.
type RelayConfigResponse struct {
	Protocol  string         `json:"protocol"`
	MachineID int            `json:"machine_id"`
	Version   int            `json:"version"`
	Hash      *string        `json:"hash"`
	Config    *RelayDocument `json:"config"`
}

// RelayTrafficBatch is one immutable traffic batch. The panel derives
// batch_id = "{machine_id}:{rule_code}:{boot_id}:{seq}" from this
// struct's RuleCode, BootID and Seq fields (there is no rule_id field)
// and books each id exactly once, so a resent batch must keep its
// boot_id and seq.
type RelayTrafficBatch struct {
	RuleCode    string `json:"rule_code"`
	BootID      string `json:"boot_id"`
	Seq         int64  `json:"seq"`
	PeriodStart int64  `json:"period_start"`
	PeriodEnd   int64  `json:"period_end"`
	BytesIn     int64  `json:"bytes_in"`
	BytesOut    int64  `json:"bytes_out"`
	Connections int64  `json:"connections"`
}

// RelayRejectedBatch names one batch the panel permanently refused
// (SB-ER-014, panel half): the agent drops exactly these batches from
// its pending queue and keeps everything else for resend.
type RelayRejectedBatch struct {
	RuleCode string `json:"rule_code"`
	BootID   string `json:"boot_id"`
	Seq      int64  `json:"seq"`
	Reason   string `json:"reason"` // unknown_rule | invalid_batch
}

// RelayTrafficResult mirrors the panel relay traffic ingest return value.
type RelayTrafficResult struct {
	Accepted        int                  `json:"accepted"`
	Duplicates      int                  `json:"duplicates"`
	Rejected        int                  `json:"rejected"`
	RejectedBatches []RelayRejectedBatch `json:"rejected_batches"`
}

// FetchRelayConfig pulls the machine's current published relay config.
func (c *Client) FetchRelayConfigContext(ctx context.Context) (*RelayConfigResponse, error) {
	resp, err := c.doRequestContext(ctx, "POST", "/api/v2/server/machine/relay/config", nil, "")
	if err != nil {
		return nil, fmt.Errorf("relay config: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay config status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	var out RelayConfigResponse
	if err := decodeStrictJSONLimited(resp.Body, &out, maxPanelResponseBytes); err != nil {
		return nil, fmt.Errorf("decode relay config: %w", err)
	}
	if err := c.validateRelayConfigResponse(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

const relayConfigProtocol = "relay.config.v1"

// validateRelayConfigResponse checks a relay config response for internal
// consistency before the document reaches the relay manager (F-N-24-18):
// the protocol must be the relay config protocol, the machine identity
// must match this client, envelope and document versions must agree, and
// a published document must carry its content hash. A response with no
// document (nothing published yet) is valid as-is.
func (c *Client) validateRelayConfigResponse(out *RelayConfigResponse) error {
	if out.Protocol != "" && out.Protocol != relayConfigProtocol {
		return fmt.Errorf("relay config: unexpected protocol %q", out.Protocol)
	}
	if c.machineID > 0 && out.MachineID != 0 && out.MachineID != c.machineID {
		return fmt.Errorf("relay config: machine_id %d does not match this machine %d", out.MachineID, c.machineID)
	}
	if out.Config == nil {
		return nil
	}
	doc := out.Config
	if doc.Protocol != "" && doc.Protocol != relayConfigProtocol {
		return fmt.Errorf("relay config: unexpected document protocol %q", doc.Protocol)
	}
	if out.Protocol != "" && doc.Protocol != "" && out.Protocol != doc.Protocol {
		return fmt.Errorf("relay config: envelope protocol %q contradicts document protocol %q", out.Protocol, doc.Protocol)
	}
	if c.machineID > 0 && doc.MachineID != 0 && doc.MachineID != c.machineID {
		return fmt.Errorf("relay config: document machine_id %d does not match this machine %d", doc.MachineID, c.machineID)
	}
	if out.MachineID != 0 && doc.MachineID != 0 && out.MachineID != doc.MachineID {
		return fmt.Errorf("relay config: envelope machine_id %d contradicts document machine_id %d", out.MachineID, doc.MachineID)
	}
	if out.Version != 0 && doc.Version != 0 && out.Version != doc.Version {
		return fmt.Errorf("relay config: envelope version %d contradicts document version %d", out.Version, doc.Version)
	}
	if out.Hash == nil || strings.TrimSpace(*out.Hash) == "" {
		return fmt.Errorf("relay config: published document without hash")
	}
	seen := make(map[string]bool, len(doc.Rules))
	for i := range doc.Rules {
		if err := validateRelayRule(&doc.Rules[i], seen); err != nil {
			return err
		}
	}
	return nil
}

// validateRelayRule checks one relay rule's addressing fields (F-N-24-19).
// Rules define listen sockets and forwarding targets, so a malformed or
// hostile rule must be refused at decode time, not at apply time.
func validateRelayRule(r *RelayRule, seen map[string]bool) error {
	if strings.TrimSpace(r.RuleCode) == "" {
		return fmt.Errorf("relay rule: empty rule_code")
	}
	if seen[r.RuleCode] {
		return fmt.Errorf("relay rule %s: duplicate rule_code", r.RuleCode)
	}
	seen[r.RuleCode] = true
	if r.ListenPort < 1 || r.ListenPort > 65535 {
		return fmt.Errorf("relay rule %s: listen_port %d out of range", r.RuleCode, r.ListenPort)
	}
	if r.TargetPort < 1 || r.TargetPort > 65535 {
		return fmt.Errorf("relay rule %s: target_port %d out of range", r.RuleCode, r.TargetPort)
	}
	if r.ListenIP != "" && net.ParseIP(r.ListenIP) == nil {
		return fmt.Errorf("relay rule %s: invalid listen_ip %q", r.RuleCode, r.ListenIP)
	}
	for _, cidr := range r.AllowlistCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("relay rule %s: invalid allowlist cidr %q", r.RuleCode, cidr)
		}
	}
	if r.TargetType == "MANUAL" && strings.TrimSpace(r.TargetHost) == "" {
		return fmt.Errorf("relay rule %s: MANUAL target without target_host", r.RuleCode)
	}
	if r.TargetHost != "" && net.ParseIP(r.TargetHost) == nil &&
		(strings.ContainsAny(r.TargetHost, " \t\r\n/\\") || strings.Contains(r.TargetHost, "://")) {
		return fmt.Errorf("relay rule %s: invalid target_host %q", r.RuleCode, r.TargetHost)
	}
	return nil
}

// PostRelayAck persists the apply result for one config version. The
// panel rejects unknown versions (422) and hash mismatches (applied is
// recorded as false with the machine's relay_last_error set).
func (c *Client) PostRelayAckContext(ctx context.Context, version int, hash string, applied bool, errText string) error {
	payload := map[string]interface{}{
		"version": version,
		"applied": applied,
	}
	if hash != "" {
		payload["hash"] = hash
	}
	if errText != "" {
		payload["error"] = errText
	}
	return c.postJSONContext(ctx, "/api/v2/server/machine/relay/ack", payload)
}

// PostRelayTraffic submits traffic batches (max 500 per call, enforced
// locally and panel-side) and returns the ingest counters. Callers
// with larger queues chunk before calling (the relay manager sends
// 500-batch chunks); an oversized single call is rejected locally
// instead of bouncing off the panel as a whole-batch refusal.
func (c *Client) PostRelayTrafficContext(ctx context.Context, batches []RelayTrafficBatch) (*RelayTrafficResult, error) {
	if len(batches) == 0 {
		return &RelayTrafficResult{}, nil
	}
	if len(batches) > 500 {
		return nil, fmt.Errorf("relay traffic: %d batches exceeds the per-call limit of 500", len(batches))
	}
	payload := map[string]interface{}{"batches": batches}
	c.injectAuth(payload)
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal relay traffic: %w", err)
	}
	resp, err := c.doRequestContext(ctx, "POST", "/api/v2/server/machine/relay/traffic", body, "")
	if err != nil {
		return nil, fmt.Errorf("relay traffic: %w", err)
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay traffic status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	var envelope struct {
		Status string             `json:"status"`
		Data   RelayTrafficResult `json:"data"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read relay traffic result: %w", err)
	}
	// F-N-24-26 (bare-form coverage): the bare result object must be
	// detected by shape, not by envelope decode failure — a bare
	// {"accepted":...} document unmarshals into the envelope struct
	// without error (unknown fields are ignored) and previously
	// returned all-zero counters. Enveloped responses are then
	// checked for status=error (F-N-24-20, below).
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(raw, &shape); err != nil {
		return nil, fmt.Errorf("decode relay traffic result: %w", err)
	}
	_, hasStatus := shape["status"]
	_, hasData := shape["data"]
	if !hasStatus && !hasData {
		var bare RelayTrafficResult
		if err := json.Unmarshal(raw, &bare); err != nil {
			return nil, fmt.Errorf("decode relay traffic result: %w", err)
		}
		return &bare, nil
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("decode relay traffic result: %w", err)
	}
	// F-N-24-20: an HTTP 200 envelope can still carry status=error;
	// returning zero counters as if the batch had been booked would
	// make callers drop traffic the panel in fact refused.
	if envelope.Status != "success" {
		return nil, fmt.Errorf("relay traffic rejected by panel: status %q", envelope.Status)
	}
	return &envelope.Data, nil
}
