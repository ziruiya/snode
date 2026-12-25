package model

import "github.com/ziruiya/xboard-node/internal/config"

type NodeSpec struct {
	Protocol        string
	ListenIP        string
	ServerPort      int
	Network         string
	NetworkSettings map[string]any
	Routes          []RouteRule

	KernelType       string
	KernelLogLevel   string
	CustomOutbounds  []OutboundConfig
	CustomRoutes     []map[string]any
	CustomRouteRules []CustomRouteRule
	CertConfig       *config.CertConfig
	AutoTLS          bool
	Domain           string

	Cipher    string
	Plugin    string
	PluginOpt string
	ServerKey string

	TLS         int
	Flow        string
	Decryption  string
	TLSSettings map[string]any

	Host       string
	ServerName string

	Version      int
	UpMbps       int
	DownMbps     int
	Obfs         string
	ObfsPassword string

	CongestionControl string
	PaddingScheme     string
	Transport         string
	TrafficPattern    string

	Multiplex           *MultiplexConfig
	AcceptProxyProtocol bool
}

type OutboundConfig struct {
	Tag      string
	Protocol string
	Settings map[string]any
	ProxyTag string
}

type RouteRule struct {
	ID          int
	Match       []string
	Action      string
	ActionValue string
}

type MultiplexConfig struct {
	Enabled        bool
	Protocol       string
	MaxConnections int
	MinStreams     int
	MaxStreams     int
	Padding        bool
	Brutal         *BrutalConfig
}

type BrutalConfig struct {
	Enabled  bool
	UpMbps   int
	DownMbps int
}

type UserSpec struct {
	ID          int
	UUID        string
	SpeedLimit  int
	DeviceLimit int
	// SpeedLimitBps is the governance effective limit in bytes/sec
	// (SB-GOV speed_limit_bps protocol field); 0 = not governed.
	SpeedLimitBps int64
}

// EffectiveSpeedBps returns the user's speed limit in bytes/sec.
// The governance bps field wins when present; otherwise the legacy
// Mbps field converts as Mbps * 1,000,000 / 8 (the long-standing
// agent semantics). 0 means unlimited.
func (u UserSpec) EffectiveSpeedBps() int64 {
	if u.SpeedLimitBps > 0 {
		return u.SpeedLimitBps
	}
	if u.SpeedLimit > 0 {
		return int64(u.SpeedLimit) * 1_000_000 / 8
	}
	// F-N-23-12 (fail-closed): a negative value in either field is a
	// malformed limit sent by the panel, not "no limit". Previously it
	// silently degraded to 0 == unlimited, bypassing the speed limit.
	// When no positive limit survives, clamp to the minimum positive
	// rate (1 byte/sec) instead of unlimited. A positive field still
	// wins above, so a negative governance field cannot widen a valid
	// legacy limit either.
	if u.SpeedLimitBps < 0 || u.SpeedLimit < 0 {
		return 1
	}
	return 0
}

func (n *NodeSpec) GetProxyProtocol() bool {
	if n == nil {
		return false
	}
	if n.AcceptProxyProtocol {
		return true
	}
	if n.NetworkSettings != nil {
		if v, ok := n.NetworkSettings["acceptProxyProtocol"]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

func cloneAnyMap(src map[string]any) map[string]any {
	// Nil/empty distinction (F-N-23-14; R2-P3-034 out-of-scope
	// item 2, wave7-t2c, corrected wording): a nil source clones to
	// nil, but an empty non-nil source clones to an empty non-nil
	// collection — the same rule the deep-clone path applies to
	// nested maps/slices, so no clone path silently collapses an
	// explicitly-empty collection to nil.
	if src == nil {
		return nil
	}
	if len(src) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = deepCloneAnyValue(v)
	}
	return out
}

// deepCloneAnyValue copies nested containers so the clone shares no
// mutable storage with the source (F-N-23-13: cloneAnyMap was a shallow
// copy, so nested maps/slices in NetworkSettings, TLSSettings and
// outbound Settings aliased the panel-side originals).
func deepCloneAnyValue(v any) any {
	switch value := v.(type) {
	case map[string]any:
		if value == nil {
			return nil
		}
		out := make(map[string]any, len(value))
		for k, item := range value {
			out[k] = deepCloneAnyValue(item)
		}
		return out
	case []any:
		if value == nil {
			return nil
		}
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = deepCloneAnyValue(item)
		}
		return out
	case []map[string]any:
		return cloneMapSlice(value)
	case []string:
		return cloneStringSlice(value)
	default:
		return v
	}
}

func cloneMapSlice(src []map[string]any) []map[string]any {
	if src == nil {
		return nil
	}
	if len(src) == 0 {
		return []map[string]any{}
	}
	out := make([]map[string]any, 0, len(src))
	for _, item := range src {
		out = append(out, cloneAnyMap(item))
	}
	return out
}

func cloneStringSlice(src []string) []string {
	if src == nil {
		return nil
	}
	if len(src) == 0 {
		return []string{}
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}
