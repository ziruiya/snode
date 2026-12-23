package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ziruiya/xboard-node/internal/nlog"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type Config struct {
	InstanceID string        `yaml:"-"`
	Panel      PanelConfig   `yaml:"panel"`
	Node       NodeConfig    `yaml:"node"`
	Kernel     KernelConfig  `yaml:"kernel"`
	Log3       Log3Config    `yaml:"log3"`
	Cert       CertConfig    `yaml:"cert"`
	Log        LogConfig     `yaml:"log"`
	Runtime    RuntimeConfig `yaml:"runtime"`
	WS         WSConfig      `yaml:"ws"`
	// Standalone enables a local-only node that never contacts the panel.
	Standalone *StandaloneConfig `yaml:"standalone,omitempty"`
	// HealthPort enables a lightweight HTTP health-check endpoint on the
	// given port (e.g. 65530), bound to 127.0.0.1 only. 0 = disabled (default).
	HealthPort int `yaml:"health_port"`
	// Nodes enables multi-node mode. When set, Panel.NodeID is ignored and
	// one service instance is started per entry. All entries share the same
	// panel URL/token, kernel type, log settings and runtime tuning.
	Nodes []NodeEntry `yaml:"nodes,omitempty"`

	// Machine enables machine mode: a single process manages all nodes
	// bound to this machine on the panel. Nodes are discovered dynamically
	// via GET /api/v2/server/machine/nodes. When set, Panel.NodeID, Nodes
	// and Panel.Token are ignored; the machine token is used instead.
	Machine *MachineConfig `yaml:"machine,omitempty"`
}

// MachineConfig identifies this process as a panel-managed machine that
// dynamically discovers and runs all nodes bound to it.
type MachineConfig struct {
	MachineID           int    `yaml:"machine_id"`
	Token               string `yaml:"token"`
	TokenEnv            string `yaml:"token_env,omitempty"`
	DiagnosticsASNTable string `yaml:"diagnostics_asn_table,omitempty"`
}

// NodeEntry describes a single node in multi-node mode.
type NodeEntry struct {
	NodeID   int    `yaml:"node_id"`
	NodeType string `yaml:"node_type,omitempty"`
	// Kernel allows per-node overrides (e.g. config_dir). nil = inherit global.
	Kernel *KernelOverride `yaml:"kernel,omitempty"`
	// Cert allows per-node certificate overrides. nil = inherit global.
	Cert *CertConfig `yaml:"cert,omitempty"`
}

// KernelOverride holds the subset of KernelConfig that is useful to override
// per-node. Only non-zero fields replace the global value.
type KernelOverride struct {
	ConfigDir    string `yaml:"config_dir,omitempty"`
	GeoDataDir   string `yaml:"geo_data_dir,omitempty"`
	LogLevel     string `yaml:"log_level,omitempty"`
	CustomConfig string `yaml:"custom_config,omitempty"`
}

// RuntimeConfig tunes Go runtime memory behaviour.
// These knobs let operators trade CPU against memory on constrained machines
// without recompiling.
//
// Example (config.yml):
//
//	runtime:
//	  gomemlimit: "30MiB"   # soft RSS cap; GC becomes more aggressive above this
//	  gogc: 50              # halve GC target → lower peak RSS, slightly more CPU
type RuntimeConfig struct {
	// GoMemLimit is a human-readable soft memory limit passed to runtime/debug.SetMemoryLimit.
	// Valid suffixes: B, KiB, MiB, GiB, TiB.  Empty = no limit (default).
	// Recommended starting point: set to ~80% of the machine's available RAM.
	GoMemLimit string `yaml:"gomemlimit"`

	// GoGCPercent overrides GOGC (default 100).
	// Lower values (e.g. 50) trigger GC more often → lower memory, slightly higher CPU.
	// 0 means "use the default (100)".
	GoGCPercent int `yaml:"gogc"`
}

type PanelConfig struct {
	URL       string `yaml:"url"`
	Token     string `yaml:"token"`
	TokenEnv  string `yaml:"token_env,omitempty"`
	NodeID    int    `yaml:"node_id"`
	NodeType  string `yaml:"node_type"`
	MachineID int    `yaml:"-"`
}

type NodeConfig struct {
	PushInterval         int `yaml:"push_interval"`
	PullInterval         int `yaml:"pull_interval"`
	TrackInterval        int `yaml:"track_interval"`         // sec, default 10
	DeviceReportInterval int `yaml:"device_report_interval"` // sec, default 30
}

// WSConfig holds WebSocket client tuning options.
type WSConfig struct {
	StatusInterval    int `yaml:"status_interval"`    // node.status interval (sec), default 10
	HandshakeTimeout  int `yaml:"handshake_timeout"`  // WS handshake timeout (sec), default 15
	BackoffInitial    int `yaml:"backoff_initial"`    // initial reconnect delay (sec), default 1
	BackoffMax        int `yaml:"backoff_max"`        // max reconnect delay (sec), default 60
	DiscoveryInterval int `yaml:"discovery_interval"` // WS discovery interval (sec), default 300
}

type KernelConfig struct {
	Type      string `yaml:"type"` // "singbox" or "xray"
	ConfigDir string `yaml:"config_dir"`
	LogLevel  string `yaml:"log_level"`

	// GeoDataDir is the directory that contains GeoIP/GeoSite database files.
	// For sing-box: geoip.db and geosite.db (geoip2-format).
	// For xray:     geoip.dat and geosite.dat.
	// Defaults to config_dir when empty. You only need to set this if your
	// geo database files live somewhere other than config_dir.
	GeoDataDir string `yaml:"geo_data_dir"`

	// CustomOutbound adds outbound entries to the generated kernel config.
	// Each item is a raw kernel-native outbound object (sing-box or xray format).
	CustomOutbound []map[string]any `yaml:"custom_outbound"`

	// CustomRoute adds route rules to the generated kernel config.
	// Each item is a raw kernel-native route rule object.
	CustomRoute []map[string]any `yaml:"custom_route"`

	// CustomConfig is the path to a kernel-native config file (JSON or YAML)
	// that is deep-merged into the auto-generated config. This enables full
	// customization of dns, outbounds, endpoints, route, experimental, etc.
	// Compatible with the legacy OriginalPath format.
	CustomConfig string `yaml:"custom_config"`
}

type CertConfig struct {
	AutoTLS  bool   `yaml:"auto_tls"`
	Domain   string `yaml:"domain"`
	Email    string `yaml:"email"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	CertDir  string `yaml:"cert_dir"`
	HTTPPort int    `yaml:"http_port"` // port for HTTP-01 challenge (default: 80)

	// CertMode selects the TLS certificate strategy:
	//   ""       - auto-detect: if CertFile is set → file; if AutoTLS → http; else none
	//   "http"   - ACME HTTP-01 challenge (requires port 80)
	//   "dns"    - ACME DNS-01 challenge (requires DNSProvider + DNSEnv)
	//   "self"   - generate a self-signed certificate (valid 2 years)
	//   "file"   - use manually provided CertFile/KeyFile paths
	//   "content"- cert/key PEM provided directly in CertContent/KeyContent
	//   "none"   - no TLS
	CertMode string `yaml:"cert_mode"`

	// DNSProvider specifies the DNS provider for DNS-01 challenge.
	// Supported: "cloudflare", "alidns"
	DNSProvider string `yaml:"dns_provider"`

	// DNSEnv passes credentials to the DNS provider as key=value pairs.
	// Example for cloudflare: {"CF_API_TOKEN": "xxxx"}
	DNSEnv map[string]string `yaml:"dns_env"`

	// CertContent / KeyContent hold PEM-encoded certificate and private key.
	// Used when CertMode == "content" (e.g. panel pushes a cert directly).
	// The values are written to CertDir and then referenced as files by the kernel.
	CertContent string `yaml:"cert_content,omitempty"`
	KeyContent  string `yaml:"key_content,omitempty"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Output string `yaml:"output"`
}

type RootConfig struct {
	Instances []Config `yaml:"instances,omitempty"`
	Config    `yaml:",inline"`
}

func LoadRoot(path string) (*RootConfig, error) {
	rc := &RootConfig{}

	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, rc); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		if len(rc.Instances) == 0 {
			legacy := &Config{}
			if err := yaml.Unmarshal(data, legacy); err != nil {
				return nil, fmt.Errorf("parse legacy config: %w", err)
			}
			rc.Config = *legacy
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	// In multi-instance mode, top-level settings (log, kernel, node, ws, etc.)
	// serve as defaults that each instance inherits. Instance-level settings
	// take precedence over top-level ones.
	if len(rc.Instances) > 0 {
		if err := rc.Config.validateTimers(); err != nil {
			return nil, fmt.Errorf("invalid config defaults: %w", err)
		}
		for i := range rc.Instances {
			rc.Instances[i].inheritFrom(&rc.Config)
		}
	}

	// Derive default base directory from the config file's location so that
	// data (certs, sing-box cache, …) lives next to the config file when
	// config_dir is not explicitly set. This makes non-root / dev deployments
	// work without any extra configuration.
	baseDir := configBaseDir(path)

	rc.applyEnvOverrides()
	rc.resolveEnvRefs()

	// Compute stable instance IDs early — they're content-based (derived from
	// panel URL + machine/node ID), so reordering instances in the YAML doesn't
	// cause data-directory mix-ups. Must run before setDefaultsFrom which uses
	// InstanceID to derive per-instance config_dir.
	if err := rc.assignInstanceIDs(); err != nil {
		return nil, err
	}

	rc.setDefaultsFrom(baseDir)

	if err := rc.validateRoot(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return rc, nil
}

func (rc *RootConfig) applyEnvOverrides() {
	if len(rc.Instances) == 0 {
		rc.Config.applyEnvOverrides()
		return
	}
	for i := range rc.Instances {
		rc.Instances[i].applyEnvOverrides()
	}
}

func (rc *RootConfig) resolveEnvRefs() {
	if len(rc.Instances) == 0 {
		rc.Config.resolveEnvRefs()
		return
	}
	for i := range rc.Instances {
		rc.Instances[i].resolveEnvRefs()
	}
}

func (rc *RootConfig) setDefaultsFrom(baseDir string) {
	if len(rc.Instances) == 0 {
		rc.Config.setDefaultsFrom(baseDir)
		return
	}
	for i := range rc.Instances {
		instBase := baseDir
		// When multiple instances share the same base dir, derive a unique
		// sub-directory per instance to avoid config_dir collisions.
		// InstanceID is always populated by assignInstanceIDs() before this runs.
		if len(rc.Instances) > 1 && rc.Instances[i].Kernel.ConfigDir == "" {
			instBase = filepath.Join(baseDir, rc.Instances[i].InstanceID)
		}
		rc.Instances[i].setDefaultsFrom(instBase)
	}
}

// assignInstanceIDs computes a stable, content-based InstanceID for each
// instance that doesn't already have one. The ID is derived from the panel URL
// and machine/node ID, so reordering instances in the YAML file doesn't cause
// data directories to swap.
func (rc *RootConfig) assignInstanceIDs() error {
	for i := range rc.Instances {
		if rc.Instances[i].InstanceID != "" {
			continue
		}
		id, err := rc.Instances[i].AutoInstanceID()
		if err != nil {
			return fmt.Errorf("instances[%d]: %w", i, err)
		}
		rc.Instances[i].InstanceID = id
	}
	return nil
}

// configBaseDir resolves the canonical base directory from the config file path.
// This directory is used as the default for config_dir when not explicitly set,
// so that data (certs, sing-box cache, …) lives next to the config file.
func configBaseDir(configPath string) string {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return "/etc/snode"
	}
	return filepath.Dir(abs)
}

func (rc *RootConfig) validateRoot() error {
	if len(rc.Instances) == 0 {
		return rc.Config.validate()
	}
	seen := map[string]struct{}{}
	for i := range rc.Instances {
		// InstanceID is already computed by assignInstanceIDs().
		id := rc.Instances[i].InstanceID
		if err := rc.Instances[i].validate(); err != nil {
			return fmt.Errorf("instances[%d]: %w", i, err)
		}
		if _, ok := seen[id]; ok {
			return fmt.Errorf("instances[%d]: duplicate instance id %q", i, id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func (rc *RootConfig) NormalizeInstances() ([]*Config, error) {
	if len(rc.Instances) == 0 {
		id, err := rc.Config.AutoInstanceID()
		if err != nil {
			return nil, err
		}
		rc.Config.InstanceID = id
		return []*Config{&rc.Config}, nil
	}
	out := make([]*Config, 0, len(rc.Instances))
	for i := range rc.Instances {
		cfg := rc.Instances[i]
		if cfg.InstanceID == "" {
			id, err := cfg.AutoInstanceID()
			if err != nil {
				return nil, err
			}
			cfg.InstanceID = id
		}
		out = append(out, &cfg)
	}
	return out, nil
}

// Load reads configuration from a YAML file, then applies environment variable
// overrides. If the config file does not exist, a config is built entirely from
// environment variables (useful for Docker deployment with -e flags).
func Load(path string) (*Config, error) {
	cfg := &Config{}

	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	baseDir := configBaseDir(path)

	cfg.applyEnvOverrides()
	cfg.resolveEnvRefs()
	cfg.setDefaultsFrom(baseDir)

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

// envFirst returns the first non-empty value among the given env var names.
func envFirst(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

// applyEnvOverrides applies environment-variable overrides on top of the
// file configuration. The non-PANEL_* names (apiHost, apiKey, nodeID, ...)
// are legacy aliases kept deliberately for one release as documented in
// README.md ("Legacy environment names ... remain accepted as fallbacks
// for one release"); PANEL_* names take precedence because envFirst lists
// them first (F-N-04-28, frozen — removing the aliases would silently
// break deployments still using them).
func (c *Config) applyEnvOverrides() {
	if v := envFirst("PANEL_URL", "apiHost", "API_HOST"); v != "" {
		c.Panel.URL = v
	}
	if v := envFirst("PANEL_TOKEN", "apiKey", "API_KEY"); v != "" {
		c.Panel.Token = v
	}
	if v := envFirst("PANEL_NODE_ID", "nodeID", "NODE_ID"); v != "" {
		if id, err := strconv.Atoi(v); err == nil {
			c.Panel.NodeID = id
		} else {
			// F-N-04-29: a misspelled/non-numeric override must not fail
			// silently — the node would otherwise start with the file
			// value (or 0) and the operator gets no signal.
			fmt.Fprintf(os.Stderr, "warning: ignoring invalid PANEL_NODE_ID/nodeID value %q: %v\n", v, err)
		}
	}
	if v := envFirst("PANEL_NODE_TYPE", "nodeType", "NODE_TYPE"); v != "" {
		c.Panel.NodeType = v
	}
	if v := envFirst("PANEL_KERNEL", "kernel", "KERNEL_TYPE"); v != "" {
		c.Kernel.Type = v
	}
	if v := envFirst("certFile", "CERT_FILE"); v != "" {
		c.Cert.CertFile = v
	}
	if v := envFirst("keyFile", "KEY_FILE"); v != "" {
		c.Cert.KeyFile = v
	}
	if v := envFirst("PANEL_DOMAIN", "domain", "DOMAIN"); v != "" {
		c.Cert.Domain = v
		c.Cert.AutoTLS = true
	}
	if v := envFirst("logLevel", "LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
	if v := envFirst("MACHINE_ID"); v != "" {
		if id, err := strconv.Atoi(v); err == nil {
			if c.Machine == nil {
				c.Machine = &MachineConfig{}
			}
			c.Machine.MachineID = id
		} else {
			// F-N-04-30: same silent-drop problem as PANEL_NODE_ID — warn
			// instead of letting machine mode silently not engage.
			fmt.Fprintf(os.Stderr, "warning: ignoring invalid MACHINE_ID value %q: %v\n", v, err)
		}
	}
	if v := envFirst("MACHINE_TOKEN"); v != "" {
		if c.Machine == nil {
			c.Machine = &MachineConfig{}
		}
		c.Machine.Token = v
	}
}

func (c *Config) resolveEnvRefs() {
	if c.Panel.Token == "" && c.Panel.TokenEnv != "" {
		c.Panel.Token = os.Getenv(c.Panel.TokenEnv)
	}
	if c.Machine != nil && c.Machine.Token == "" && c.Machine.TokenEnv != "" {
		c.Machine.Token = os.Getenv(c.Machine.TokenEnv)
	}
}

// cloneStringMap returns an independent copy of m (nil stays nil).
// Used wherever a config is derived from another: sharing the map would
// let one instance's edits leak into its siblings and the parent
// (F-N-04-31 / F-N-04-42).
func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// cloneCustomList copies a []map[string]any list including each entry map,
// so derived configs do not share mutable entries with their source
// (F-N-04-31 / F-N-04-42). Values inside each map are kernel-native raw
// objects; nested containers are shared — the kernel config builders only
// read them, and the config layer never mutates below the entry map.
func cloneCustomList(in []map[string]any) []map[string]any {
	if in == nil {
		return nil
	}
	out := make([]map[string]any, len(in))
	for i, m := range in {
		if m == nil {
			continue
		}
		cp := make(map[string]any, len(m))
		for k, v := range m {
			cp[k] = v
		}
		out[i] = cp
	}
	return out
}

// inheritFrom copies non-zero fields from the parent config into c when c's
// corresponding field is zero-valued. This lets top-level settings serve as
// defaults for each instance in multi-instance configs.
// Fields that must be unique per instance (config_dir, cert_dir, instance_id)
// are intentionally excluded.
func (c *Config) inheritFrom(parent *Config) {
	// Log
	if c.Log.Level == "" {
		c.Log.Level = parent.Log.Level
	}
	if c.Log.Output == "" {
		c.Log.Output = parent.Log.Output
	}
	// Node intervals
	if c.Node.PushInterval == 0 {
		c.Node.PushInterval = parent.Node.PushInterval
	}
	if c.Node.PullInterval == 0 {
		c.Node.PullInterval = parent.Node.PullInterval
	}
	if c.Node.TrackInterval == 0 {
		c.Node.TrackInterval = parent.Node.TrackInterval
	}
	if c.Node.DeviceReportInterval == 0 {
		c.Node.DeviceReportInterval = parent.Node.DeviceReportInterval
	}
	// WS
	if c.WS.StatusInterval == 0 {
		c.WS.StatusInterval = parent.WS.StatusInterval
	}
	if c.WS.HandshakeTimeout == 0 {
		c.WS.HandshakeTimeout = parent.WS.HandshakeTimeout
	}
	if c.WS.BackoffInitial == 0 {
		c.WS.BackoffInitial = parent.WS.BackoffInitial
	}
	if c.WS.BackoffMax == 0 {
		c.WS.BackoffMax = parent.WS.BackoffMax
	}
	if c.WS.DiscoveryInterval == 0 {
		c.WS.DiscoveryInterval = parent.WS.DiscoveryInterval
	}
	// Runtime
	if c.Runtime.GoGCPercent == 0 {
		c.Runtime.GoGCPercent = parent.Runtime.GoGCPercent
	}
	if c.Runtime.GoMemLimit == "" {
		c.Runtime.GoMemLimit = parent.Runtime.GoMemLimit
	}
	// Kernel (NOT config_dir — each instance needs unique dir)
	if c.Kernel.Type == "" {
		c.Kernel.Type = parent.Kernel.Type
	}
	if c.Kernel.LogLevel == "" {
		c.Kernel.LogLevel = parent.Kernel.LogLevel
	}
	if c.Kernel.GeoDataDir == "" {
		c.Kernel.GeoDataDir = parent.Kernel.GeoDataDir
	}
	if c.Kernel.CustomConfig == "" {
		c.Kernel.CustomConfig = parent.Kernel.CustomConfig
	}
	if len(c.Kernel.CustomOutbound) == 0 {
		c.Kernel.CustomOutbound = cloneCustomList(parent.Kernel.CustomOutbound)
	}
	if len(c.Kernel.CustomRoute) == 0 {
		c.Kernel.CustomRoute = cloneCustomList(parent.Kernel.CustomRoute)
	}
	// Cert (NOT cert_dir — derived from config_dir later)
	// F-N-04-32: capture the child's OWN explicit cert choice before any
	// inheritance below mutates c.Cert. The AutoTLS guard at the end of
	// this function must judge the child's explicit configuration, not
	// values it just inherited from the parent (previously the guard was
	// computed after inheritance, so a child that merely inherited a
	// cert_mode from the parent counted as "explicitly configured" and
	// never inherited the parent's AutoTLS).
	childHasCertConfig := c.Cert.CertMode != "" || c.Cert.CertFile != "" || c.Cert.CertContent != ""
	if c.Cert.CertMode == "" {
		c.Cert.CertMode = parent.Cert.CertMode
	}
	if c.Cert.Domain == "" {
		c.Cert.Domain = parent.Cert.Domain
	}
	if c.Cert.Email == "" {
		c.Cert.Email = parent.Cert.Email
	}
	if c.Cert.CertFile == "" {
		c.Cert.CertFile = parent.Cert.CertFile
	}
	if c.Cert.KeyFile == "" {
		c.Cert.KeyFile = parent.Cert.KeyFile
	}
	if c.Cert.DNSProvider == "" {
		c.Cert.DNSProvider = parent.Cert.DNSProvider
	}
	if len(c.Cert.DNSEnv) == 0 {
		c.Cert.DNSEnv = cloneStringMap(parent.Cert.DNSEnv)
	}
	if c.Cert.HTTPPort == 0 {
		c.Cert.HTTPPort = parent.Cert.HTTPPort
	}
	if c.Cert.CertContent == "" {
		c.Cert.CertContent = parent.Cert.CertContent
	}
	if c.Cert.KeyContent == "" {
		c.Cert.KeyContent = parent.Cert.KeyContent
	}
	// Only inherit AutoTLS when the child has no explicit cert configuration.
	// A child with cert_mode, cert_file, or cert_content explicitly chooses
	// its own cert strategy — inheriting auto_tls would override that choice.
	// (childHasCertConfig was captured before inheritance above, F-N-04-32.)
	if !childHasCertConfig && !c.Cert.AutoTLS && parent.Cert.AutoTLS {
		c.Cert.AutoTLS = parent.Cert.AutoTLS
	}
}

func (c *Config) setDefaultsFrom(baseDir string) {
	if c.Kernel.Type == "" {
		c.Kernel.Type = "singbox"
	}
	if c.Kernel.ConfigDir == "" {
		c.Kernel.ConfigDir = baseDir
	}
	if c.Kernel.GeoDataDir == "" {
		c.Kernel.GeoDataDir = c.Kernel.ConfigDir
	}
	if c.Kernel.LogLevel == "" {
		c.Kernel.LogLevel = "warn"
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Output == "" {
		c.Log.Output = "stdout"
	}
	if c.Cert.CertDir == "" {
		c.Cert.CertDir = filepath.Join(c.Kernel.ConfigDir, "certs")
	}
	if c.Cert.HTTPPort == 0 {
		c.Cert.HTTPPort = 80
	}
	// WS defaults
	if c.WS.StatusInterval == 0 {
		c.WS.StatusInterval = 10
	}
	if c.WS.HandshakeTimeout == 0 {
		c.WS.HandshakeTimeout = 15
	}
	if c.WS.BackoffInitial == 0 {
		c.WS.BackoffInitial = 1
	}
	if c.WS.BackoffMax == 0 {
		c.WS.BackoffMax = 60
	}
	if c.WS.DiscoveryInterval == 0 {
		c.WS.DiscoveryInterval = 300
	}
	// Node defaults
	// PushInterval/PullInterval deliberately get NO default here
	// (F-N-04-33, frozen): 0 is the "unset" sentinel. The service layer
	// prefers the panel bootstrap values when the config value is 0 and
	// only then falls back to 60s (internal/service/service.go), and the
	// machine orchestrator clamps sub-minimum values to 60s
	// (internal/machine/machine.go applyIntervals). Defaulting them here
	// would make the config value always win over the panel's bootstrap
	// values and silently change fleet-wide push/pull cadence.
	if c.Node.TrackInterval == 0 {
		c.Node.TrackInterval = 10
	}
	if c.Node.DeviceReportInterval == 0 {
		c.Node.DeviceReportInterval = 30
	}
}

func (c *Config) IsMachineMode() bool {
	return c.Machine != nil && c.Machine.MachineID > 0
}

func (c *Config) AutoInstanceID() (string, error) {
	mode := "node"
	target := "0"
	baseURL := strings.TrimSpace(c.Panel.URL)
	if c.IsStandalone() {
		mode = "standalone"
		target = "local"
		baseURL = "standalone"
	} else if c.IsMachineMode() {
		mode = "machine"
		target = strconv.Itoa(c.Machine.MachineID)
	} else if len(c.Nodes) > 0 {
		// Multi-node mode: include sorted node IDs in the hash to avoid collisions.
		ids := make([]string, len(c.Nodes))
		for i, n := range c.Nodes {
			ids[i] = strconv.Itoa(n.NodeID)
		}
		sort.Strings(ids)
		target = strings.Join(ids, ",")
	} else {
		target = strconv.Itoa(c.Panel.NodeID)
	}
	normalized, slug, err := normalizeBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	key := normalized + "|" + mode + "|" + target
	// F-N-04-34: SHA-256 with a 10-hex-char (40-bit) suffix. The previous
	// SHA-1/6-char (24-bit) suffix collided far too easily across panel
	// URLs that differ only in scheme or credentials (see normalizeBaseURL
	// F-N-04-35 handling); validateRoot's duplicate check then rejected
	// legitimate multi-instance configs. NOTE: this changes every
	// AutoInstanceID value, and per-instance config_dir is derived from
	// the ID — see the round-2 build report for the deployment note.
	sum := sha256.Sum256([]byte(key))
	short := hex.EncodeToString(sum[:])[:10]
	return fmt.Sprintf("%s-%s-%s-%s", slug, mode, target, short), nil
}

func normalizeBaseURL(raw string) (string, string, error) {
	if raw == "standalone" {
		return raw, raw, nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", fmt.Errorf("invalid panel.url %q: %w", raw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("invalid panel.url %q", raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	pathPart := strings.TrimSuffix(u.EscapedPath(), "/")
	normalized := u.Scheme + "://" + u.Host
	if pathPart != "" && pathPart != "/" {
		normalized += pathPart
	}
	// F-N-04-35: userinfo, query and fragment used to be silently dropped
	// before hashing, so panel URLs differing only in those components
	// normalized to the same string and could only be told apart by the
	// short hash suffix. Fold them into the normalized key material so
	// such URLs hash differently. (Plain URLs without those components
	// are byte-identical to the previous normalization.)
	if u.User != nil {
		normalized += "|user=" + u.User.String()
	}
	if u.RawQuery != "" {
		normalized += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		normalized += "#" + u.Fragment
	}
	slugBase := u.Host
	if pathPart != "" && pathPart != "/" {
		slugBase += "-" + strings.Trim(pathPart, "/")
	}
	slugBase = strings.ToLower(slugBase)
	var b strings.Builder
	lastDash := false
	for _, r := range slugBase {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "panel"
	}
	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	return normalized, slug, nil
}

// validatePanelURL (F-N-04-36): panel.url must be a well-formed
// http(s) URL with a host and no embedded credentials. Previously only
// non-emptiness was checked, so malformed URLs and non-http(s)
// schemes passed Load and only failed obscurely at runtime.
func validatePanelURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("panel.url %q is invalid: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("panel.url %q must use http or https scheme", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("panel.url %q must include a host", raw)
	}
	if u.User != nil {
		return fmt.Errorf("panel.url must not contain userinfo credentials")
	}
	if u.Fragment != "" {
		return fmt.Errorf("panel.url %q must not contain a fragment", raw)
	}
	return nil
}

// validateCertConfig (F-N-04-37): cert_mode must be one of the
// documented enum values, and mode-specific required fields must be
// present. Previously a misspelled cert_mode passed silently and the
// node could run with an unintended (or no) TLS strategy.
func (c *Config) validateCertConfig() error {
	mode := strings.ToLower(strings.TrimSpace(c.Cert.CertMode))
	switch mode {
	case "":
		// Auto-detect from the other fields (see CertConfig docs).
		if c.Cert.AutoTLS && c.Cert.Domain == "" {
			return fmt.Errorf("cert.domain is required when cert.auto_tls is enabled")
		}
		return nil
	case "http":
		if c.Cert.Domain == "" {
			return fmt.Errorf("cert.domain is required when cert.cert_mode is 'http'")
		}
	case "dns":
		if c.Cert.Domain == "" {
			return fmt.Errorf("cert.domain is required when cert.cert_mode is 'dns'")
		}
		if c.Cert.DNSProvider == "" {
			return fmt.Errorf("cert.dns_provider is required when cert.cert_mode is 'dns'")
		}
	case "self", "none":
		// No additional required fields.
	case "file":
		if c.Cert.CertFile == "" || c.Cert.KeyFile == "" {
			return fmt.Errorf("cert.cert_file and cert.key_file are required when cert.cert_mode is 'file'")
		}
	case "content":
		if c.Cert.CertContent == "" || c.Cert.KeyContent == "" {
			return fmt.Errorf("cert.cert_content and cert.key_content are required when cert.cert_mode is 'content'")
		}
	default:
		return fmt.Errorf("cert.cert_mode must be one of http, dns, self, file, content, none (or empty for auto-detect), got %q", c.Cert.CertMode)
	}
	return nil
}

func (c *Config) validate() error {
	if c.IsStandalone() {
		if err := c.validateStandalone(); err != nil {
			return err
		}
	} else if c.IsMachineMode() {
		if c.Panel.URL == "" {
			return fmt.Errorf("panel.url is required")
		}
		if err := validatePanelURL(c.Panel.URL); err != nil {
			return err
		}
		if c.Machine.Token == "" {
			return fmt.Errorf("machine.token is required")
		}
		if len(c.Nodes) > 0 {
			return fmt.Errorf("machine mode and nodes: are mutually exclusive")
		}
	} else {
		if c.Panel.URL == "" {
			return fmt.Errorf("panel.url is required")
		}
		if err := validatePanelURL(c.Panel.URL); err != nil {
			return err
		}
		if c.Panel.Token == "" {
			return fmt.Errorf("panel.token is required")
		}
		// In multi-node mode panel.node_id is optional; validate each NodeEntry instead.
		if len(c.Nodes) == 0 && c.Panel.NodeID <= 0 {
			return fmt.Errorf("panel.node_id must be positive (or use 'nodes:' for multi-node)")
		}
		seenNodeIDs := make(map[int]int, len(c.Nodes))
		for i, n := range c.Nodes {
			if n.NodeID <= 0 {
				return fmt.Errorf("nodes[%d].node_id must be positive", i)
			}
			// F-N-04-39: duplicate node_id used to pass Load/validate and
			// only surfaced if ValidateStartupLayout happened to run.
			if prev, dup := seenNodeIDs[n.NodeID]; dup {
				return fmt.Errorf("nodes[%d].node_id %d duplicates nodes[%d]", i, n.NodeID, prev)
			}
			seenNodeIDs[n.NodeID] = i
		}
	}
	switch c.Kernel.Type {
	case "singbox", "xray":
		if err := CheckKernelEnabled(c.Kernel.Type); err != nil {
			return err
		}
	default:
		return fmt.Errorf("kernel.type must be 'singbox' or 'xray', got '%s'", c.Kernel.Type)
	}
	if err := c.validateCertConfig(); err != nil {
		return err
	}
	// F-N-04-38: port ranges. 0 is meaningful for both (HealthPort 0 =
	// disabled; HTTPPort 0 = unset, defaulted to 80 by setDefaultsFrom),
	// but negative or >65535 values used to pass validation and only fail
	// later at listen time.
	if c.HealthPort < 0 || c.HealthPort > 65535 {
		return fmt.Errorf("health_port must be between 0 and 65535, got %d", c.HealthPort)
	}
	if c.Cert.HTTPPort < 0 || c.Cert.HTTPPort > 65535 {
		return fmt.Errorf("cert.http_port must be between 0 and 65535, got %d", c.Cert.HTTPPort)
	}
	return c.validateTimers()
}

// CheckKernelEnabled is shared by configured and transport-selected kernels.
func CheckKernelEnabled(kernelType string) error {
	if kernelType == "xray" {
		return fmt.Errorf("xray kernel disabled by code gate")
	}
	return nil
}

func (c *Config) validateTimers() error {
	timers := []struct {
		field      string
		seconds    int
		maxSeconds int64
	}{
		{"node.push_interval", c.Node.PushInterval, math.MaxInt64 / int64(time.Second)},
		{"node.pull_interval", c.Node.PullInterval, math.MaxInt64 / int64(time.Second)},
		{"node.track_interval", c.Node.TrackInterval, math.MaxInt64 / int64(time.Second)},
		{"node.device_report_interval", c.Node.DeviceReportInterval, math.MaxInt64 / int64(time.Second)},
		{"ws.discovery_interval", c.WS.DiscoveryInterval, math.MaxInt64 / int64(time.Second)},
		{"ws.status_interval", c.WS.StatusInterval, math.MaxInt64 / int64(time.Second)},
		{"ws.handshake_timeout", c.WS.HandshakeTimeout, math.MaxInt64 / int64(time.Second)},
		// The client applies full jitter (0-100%, randomised cap) and doubles backoff before capping it.
		{"ws.backoff_initial", c.WS.BackoffInitial, math.MaxInt64 / int64(time.Second) / 2},
		{"ws.backoff_max", c.WS.BackoffMax, math.MaxInt64 / int64(time.Second) / 2},
	}
	for _, timer := range timers {
		if timer.seconds < 0 {
			return fmt.Errorf("%s must not be negative", timer.field)
		}
		if int64(timer.seconds) > timer.maxSeconds {
			return fmt.Errorf("%s exceeds the supported duration range", timer.field)
		}
	}
	return nil
}

// mergeCertOverride applies the non-zero fields of a per-node cert
// override on top of dst (the inherited global cert config).
// AutoTLS is a bool and cannot distinguish "unset" from an explicit
// false, so it is applied only when the override enables it — the
// same limitation the pre-existing field conventions already have.
func mergeCertOverride(dst, override *CertConfig) {
	if override.AutoTLS {
		dst.AutoTLS = true
	}
	if override.Domain != "" {
		dst.Domain = override.Domain
	}
	if override.Email != "" {
		dst.Email = override.Email
	}
	if override.CertFile != "" {
		dst.CertFile = override.CertFile
	}
	if override.KeyFile != "" {
		dst.KeyFile = override.KeyFile
	}
	if override.CertDir != "" {
		dst.CertDir = override.CertDir
	}
	if override.HTTPPort != 0 {
		dst.HTTPPort = override.HTTPPort
	}
	if override.CertMode != "" {
		dst.CertMode = override.CertMode
	}
	if override.DNSProvider != "" {
		dst.DNSProvider = override.DNSProvider
	}
	if len(override.DNSEnv) > 0 {
		merged := make(map[string]string, len(dst.DNSEnv)+len(override.DNSEnv))
		for k, v := range dst.DNSEnv {
			merged[k] = v
		}
		for k, v := range override.DNSEnv {
			merged[k] = v
		}
		dst.DNSEnv = merged
	}
	if override.CertContent != "" {
		dst.CertContent = override.CertContent
	}
	if override.KeyContent != "" {
		dst.KeyContent = override.KeyContent
	}
}

// ExpandNodes returns one *Config per node to run.
// Single-node mode (Nodes empty): returns a slice containing the receiver.
// Multi-node mode: returns one derived *Config per NodeEntry, each inheriting
// shared settings and applying per-node overrides.
func (c *Config) ExpandNodes() []*Config {
	if len(c.Nodes) == 0 {
		return []*Config{c}
	}

	result := make([]*Config, 0, len(c.Nodes))
	for _, entry := range c.Nodes {
		nodeCfg := *c // shallow copy of scalar fields
		// F-N-04-42: the old comment claimed the shallow copy was "safe
		// because slices/maps are not mutated" — nothing outside this
		// function enforces that premise. Give every derived config its
		// own copies of the mutable containers so one node's edits cannot
		// leak into its siblings or the parent config.
		nodeCfg.Kernel.CustomOutbound = cloneCustomList(c.Kernel.CustomOutbound)
		nodeCfg.Kernel.CustomRoute = cloneCustomList(c.Kernel.CustomRoute)
		nodeCfg.Cert.DNSEnv = cloneStringMap(c.Cert.DNSEnv)
		nodeCfg.Nodes = nil
		nodeCfg.Panel.NodeID = entry.NodeID
		// F-N-04-40: NodeEntry.NodeType is optional (omitempty); only a
		// non-empty entry value may override the global Panel.NodeType,
		// matching the Kernel/Cert override convention.
		if entry.NodeType != "" {
			nodeCfg.Panel.NodeType = entry.NodeType
		}

		// Per-node kernel overrides
		if entry.Kernel != nil {
			if entry.Kernel.ConfigDir != "" {
				nodeCfg.Kernel.ConfigDir = entry.Kernel.ConfigDir
				if nodeCfg.Kernel.GeoDataDir == c.Kernel.ConfigDir {
					// GeoDataDir was defaulted to ConfigDir — keep it pointing at
					// the new ConfigDir unless the user set it explicitly.
					nodeCfg.Kernel.GeoDataDir = entry.Kernel.ConfigDir
				}
			}
			if entry.Kernel.GeoDataDir != "" {
				nodeCfg.Kernel.GeoDataDir = entry.Kernel.GeoDataDir
			}
			if entry.Kernel.LogLevel != "" {
				nodeCfg.Kernel.LogLevel = entry.Kernel.LogLevel
			}
			if entry.Kernel.CustomConfig != "" {
				nodeCfg.Kernel.CustomConfig = entry.Kernel.CustomConfig
			}
			if entry.Kernel.ConfigDir == "" {
				// F-N-03-26: a non-nil override that omits config_dir
				// must still get an isolated per-node directory;
				// inheriting the global ConfigDir would make every
				// such node share (and overwrite) one kernel dir.
				nodeCfg.Kernel.ConfigDir = fmt.Sprintf("%s/node-%d", c.Kernel.ConfigDir, entry.NodeID)
				if entry.Kernel.GeoDataDir == "" && nodeCfg.Kernel.GeoDataDir == c.Kernel.ConfigDir {
					nodeCfg.Kernel.GeoDataDir = c.Kernel.GeoDataDir
				}
				if nodeCfg.Cert.CertDir == filepath.Join(c.Kernel.ConfigDir, "certs") {
					nodeCfg.Cert.CertDir = filepath.Join(nodeCfg.Kernel.ConfigDir, "certs")
				}
			}
		} else {
			// Auto-derive a unique config_dir per node to avoid conflicts.
			nodeCfg.Kernel.ConfigDir = fmt.Sprintf("%s/node-%d", c.Kernel.ConfigDir, entry.NodeID)
			if nodeCfg.Kernel.GeoDataDir == c.Kernel.ConfigDir {
				// Share the geo data dir with the base dir to avoid re-downloading.
				nodeCfg.Kernel.GeoDataDir = c.Kernel.GeoDataDir
			}
		}

		// Per-node cert overrides: field-level merge (F-N-04-41).
		// Previously the whole CertConfig was replaced, so a partial
		// per-node cert (e.g. only Domain) silently cleared the
		// inherited CertMode/DNSProvider/DNSEnv/CertDir and could
		// break DNS-01 issuance for that node.
		if entry.Cert != nil {
			mergeCertOverride(&nodeCfg.Cert, entry.Cert)
		}
		if nodeCfg.Cert.CertDir == "" {
			nodeCfg.Cert.CertDir = filepath.Join(nodeCfg.Kernel.ConfigDir, "certs")
		} else if (entry.Cert == nil || entry.Cert.CertDir == "") && nodeCfg.Cert.CertDir == filepath.Join(c.Kernel.ConfigDir, "certs") {
			// F-N-03-27 / R2-P2-013 R-1: the inherited CertDir is only
			// the parent's default (setDefaultsFrom filled it from the
			// parent's ConfigDir). This must also fire when a per-node
			// cert override exists but does not itself specify CertDir
			// (a partial override such as Domain-only): after the
			// field-level merge the merged CertDir is still that global
			// default, so re-derive it from this node's own ConfigDir
			// so nodes do not silently share one certificate directory.
			// A per-node CertDir explicitly set in entry.Cert survives
			// the merge as a non-default value and is never overridden.
			nodeCfg.Cert.CertDir = filepath.Join(nodeCfg.Kernel.ConfigDir, "certs")
		}

		result = append(result, &nodeCfg)
	}
	return result
}

func (c *Config) ExpandMachineNode(nodeID int, nodeType string) *Config {
	// F-N-04-43: guard against a nil receiver / non-machine config;
	// the signature has no error channel, so return nil instead of
	// panicking on c.Machine dereference. Caller must nil-check.
	if c == nil || c.Machine == nil {
		return nil
	}
	nodeCfg := *c
	nodeCfg.Nodes = nil
	nodeCfg.Panel.NodeID = nodeID
	nodeCfg.Panel.NodeType = nodeType
	nodeCfg.Panel.Token = c.Machine.Token
	nodeCfg.Panel.MachineID = c.Machine.MachineID

	nodeCfg.Kernel.ConfigDir = fmt.Sprintf("%s/node-%d", c.Kernel.ConfigDir, nodeID)
	if nodeCfg.Kernel.GeoDataDir == c.Kernel.ConfigDir {
		nodeCfg.Kernel.GeoDataDir = c.Kernel.GeoDataDir
	}
	nodeCfg.Cert.CertDir = filepath.Join(nodeCfg.Kernel.ConfigDir, "certs")

	return &nodeCfg
}

func InitLogger(cfg LogConfig) {
	var minLevel slog.Level
	switch cfg.Level {
	case "debug":
		minLevel = slog.LevelDebug
	case "warn":
		minLevel = slog.LevelWarn
	case "error":
		minLevel = slog.LevelError
	default:
		minLevel = slog.LevelInfo
	}

	var w io.Writer
	useColor := false
	switch cfg.Output {
	case "stdout", "":
		w = os.Stdout
		useColor = term.IsTerminal(int(os.Stdout.Fd()))
	case "stderr":
		w = os.Stderr
		useColor = term.IsTerminal(int(os.Stderr.Fd()))
	default:
		dir := filepath.Dir(cfg.Output)
		// F-N-04-44: log dirs/files hold operational details; keep them
		// owner-only instead of world-readable (was 0o755 / 0o644).
		if err := os.MkdirAll(dir, 0o750); err != nil {
			fmt.Fprintf(os.Stderr, "failed to create log dir, falling back to stdout: %v\n", err)
			w = os.Stdout
			useColor = term.IsTerminal(int(os.Stdout.Fd()))
		} else {
			f, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to open log file, falling back to stdout: %v\n", err)
				w = os.Stdout
				useColor = term.IsTerminal(int(os.Stdout.Fd()))
			} else {
				w = f
				useColor = false
			}
		}
	}

	nlog.Init(w, minLevel, useColor)
	// Application logging goes through nlog; silence slog.Default for stray library use.
	slog.SetDefault(slog.New(slog.DiscardHandler))
}

// ValidateStartupLayout checks that multiple instances do not conflict on
// health ports, kernel config directories, or node bindings.
// canonicalDir normalises a directory path for conflict comparison so
// equivalent spellings ("./a", "a", symlinked paths) cannot bypass the
// layout checks (F-N-03-34).
func canonicalDir(dir string) string {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		cleaned = resolved
	}
	return cleaned
}

func ValidateStartupLayout(instances []*Config) error {
	healthPorts := make(map[int]string)
	configDirs := make(map[string]string)
	certDirs := make(map[string]string)
	nodeBindings := make(map[string]string)
	registerDir := func(registry map[string]string, kind, dir, owner string) error {
		if strings.TrimSpace(dir) == "" {
			return nil
		}
		key := canonicalDir(dir)
		if other, ok := registry[key]; ok && other != owner {
			return fmt.Errorf("%s %q is shared by %s and %s", kind, dir, other, owner)
		}
		registry[key] = owner
		return nil
	}
	// registerDirOnce is for directories owned by a single expanded
	// node (F-N-04-45): unlike registerDir it does not exempt a repeat
	// registration under the same instance owner — two distinct nodes
	// of one instance landing on one directory is exactly the
	// conflict this layout check promises to catch.
	registerDirOnce := func(registry map[string]string, kind, dir, owner string) error {
		if strings.TrimSpace(dir) == "" {
			return nil
		}
		key := canonicalDir(dir)
		if other, ok := registry[key]; ok {
			return fmt.Errorf("%s %q is shared by %s and %s", kind, dir, other, owner)
		}
		registry[key] = owner
		return nil
	}
	for _, instance := range instances {
		if instance == nil {
			continue
		}
		owner := instance.InstanceID
		if instance.HealthPort > 0 {
			if other, ok := healthPorts[instance.HealthPort]; ok {
				return fmt.Errorf("health_port %d is used by both %s and %s", instance.HealthPort, other, owner)
			}
			healthPorts[instance.HealthPort] = owner
		}
		if err := registerDir(configDirs, "kernel config_dir", instance.Kernel.ConfigDir, owner); err != nil {
			return err
		}
		// F-N-03-36: certificate directories are exclusive state too —
		// two owners writing one cert dir overwrite each other's PEMs.
		if err := registerDir(certDirs, "cert cert_dir", instance.Cert.CertDir, owner); err != nil {
			return err
		}
		// Machine mode discovers nodes dynamically — skip static binding check,
		// but still validate custom_config if set at the instance level.
		if instance.IsMachineMode() {
			if path := strings.TrimSpace(instance.Kernel.CustomConfig); path != "" {
				if _, err := os.Stat(path); err != nil {
					return fmt.Errorf("kernel.custom_config %q for %s: %w", path, owner, err)
				}
			}
			continue
		}
		for _, node := range instance.ExpandNodes() {
			// F-N-03-35: expanded nodes own real kernel/cert dirs even
			// though they are derived from the instance — register them
			// so two nodes landing on one directory are caught here
			// instead of overwriting each other at runtime.
			// F-N-04-45: each expanded node registers under its own
			// owner (instance + node id) via registerDirOnce, so two
			// nodes of the SAME instance sharing a directory are also
			// caught (registerDir's same-owner exemption previously
			// let exactly that case through). Single-node mode is
			// skipped: ExpandNodes returns the instance itself, whose
			// dirs were already registered above.
			nodeOwner := fmt.Sprintf("%s/node-%d", owner, node.Panel.NodeID)
			if len(instance.Nodes) > 0 {
				if err := registerDirOnce(configDirs, "kernel config_dir", node.Kernel.ConfigDir, nodeOwner); err != nil {
					return err
				}
				if err := registerDirOnce(certDirs, "cert cert_dir", node.Cert.CertDir, nodeOwner); err != nil {
					return err
				}
			}
			binding := fmt.Sprintf("%s/%d", strings.TrimSpace(node.Panel.URL), node.Panel.NodeID)
			if other, ok := nodeBindings[binding]; ok {
				return fmt.Errorf("node binding %s is declared by both %s and %s", binding, other, owner)
			}
			nodeBindings[binding] = owner
			if path := strings.TrimSpace(node.Kernel.CustomConfig); path != "" {
				if _, err := os.Stat(path); err != nil {
					return fmt.Errorf("kernel.custom_config %q for %s: %w", path, owner, err)
				}
			}
		}
	}
	return nil
}
