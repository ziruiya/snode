package config

// Round-2 batch R2-P3-015 (findings F-N-04-28..35, 38, 39, 42, 44)
// regression tests for internal/config/config.go.

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureStderr runs fn with os.Stderr redirected to a pipe and returns
// what was written.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

// F-N-04-29: an invalid PANEL_NODE_ID must warn (and leave the value
// untouched), not be silently dropped.
func TestR2P3015InvalidPanelNodeIDEnvWarns(t *testing.T) {
	t.Setenv("PANEL_NODE_ID", "not-a-number")
	cfg := &Config{}
	cfg.Panel.NodeID = 7
	out := captureStderr(t, cfg.applyEnvOverrides)
	if cfg.Panel.NodeID != 7 {
		t.Errorf("NodeID = %d, want unchanged 7", cfg.Panel.NodeID)
	}
	if !strings.Contains(out, "PANEL_NODE_ID") {
		t.Errorf("no warning about invalid PANEL_NODE_ID on stderr, got %q", out)
	}
	// A valid value still applies and does not warn.
	t.Setenv("PANEL_NODE_ID", "42")
	cfg2 := &Config{}
	out = captureStderr(t, cfg2.applyEnvOverrides)
	if cfg2.Panel.NodeID != 42 {
		t.Errorf("NodeID = %d, want 42", cfg2.Panel.NodeID)
	}
	if strings.Contains(out, "warning") {
		t.Errorf("unexpected warning for valid PANEL_NODE_ID: %q", out)
	}
}

// F-N-04-30: an invalid MACHINE_ID must warn and must not create Machine.
func TestR2P3015InvalidMachineIDEnvWarns(t *testing.T) {
	t.Setenv("MACHINE_ID", "1.5x")
	cfg := &Config{}
	out := captureStderr(t, cfg.applyEnvOverrides)
	if cfg.Machine != nil {
		t.Errorf("Machine = %+v, want nil after invalid MACHINE_ID", cfg.Machine)
	}
	if !strings.Contains(out, "MACHINE_ID") {
		t.Errorf("no warning about invalid MACHINE_ID on stderr, got %q", out)
	}
	t.Setenv("MACHINE_ID", "9")
	cfg2 := &Config{}
	captureStderr(t, cfg2.applyEnvOverrides)
	if cfg2.Machine == nil || cfg2.Machine.MachineID != 9 {
		t.Errorf("Machine = %+v, want MachineID 9", cfg2.Machine)
	}
}

// F-N-04-31: inheritFrom must deep-copy CustomOutbound/CustomRoute/DNSEnv
// so a child's edits cannot leak into the parent or siblings.
func TestR2P3015InheritFromDeepCopies(t *testing.T) {
	parent := &Config{}
	parent.Kernel.CustomOutbound = []map[string]any{{"type": "direct"}}
	parent.Kernel.CustomRoute = []map[string]any{{"action": "route"}}
	parent.Cert.DNSEnv = map[string]string{"CF_API_TOKEN": "tok"}
	child := &Config{}
	child.inheritFrom(parent)
	child.Kernel.CustomOutbound[0]["type"] = "block"
	child.Kernel.CustomRoute[0]["action"] = "reject"
	child.Cert.DNSEnv["CF_API_TOKEN"] = "other"
	child.Cert.DNSEnv["NEW"] = "x"
	if parent.Kernel.CustomOutbound[0]["type"] != "direct" {
		t.Error("parent CustomOutbound mutated through child")
	}
	if parent.Kernel.CustomRoute[0]["action"] != "route" {
		t.Error("parent CustomRoute mutated through child")
	}
	if parent.Cert.DNSEnv["CF_API_TOKEN"] != "tok" || len(parent.Cert.DNSEnv) != 1 {
		t.Errorf("parent DNSEnv mutated through child: %v", parent.Cert.DNSEnv)
	}
}

// F-N-04-32: the AutoTLS guard must judge the child's OWN explicit cert
// config, captured before inheritance. A child with no explicit cert
// config that merely inherits cert_mode from the parent must still
// inherit the parent's AutoTLS.
func TestR2P3015AutoTLSInheritGuardUsesPreInheritanceState(t *testing.T) {
	parent := &Config{}
	parent.Cert.CertMode = "dns"
	parent.Cert.AutoTLS = true
	child := &Config{}
	child.inheritFrom(parent)
	if !child.Cert.AutoTLS {
		t.Error("child with no explicit cert config did not inherit parent AutoTLS")
	}
	// A child that explicitly chose its own strategy must NOT inherit.
	parent2 := &Config{}
	parent2.Cert.AutoTLS = true
	child2 := &Config{}
	child2.Cert.CertMode = "file"
	child2.inheritFrom(parent2)
	if child2.Cert.AutoTLS {
		t.Error("child with explicit cert_mode inherited parent AutoTLS")
	}
}

// F-N-04-33 (frozen): Push/Pull keep 0 as the "defer to panel bootstrap"
// sentinel; setDefaultsFrom must not invent config-level defaults for
// them, while Track/DeviceReport do get defaults.
func TestR2P3015PushPullRemainSentinelZero(t *testing.T) {
	cfg := &Config{}
	cfg.setDefaultsFrom(t.TempDir())
	if cfg.Node.PushInterval != 0 || cfg.Node.PullInterval != 0 {
		t.Errorf("Push/Pull = %d/%d, want 0 sentinel (panel bootstrap decides)", cfg.Node.PushInterval, cfg.Node.PullInterval)
	}
	if cfg.Node.TrackInterval == 0 || cfg.Node.DeviceReportInterval == 0 {
		t.Error("Track/DeviceReport defaults missing")
	}
}

// F-N-04-34/35: the instance-ID suffix must be 10 hex chars, and URLs
// differing only in query, fragment or userinfo must produce different
// IDs, while plain URLs stay stable.
func TestR2P3015AutoInstanceIDDistinguishesURLComponents(t *testing.T) {
	mk := func(rawurl string) string {
		cfg := &Config{Panel: PanelConfig{URL: rawurl, NodeID: 1, Token: "tok"}}
		id, err := cfg.AutoInstanceID()
		if err != nil {
			t.Fatalf("AutoInstanceID(%q): %v", rawurl, err)
		}
		return id
	}
	base := mk("https://panel.example.com")
	suffix := base[strings.LastIndex(base, "-")+1:]
	if len(suffix) != 10 {
		t.Errorf("hash suffix %q has %d chars, want 10", suffix, len(suffix))
	}
	variants := []string{
		"https://panel.example.com?tenant=a",
		"https://panel.example.com?tenant=b",
		"https://panel.example.com#frag",
		"https://user:pass@panel.example.com",
		"http://panel.example.com",
	}
	seen := map[string]string{base: "base"}
	for _, v := range variants {
		id := mk(v)
		if prev, dup := seen[id]; dup {
			t.Errorf("AutoInstanceID(%q) = %q collides with %s", v, id, prev)
		}
		seen[id] = v
	}
	if mk("https://panel.example.com") != base {
		t.Error("AutoInstanceID not stable for plain URL")
	}
	if mk("https://PANEL.example.com/") != base {
		t.Error("AutoInstanceID changed for case/trailing-slash equivalent URL")
	}
}

// F-N-04-38: out-of-range ports must fail validate(); 0 stays legal.
func TestR2P3015ValidatePortRanges(t *testing.T) {
	valid := func() *Config {
		return &Config{
			Panel:  PanelConfig{URL: "https://panel.example.com", Token: "tok", NodeID: 1},
			Kernel: KernelConfig{Type: "singbox"},
		}
	}
	if err := valid().validate(); err != nil {
		t.Fatalf("baseline valid config rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"health port negative", func(c *Config) { c.HealthPort = -1 }},
		{"health port too large", func(c *Config) { c.HealthPort = 65536 }},
		{"http port negative", func(c *Config) { c.Cert.HTTPPort = -80 }},
		{"http port too large", func(c *Config) { c.Cert.HTTPPort = 70000 }},
	} {
		cfg := valid()
		tc.mutate(cfg)
		if err := cfg.validate(); err == nil {
			t.Errorf("%s: validate() passed, want port range error", tc.name)
		}
	}
	cfg := valid()
	cfg.HealthPort = 65535
	cfg.Cert.HTTPPort = 65535
	if err := cfg.validate(); err != nil {
		t.Errorf("boundary ports 65535 rejected: %v", err)
	}
}

// F-N-04-39: duplicate node_id entries must fail validate() directly.
func TestR2P3015ValidateRejectsDuplicateNodeIDs(t *testing.T) {
	cfg := &Config{
		Panel:  PanelConfig{URL: "https://panel.example.com", Token: "tok"},
		Kernel: KernelConfig{Type: "singbox"},
		Nodes:  []NodeEntry{{NodeID: 3}, {NodeID: 5}, {NodeID: 3}},
	}
	if err := cfg.validate(); err == nil {
		t.Fatal("validate() passed with duplicate node_id 3")
	} else if !strings.Contains(err.Error(), "duplicates") {
		t.Errorf("error %q does not mention duplication", err)
	}
	cfg.Nodes = []NodeEntry{{NodeID: 3}, {NodeID: 5}}
	if err := cfg.validate(); err != nil {
		t.Errorf("validate() rejected distinct node ids: %v", err)
	}
}

// F-N-04-42: ExpandNodes results must own their DNSEnv / custom lists.
func TestR2P3015ExpandNodesDeepCopies(t *testing.T) {
	parent := &Config{
		Panel:  PanelConfig{URL: "https://panel.example.com", Token: "tok", NodeID: 1},
		Kernel: KernelConfig{Type: "singbox", ConfigDir: "/tmp/base", CustomOutbound: []map[string]any{{"type": "direct"}}},
		Nodes:  []NodeEntry{{NodeID: 1}, {NodeID: 2}},
	}
	parent.Cert.DNSEnv = map[string]string{"K": "v"}
	out := parent.ExpandNodes()
	if len(out) != 2 {
		t.Fatalf("ExpandNodes returned %d configs, want 2", len(out))
	}
	out[0].Cert.DNSEnv["K"] = "mutated"
	out[0].Kernel.CustomOutbound[0]["type"] = "block"
	if parent.Cert.DNSEnv["K"] != "v" {
		t.Error("parent DNSEnv mutated through expanded node")
	}
	if out[1].Cert.DNSEnv["K"] != "v" {
		t.Error("sibling node DNSEnv mutated through expanded node")
	}
	if parent.Kernel.CustomOutbound[0]["type"] != "direct" || out[1].Kernel.CustomOutbound[0]["type"] != "direct" {
		t.Error("CustomOutbound shared between parent/nodes after ExpandNodes")
	}
}

// F-N-04-44: InitLogger must create the log dir 0o750 and file 0o600.
func TestR2P3015InitLoggerPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	logPath := filepath.Join(dir, "node.log")
	InitLogger(LogConfig{Level: "info", Output: logPath})
	fi, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat log file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("log file perm = %o, want 600", perm)
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat log dir: %v", err)
	}
	if perm := di.Mode().Perm(); perm != 0o750 {
		t.Errorf("log dir perm = %o, want 750", perm)
	}
}
