package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// R2-P2-013 regression tests for F-N-04-36/37/40/41/43/45.

func validBaseConfig() *Config {
	c := &Config{}
	c.Panel.URL = "https://panel.example.com"
	c.Panel.Token = "tok"
	c.Panel.NodeID = 1
	c.Kernel.Type = "singbox"
	return c
}

// F-N-04-36: panel.url must be a well-formed http(s) URL without userinfo.
func TestR2P2013ValidatePanelURL(t *testing.T) {
	bad := []string{
		"ftp://panel.example.com",
		"panel.example.com",
		"https://",
		"https://user:pass@panel.example.com",
		"https://panel.example.com/#frag",
		"://missing-scheme",
	}
	for _, u := range bad {
		c := validBaseConfig()
		c.Panel.URL = u
		if err := c.validate(); err == nil {
			t.Errorf("panel.url %q: expected validation error, got nil", u)
		}
	}
	for _, u := range []string{"https://panel.example.com", "http://127.0.0.1:8080", "https://panel.example.com/sub"} {
		c := validBaseConfig()
		c.Panel.URL = u
		if err := c.validate(); err != nil {
			t.Errorf("panel.url %q: unexpected error %v", u, err)
		}
	}
	// Machine mode path must validate the URL too.
	c := validBaseConfig()
	c.Panel.URL = "gopher://panel.example.com"
	c.Machine = &MachineConfig{MachineID: 7, Token: "mtok"}
	c.Panel.Token = ""
	if err := c.validate(); err == nil {
		t.Error("machine mode: expected error for non-http(s) panel.url")
	}
}

// F-N-04-37: cert_mode enum + conditional requirements.
func TestR2P2013ValidateCertMode(t *testing.T) {
	cases := []struct {
		name    string
		cert    CertConfig
		wantErr string
	}{
		{"bad enum", CertConfig{CertMode: "dnss"}, "cert_mode"},
		{"dns missing provider", CertConfig{CertMode: "dns", Domain: "a.example.com"}, "dns_provider"},
		{"dns missing domain", CertConfig{CertMode: "dns", DNSProvider: "cloudflare"}, "domain"},
		{"dns ok", CertConfig{CertMode: "dns", Domain: "a.example.com", DNSProvider: "cloudflare"}, ""},
		{"file missing key", CertConfig{CertMode: "file", CertFile: "/c.pem"}, "cert_file"},
		{"file ok", CertConfig{CertMode: "file", CertFile: "/c.pem", KeyFile: "/k.pem"}, ""},
		{"content missing key", CertConfig{CertMode: "content", CertContent: "PEM"}, "cert_content"},
		{"content ok", CertConfig{CertMode: "content", CertContent: "PEM", KeyContent: "KEY"}, ""},
		{"http missing domain", CertConfig{CertMode: "http"}, "domain"},
		{"http ok", CertConfig{CertMode: "http", Domain: "a.example.com"}, ""},
		{"self ok", CertConfig{CertMode: "self"}, ""},
		{"none ok", CertConfig{CertMode: "none"}, ""},
		{"empty ok", CertConfig{}, ""},
		{"autotls needs domain", CertConfig{AutoTLS: true}, "domain"},
	}
	for _, tc := range cases {
		c := validBaseConfig()
		c.Cert = tc.cert
		err := c.validate()
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("%s: unexpected error %v", tc.name, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: expected error containing %q, got %v", tc.name, tc.wantErr, err)
		}
	}
}

// F-N-04-40: omitted per-node node_type must not clear the global NodeType.
func TestR2P2013ExpandNodesKeepsGlobalNodeType(t *testing.T) {
	base := validBaseConfig()
	base.Panel.NodeType = "vless"
	base.Kernel.ConfigDir = "/srv/node"
	base.Nodes = []NodeEntry{{NodeID: 1}, {NodeID: 2, NodeType: "trojan"}}
	nodes := base.ExpandNodes()
	if nodes[0].Panel.NodeType != "vless" {
		t.Errorf("node without node_type: NodeType = %q, want inherited %q", nodes[0].Panel.NodeType, "vless")
	}
	if nodes[1].Panel.NodeType != "trojan" {
		t.Errorf("node with node_type: NodeType = %q, want %q", nodes[1].Panel.NodeType, "trojan")
	}
}

// F-N-04-41: partial per-node Cert must merge, not replace.
func TestR2P2013ExpandNodesMergesPerNodeCert(t *testing.T) {
	base := validBaseConfig()
	base.Kernel.ConfigDir = "/srv/node"
	base.Cert = CertConfig{
		CertMode:    "dns",
		DNSProvider: "cloudflare",
		DNSEnv:      map[string]string{"CF_API_TOKEN": "x", "KEEP": "1"},
		Domain:      "global.example.com",
		Email:       "ops@example.com",
	}
	base.Nodes = []NodeEntry{{NodeID: 3, Cert: &CertConfig{Domain: "node3.example.com", DNSEnv: map[string]string{"EXTRA": "y"}}}}
	nodes := base.ExpandNodes()
	got := nodes[0].Cert
	if got.Domain != "node3.example.com" {
		t.Errorf("Domain = %q, want override", got.Domain)
	}
	if got.CertMode != "dns" || got.DNSProvider != "cloudflare" || got.Email != "ops@example.com" {
		t.Errorf("inherited fields lost: mode=%q provider=%q email=%q", got.CertMode, got.DNSProvider, got.Email)
	}
	if got.DNSEnv["CF_API_TOKEN"] != "x" || got.DNSEnv["KEEP"] != "1" || got.DNSEnv["EXTRA"] != "y" {
		t.Errorf("DNSEnv not merged: %v", got.DNSEnv)
	}
	if got.CertDir != filepath.Join("/srv/node/node-3", "certs") {
		t.Errorf("CertDir = %q, want per-node derived dir", got.CertDir)
	}
	// Global config must not be mutated by the merge.
	if base.Cert.Domain != "global.example.com" || len(base.Cert.DNSEnv) != 2 {
		t.Errorf("global cert mutated: %+v", base.Cert)
	}
}

// F-N-04-43: ExpandMachineNode on a non-machine config returns nil, no panic.
func TestR2P2013ExpandMachineNodeNilGuard(t *testing.T) {
	c := validBaseConfig() // Machine == nil
	if got := c.ExpandMachineNode(9, "vless"); got != nil {
		t.Fatalf("expected nil for non-machine config, got %+v", got)
	}
	var nilCfg *Config
	if got := nilCfg.ExpandMachineNode(9, "vless"); got != nil {
		t.Fatalf("expected nil for nil receiver, got %+v", got)
	}
	c.Machine = &MachineConfig{MachineID: 4, Token: "mtok"}
	c.Kernel.ConfigDir = "/srv/m"
	got := c.ExpandMachineNode(9, "vless")
	if got == nil || got.Panel.Token != "mtok" || got.Panel.MachineID != 4 || got.Panel.NodeID != 9 {
		t.Fatalf("machine expansion broken: %+v", got)
	}
}

// F-N-04-45: two nodes of the SAME instance landing on one dir must be caught.
func TestR2P2013ValidateStartupLayoutSameInstanceNodeDirConflict(t *testing.T) {
	mk := func() *Config {
		c := &Config{InstanceID: "inst"}
		c.Panel.URL = "https://panel.example.com"
		c.Kernel.ConfigDir = "/srv/base"
		// Both nodes explicitly override kernel config_dir to the same dir;
		// their cert dirs also collapse to that dir's certs subdir.
		c.Nodes = []NodeEntry{
			{NodeID: 1, Kernel: &KernelOverride{ConfigDir: "/srv/same"}},
			{NodeID: 2, Kernel: &KernelOverride{ConfigDir: "/srv/same"}},
		}
		return c
	}
	if err := ValidateStartupLayout([]*Config{mk()}); err == nil || !strings.Contains(err.Error(), "config_dir") {
		t.Fatalf("expected same-instance config_dir conflict, got %v", err)
	}
	// Distinct per-node dirs pass.
	ok := &Config{InstanceID: "inst"}
	ok.Panel.URL = "https://panel.example.com"
	ok.Kernel.ConfigDir = "/srv/base"
	ok.Nodes = []NodeEntry{{NodeID: 1}, {NodeID: 2}}
	if err := ValidateStartupLayout([]*Config{ok}); err != nil {
		t.Fatalf("distinct node dirs: unexpected error %v", err)
	}
	// Single-node instance does not self-conflict.
	single := &Config{InstanceID: "one"}
	single.Panel.URL = "https://panel.example.com"
	single.Panel.NodeID = 5
	single.Kernel.ConfigDir = "/srv/single"
	single.Cert.CertDir = "/srv/single/certs"
	if err := ValidateStartupLayout([]*Config{single}); err != nil {
		t.Fatalf("single node: unexpected error %v", err)
	}
}
