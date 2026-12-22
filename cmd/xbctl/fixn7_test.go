package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-01-46/47/48/51/52 regression: writeRootConfig must round-trip the
// fields the old file structs dropped (direct tokens, standalone, log3,
// top-level health_port, shared kernel custom fields).
func TestWriteRootConfigPreservesFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	root := &config.RootConfig{}
	root.Config.HealthPort = 65530
	root.Config.Log3 = config.Log3Config{DataDir: "/var/log3"}
	root.Config.Kernel = config.KernelConfig{Type: "singbox", LogLevel: "warn", ConfigDir: "/etc/xboard-node", GeoDataDir: "/geo", CustomConfig: "/custom.json"}
	inst := config.Config{
		InstanceID: "inst-1",
		HealthPort: 65531,
	}
	inst.Panel.URL = "https://panel.example.com"
	inst.Panel.Token = "direct-token"
	inst.Panel.TokenEnv = "INST_TOKEN"
	inst.Panel.NodeID = 7
	inst.Kernel = config.KernelConfig{Type: "singbox", ConfigDir: "/etc/xboard-node/instances/inst-1"}
	inst.Standalone = &config.StandaloneConfig{Enabled: true}
	root.Instances = []config.Config{inst}
	if err := writeRootConfig(path, root); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.HealthPort != 65530 {
		t.Fatalf("top-level health_port lost: %d", loaded.HealthPort)
	}
	if loaded.Log3.DataDir != "/var/log3" {
		t.Fatalf("top-level log3 lost: %+v", loaded.Log3)
	}
	if loaded.Kernel.GeoDataDir != "/geo" || loaded.Kernel.CustomConfig != "/custom.json" {
		t.Fatalf("shared kernel fields lost: %+v", loaded.Kernel)
	}
	got := loaded.Instances[0]
	if got.Panel.Token != "direct-token" {
		t.Fatalf("direct panel token lost on rewrite")
	}
	// F-N-01-05: TokenEnv is the reference to the credential env var;
	// losing it on rewrite would drop the instance's token source.
	if got.Panel.TokenEnv != "INST_TOKEN" {
		t.Fatalf("panel token_env lost on rewrite: %q", got.Panel.TokenEnv)
	}
	if got.Standalone == nil || !got.Standalone.Enabled {
		t.Fatalf("standalone lost on rewrite: %+v", got.Standalone)
	}
}

// F-N-01-56 regression: pruning a removed instance must not delete a
// credential key still referenced by a kept instance.
func TestPruneCredentialKeysKeepsSharedKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.env")
	if err := os.WriteFile(path, []byte("SHARED_KEY=aaa\nOTHER_KEY=bbb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed := config.Config{}
	removed.Panel.TokenEnv = "SHARED_KEY"
	keptInst := config.Config{}
	keptInst.Panel.TokenEnv = "SHARED_KEY"
	other := config.Config{}
	other.Panel.TokenEnv = "OTHER_KEY"
	if err := pruneCredentialKeys(path, []config.Config{removed, other}, []config.Config{keptInst}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "SHARED_KEY=aaa") {
		t.Fatalf("shared key was pruned: %q", data)
	}
	if strings.Contains(string(data), "OTHER_KEY") {
		t.Fatalf("unshared removed key should be pruned: %q", data)
	}
}

// F-N-01-77 regression: replacing an instance keeps stored fields the
// new flags did not mention.
func TestPreserveInstanceFields(t *testing.T) {
	prev := config.Config{}
	prev.Cert.Domain = "node.example.com"
	prev.Nodes = []config.NodeEntry{{NodeID: 3}}
	prev.Standalone = &config.StandaloneConfig{Enabled: true}
	next := config.Config{}
	preserveInstanceFields(&next, prev)
	if next.Cert.Domain != "node.example.com" || len(next.Nodes) != 1 || next.Standalone == nil {
		t.Fatalf("fields not preserved: %+v", next)
	}
}

// F-N-01-12 regression: preserveInstanceFields must only fill fields
// the new flags did not mention. When next already carries an explicit
// value, the stored prev value must not overwrite it — an unconditional
// overwrite implementation must fail this test.
func TestPreserveInstanceFieldsDoesNotOverwriteExplicitNext(t *testing.T) {
	prev := config.Config{}
	prev.Cert.Domain = "old.example.com"
	prev.Cert.CertFile = "/old/cert.pem"
	prev.Cert.KeyFile = "/old/key.pem"
	prev.WS = config.WSConfig{StatusInterval: 11, HandshakeTimeout: 12}
	prev.Nodes = []config.NodeEntry{{NodeID: 3}}
	prev.Runtime = config.RuntimeConfig{GoMemLimit: "10MiB", GoGCPercent: 50}
	prev.Standalone = &config.StandaloneConfig{Enabled: true}
	prev.Log3 = config.Log3Config{DataDir: "/old/log3"}
	prev.Kernel.CustomConfig = "/old/custom.json"
	prev.Kernel.CustomRoute = []map[string]any{{"old": true}}
	prev.Kernel.CustomOutbound = []map[string]any{{"old": true}}
	prev.Kernel.GeoDataDir = "/old/geo"
	prev.Machine = &config.MachineConfig{MachineID: 1, DiagnosticsASNTable: "/old/asn.csv"}

	next := config.Config{}
	next.Cert.Domain = "new.example.com"
	next.WS = config.WSConfig{StatusInterval: 99}
	next.Nodes = []config.NodeEntry{{NodeID: 9}}
	next.Runtime = config.RuntimeConfig{GoMemLimit: "20MiB", GoGCPercent: 33}
	nextStandalone := &config.StandaloneConfig{Enabled: false}
	next.Standalone = nextStandalone
	next.Log3 = config.Log3Config{DataDir: "/new/log3"}
	next.Kernel.CustomConfig = "/new/custom.json"
	next.Kernel.CustomRoute = []map[string]any{{"new": true}}
	next.Kernel.CustomOutbound = []map[string]any{{"new": true}}
	next.Kernel.GeoDataDir = "/new/geo"
	next.Machine = &config.MachineConfig{MachineID: 2, DiagnosticsASNTable: "/new/asn.csv"}

	preserveInstanceFields(&next, prev)

	if next.Cert.Domain != "new.example.com" {
		t.Fatalf("explicit cert domain overwritten: %q", next.Cert.Domain)
	}
	if next.Cert.CertFile != "" || next.Cert.KeyFile != "" {
		t.Fatalf("prev cert files leaked into partially-set cert: %+v", next.Cert)
	}
	if next.WS.StatusInterval != 99 {
		t.Fatalf("explicit ws overwritten: %+v", next.WS)
	}
	if len(next.Nodes) != 1 || next.Nodes[0].NodeID != 9 {
		t.Fatalf("explicit nodes overwritten: %+v", next.Nodes)
	}
	if next.Runtime.GoMemLimit != "20MiB" || next.Runtime.GoGCPercent != 33 {
		t.Fatalf("explicit runtime overwritten: %+v", next.Runtime)
	}
	if next.Standalone != nextStandalone || next.Standalone.Enabled {
		t.Fatalf("explicit standalone overwritten: %+v", next.Standalone)
	}
	if next.Log3.DataDir != "/new/log3" {
		t.Fatalf("explicit log3 overwritten: %+v", next.Log3)
	}
	if next.Kernel.CustomConfig != "/new/custom.json" {
		t.Fatalf("explicit kernel custom_config overwritten: %q", next.Kernel.CustomConfig)
	}
	if len(next.Kernel.CustomRoute) != 1 || next.Kernel.CustomRoute[0]["new"] != true {
		t.Fatalf("explicit kernel custom_route overwritten: %+v", next.Kernel.CustomRoute)
	}
	if len(next.Kernel.CustomOutbound) != 1 || next.Kernel.CustomOutbound[0]["new"] != true {
		t.Fatalf("explicit kernel custom_outbound overwritten: %+v", next.Kernel.CustomOutbound)
	}
	if next.Kernel.GeoDataDir != "/new/geo" {
		t.Fatalf("explicit kernel geo_data_dir overwritten: %q", next.Kernel.GeoDataDir)
	}
	if next.Machine.DiagnosticsASNTable != "/new/asn.csv" {
		t.Fatalf("explicit machine diagnostics_asn_table overwritten: %q", next.Machine.DiagnosticsASNTable)
	}
}
