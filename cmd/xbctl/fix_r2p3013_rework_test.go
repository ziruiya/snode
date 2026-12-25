package main

// R2-P3-013 rework (F-N-02-30 only): the write-back validation in
// writeRootConfig must compare every field that writeRootConfig
// writes — instance ID, both credential fields and their env names,
// panel node type, and every structured subsection — so a marshal
// regression that drops any of them is refused instead of written.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"gopkg.in/yaml.v3"
)

func r3013ReworkRoot() *config.RootConfig {
	root := &config.RootConfig{}
	root.Config.HealthPort = 65530
	root.Config.Log = config.LogConfig{Level: "debug", Output: "/var/log/node.log"}
	root.Config.Kernel = config.KernelConfig{
		Type: "singbox", ConfigDir: "/etc/snode", LogLevel: "warn",
		GeoDataDir: "/geo", CustomConfig: "/custom.json",
		CustomRoute:    []map[string]any{{"action": "route"}},
		CustomOutbound: []map[string]any{{"tag": "direct"}},
	}
	root.Config.Node = config.NodeConfig{PushInterval: 11, PullInterval: 12, TrackInterval: 13, DeviceReportInterval: 14}
	root.Config.WS = config.WSConfig{StatusInterval: 21, HandshakeTimeout: 22, BackoffInitial: 23, BackoffMax: 24, DiscoveryInterval: 25}
	root.Config.Runtime = config.RuntimeConfig{GoMemLimit: "512MiB", GoGCPercent: 77}
	root.Config.Cert = config.CertConfig{
		AutoTLS: true, Domain: "top.example", Email: "a@b.example",
		CertFile: "/cert.pem", KeyFile: "/key.pem", CertDir: "/certs",
		HTTPPort: 8080, CertMode: "dns", DNSProvider: "cloudflare",
		DNSEnv: map[string]string{"CF_API_TOKEN": "tok"},
	}
	root.Config.Log3 = config.Log3Config{DataDir: "/var/log3-top", PollEverySeconds: 31}
	root.Config.Standalone = &config.StandaloneConfig{Enabled: true}

	node := config.Config{InstanceID: "node-1", HealthPort: 65531}
	node.Panel = config.PanelConfig{URL: "https://panel.example", Token: "direct-tok", TokenEnv: "ENV_NODE", NodeID: 7, NodeType: "vless"}
	node.Kernel = config.KernelConfig{
		Type: "xray", ConfigDir: "/etc/snode/instances/node-1", LogLevel: "error",
		GeoDataDir: "/geo2", CustomConfig: "/c2.json",
		CustomRoute: []map[string]any{{"action": "sniff"}},
	}
	node.Log = config.LogConfig{Level: "info", Output: "stdout"}
	node.Node = config.NodeConfig{PushInterval: 41, PullInterval: 42, TrackInterval: 43, DeviceReportInterval: 44}
	node.WS = config.WSConfig{StatusInterval: 51, HandshakeTimeout: 52, BackoffInitial: 53, BackoffMax: 54, DiscoveryInterval: 55}
	node.Runtime = config.RuntimeConfig{GoMemLimit: "256MiB", GoGCPercent: 66}
	node.Cert = config.CertConfig{Domain: "node.example", CertMode: "self"}
	node.Log3 = config.Log3Config{DataDir: "/var/log3-node"}
	node.Standalone = &config.StandaloneConfig{Enabled: true}
	node.Nodes = []config.NodeEntry{{NodeID: 3, NodeType: "trojan"}}

	mach := config.Config{InstanceID: "mach-1"}
	mach.Panel = config.PanelConfig{URL: "https://panel.example"}
	mach.Kernel = config.KernelConfig{Type: "singbox", ConfigDir: "/etc/snode/instances/mach-1"}
	mach.Log = config.LogConfig{Level: "info", Output: "stdout"}
	mach.Machine = &config.MachineConfig{MachineID: 9, Token: "mtok", TokenEnv: "ENV_MACH", DiagnosticsASNTable: "/asn.mmdb"}
	mach.Node = config.NodeConfig{DeviceReportInterval: 99, PushInterval: 98}

	root.Instances = []config.Config{node, mach}
	return root
}

// writeAndParse runs the real write path and returns the written
// bytes plus the file representation parsed back from them.
func r3013ReworkWriteAndParse(t *testing.T, root *config.RootConfig) ([]byte, fileRootConfig) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := writeRootConfig(path, root); err != nil {
		t.Fatalf("writeRootConfig: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out fileRootConfig
	if err := yaml.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return data, out
}

func TestR3013ReworkValidateAcceptsFullRoundTrip(t *testing.T) {
	root := r3013ReworkRoot()
	data, out := r3013ReworkWriteAndParse(t, root)
	if err := validateMarshalledConfig(data, out, root.Instances, &root.Config); err != nil {
		t.Fatalf("untampered output must validate (F-N-02-30): %v", err)
	}
}

// Mutation class 1: a marshal/write-side regression that drops a
// credential field (or rewrites the instance ID) must fail the
// write-back validation. The pre-rework check compared none of these
// fields, so every case here passed it (false green).
func TestR3013ReworkValidateRejectsCredentialAndIDLoss(t *testing.T) {
	root := r3013ReworkRoot()
	_, base := r3013ReworkWriteAndParse(t, root)
	mutations := []struct {
		name   string
		mutate func(*fileRootConfig)
	}{
		// "panel/machine token dropped" mutations are no longer in
		// this list: under contract revision A (F-N-02-29, wave-7
		// track-3) both fixture instances carry token_env, so the
		// file form legitimately omits inline tokens. Token loss for
		// env-less configs is pinned by
		// TestT3ValidateRejectsTokenLossWithoutTokenEnv below.
		{"panel token_env dropped", func(o *fileRootConfig) { o.Instances[0].Panel.TokenEnv = "" }},
		{"machine token_env dropped", func(o *fileRootConfig) { o.Instances[1].Machine.TokenEnv = "" }},
		{"panel node_type dropped", func(o *fileRootConfig) { o.Instances[0].Panel.NodeType = "" }},
		{"instance id rewritten", func(o *fileRootConfig) { o.Instances[0].ID = "other-1" }},
		{"instance ids swapped", func(o *fileRootConfig) {
			o.Instances[0].ID, o.Instances[1].ID = o.Instances[1].ID, o.Instances[0].ID
		}},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			raw, err := yaml.Marshal(&base)
			if err != nil {
				t.Fatal(err)
			}
			var mutated fileRootConfig
			if err := yaml.Unmarshal(raw, &mutated); err != nil {
				t.Fatal(err)
			}
			m.mutate(&mutated)
			data, err := yaml.Marshal(&mutated)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateMarshalledConfig(data, mutated, root.Instances, &root.Config); err == nil {
				t.Fatalf("mutation %q must fail validation (F-N-02-30)", m.name)
			}
		})
	}
}

// Mutation class 2: a marshal/write-side regression that drops a
// structured subsection (or one of its key fields) must fail the
// write-back validation.
func TestR3013ReworkValidateRejectsSubsectionLoss(t *testing.T) {
	root := r3013ReworkRoot()
	_, base := r3013ReworkWriteAndParse(t, root)
	mutations := []struct {
		name   string
		mutate func(*fileRootConfig)
	}{
		{"kernel config_dir dropped", func(o *fileRootConfig) { o.Instances[0].Kernel.ConfigDir = "" }},
		{"kernel custom_route dropped", func(o *fileRootConfig) { o.Instances[0].Kernel.CustomRoute = nil }},
		{"kernel custom_outbound dropped", func(o *fileRootConfig) { o.Kernel.CustomOut = nil }},
		{"log level dropped", func(o *fileRootConfig) { o.Instances[0].Log.Level = "" }},
		{"node intervals dropped", func(o *fileRootConfig) { o.Instances[0].Node = nil }},
		{"runtime dropped", func(o *fileRootConfig) { o.Instances[0].Runtime = nil }},
		{"ws dropped", func(o *fileRootConfig) { o.Instances[0].WS = nil }},
		{"cert dropped", func(o *fileRootConfig) { o.Instances[0].Cert = nil }},
		{"log3 dropped", func(o *fileRootConfig) { o.Instances[0].Log3 = nil }},
		{"standalone dropped", func(o *fileRootConfig) { o.Instances[0].Standalone = nil }},
		{"nodes dropped", func(o *fileRootConfig) { o.Instances[0].Nodes = nil }},
		{"machine asn table dropped", func(o *fileRootConfig) { o.Instances[1].Machine.DiagnosticsASNTable = "" }},
		{"machine node intervals dropped", func(o *fileRootConfig) { o.Instances[1].Node = nil }},
		{"top-level kernel dropped", func(o *fileRootConfig) { o.Kernel = nil }},
		{"top-level log dropped", func(o *fileRootConfig) { o.Log = nil }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			raw, err := yaml.Marshal(&base)
			if err != nil {
				t.Fatal(err)
			}
			var mutated fileRootConfig
			if err := yaml.Unmarshal(raw, &mutated); err != nil {
				t.Fatal(err)
			}
			m.mutate(&mutated)
			data, err := yaml.Marshal(&mutated)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateMarshalledConfig(data, mutated, root.Instances, &root.Config); err == nil {
				t.Fatalf("mutation %q must fail validation (F-N-02-30)", m.name)
			}
		})
	}
}

// Contract revision A keeps the F-N-02-30 write-back guard at full
// strength for env-less configs: there the inline token is the sole
// credential, and dropping it must still fail validation.
func TestT3ValidateRejectsTokenLossWithoutTokenEnv(t *testing.T) {
	root := r3013ReworkRoot()
	root.Instances[0].Panel.TokenEnv = ""
	root.Instances[1].Machine.TokenEnv = ""
	_, base := r3013ReworkWriteAndParse(t, root)
	for _, tc := range []struct {
		name   string
		mutate func(*fileRootConfig)
	}{
		{"panel token dropped", func(o *fileRootConfig) { o.Instances[0].Panel.Token = "" }},
		{"machine token dropped", func(o *fileRootConfig) { o.Instances[1].Machine.Token = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := yaml.Marshal(&base)
			if err != nil {
				t.Fatal(err)
			}
			var mutated fileRootConfig
			if err := yaml.Unmarshal(raw, &mutated); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&mutated)
			data, err := yaml.Marshal(&mutated)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateMarshalledConfig(data, mutated, root.Instances, &root.Config); err == nil {
				t.Fatalf("mutation %q must fail validation", tc.name)
			}
		})
	}
}
