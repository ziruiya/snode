package config

import (
	"strings"
	"testing"
)

// FP-N-35: neutral PANEL_* names take precedence; legacy names fall back.
func TestPANELENVPriorityAndFallback(t *testing.T) {
	t.Setenv("PANEL_URL", "https://new.example.com")
	t.Setenv("API_HOST", "https://old.example.com")
	t.Setenv("PANEL_TOKEN", "new-token")
	t.Setenv("API_KEY", "old-token")
	t.Setenv("PANEL_NODE_ID", "9")
	t.Setenv("NODE_ID", "3")
	t.Setenv("PANEL_KERNEL", "xray")
	t.Setenv("PANEL_DOMAIN", "new.example.com")
	// Note (F-N-05-02): applyEnvOverrides is a raw setter layer — it
	// deliberately performs no validation, so it can place "xray" in
	// Kernel.Type here. The xray code gate lives in Load -> validate ->
	// CheckKernelEnabled and is pinned end-to-end by
	// TestEnvKernelXrayRejectedAtLoad below; this test only pins env
	// name priority/fallback.
	cfg := &Config{}
	cfg.applyEnvOverrides()
	if cfg.Panel.URL != "https://new.example.com" || cfg.Panel.Token != "new-token" || cfg.Panel.NodeID != 9 {
		t.Fatalf("panel = %+v", cfg.Panel)
	}
	if cfg.Kernel.Type != "xray" || cfg.Cert.Domain != "new.example.com" || !cfg.Cert.AutoTLS {
		t.Fatalf("kernel/cert = %+v %+v", cfg.Kernel, cfg.Cert)
	}

	t.Setenv("PANEL_URL", "")
	t.Setenv("PANEL_TOKEN", "")
	t.Setenv("PANEL_NODE_ID", "")
	cfg2 := &Config{}
	cfg2.applyEnvOverrides()
	if cfg2.Panel.URL != "https://old.example.com" || cfg2.Panel.Token != "old-token" || cfg2.Panel.NodeID != 3 {
		t.Fatalf("legacy fallback panel = %+v", cfg2.Panel)
	}
}

// TestEnvKernelXrayRejectedAtLoad pins the F-N-05-02 gate end to end:
// PANEL_KERNEL=xray arriving through the environment must be rejected by
// Load exactly like a YAML kernel.type: xray (see TestLoad_XrayKernel),
// so the env override layer cannot bypass the code gate.
func TestEnvKernelXrayRejectedAtLoad(t *testing.T) {
	t.Setenv("PANEL_KERNEL", "xray")
	path := writeTemp(t, `
panel:
  url: "https://example.com"
  token: "tok"
  node_id: 1
kernel:
  type: "singbox"
`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "xray kernel disabled by code gate") {
		t.Fatalf("expected xray gate error for env-selected kernel, got %v", err)
	}
}
