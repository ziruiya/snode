package config

import (
	"os"
	"path/filepath"
	"testing"
)

// F-N-02-29 contract revision A (wave-7 track-3 adjudication):
// token_env is the sole credential source. A config file that carries
// only token_env references (no inline tokens) must resolve both the
// panel and the machine token from the named environment variables.
func TestT3TokenEnvIsSoleCredentialSource(t *testing.T) {
	t.Setenv("T3_PANEL_TOKEN", "panel-secret")
	t.Setenv("T3_MACHINE_TOKEN", "machine-secret")
	yml := "instances:\n" +
		"  - id: node-1\n" +
		"    panel:\n" +
		"      url: https://panel.example\n" +
		"      token_env: T3_PANEL_TOKEN\n" +
		"      node_id: 7\n" +
		"  - id: mach-1\n" +
		"    panel:\n" +
		"      url: https://panel.example\n" +
		"    machine:\n" +
		"      machine_id: 9\n" +
		"      token_env: T3_MACHINE_TOKEN\n"
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, err := LoadRoot(path)
	if err != nil {
		t.Fatalf("LoadRoot: %v", err)
	}
	if len(rc.Instances) != 2 {
		t.Fatalf("instances = %d, want 2", len(rc.Instances))
	}
	if rc.Instances[0].Panel.Token != "panel-secret" {
		t.Errorf("panel token = %q, want env-resolved", rc.Instances[0].Panel.Token)
	}
	if rc.Instances[1].Machine == nil || rc.Instances[1].Machine.Token != "machine-secret" {
		t.Errorf("machine token not env-resolved: %+v", rc.Instances[1].Machine)
	}
}
