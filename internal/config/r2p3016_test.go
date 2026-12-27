package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func standaloneCfg(users []StandaloneUser) *Config {
	return &Config{Standalone: &StandaloneConfig{
		Enabled: true,
		Node:    StandaloneNodeConfig{Protocol: "vless", ServerPort: 443},
		Users:   users,
	}}
}

// F-N-05-04: negative speed/device limits must be rejected.
func TestR2P3016StandaloneRejectsNegativeLimits(t *testing.T) {
	u := "11111111-1111-1111-1111-111111111111"
	for _, user := range []StandaloneUser{
		{ID: 1, UUID: u, SpeedLimit: -1},
		{ID: 1, UUID: u, DeviceLimit: -2},
	} {
		if err := standaloneCfg([]StandaloneUser{user}).validateStandalone(); err == nil {
			t.Fatalf("expected error for user %+v", user)
		}
	}
	if err := standaloneCfg([]StandaloneUser{{ID: 1, UUID: u, SpeedLimit: 0, DeviceLimit: 0}}).validateStandalone(); err != nil {
		t.Fatalf("zero limits must stay valid: %v", err)
	}
}

// F-N-05-05: the same UUID in different cases is a duplicate; distinct
// non-UUID passwords differing only by case are not.
func TestR2P3016StandaloneUUIDCaseDedup(t *testing.T) {
	upper := "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
	lower := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	err := standaloneCfg([]StandaloneUser{{ID: 1, UUID: upper}, {ID: 2, UUID: lower}}).validateStandalone()
	if err == nil || !strings.Contains(err.Error(), "duplicates") {
		t.Fatalf("expected duplicate error for case-variant UUIDs, got %v", err)
	}
	// Merge note (train-node): the password case runs under a
	// password protocol (shadowsocks). Under vless the values would
	// be rejected by R2-P2-014 F-N-05-03 protocol-typed UUID format
	// validation before dedup is even reached; F-N-05-05 dedup-key
	// semantics for non-UUID credentials apply to password-type
	// protocols (see the F-N-05-05 finding text itself).
	ssCfg := &Config{Standalone: &StandaloneConfig{
		Enabled: true,
		Node:    StandaloneNodeConfig{Protocol: "shadowsocks", ServerPort: 443},
		Users:   []StandaloneUser{{ID: 1, UUID: "Secret"}, {ID: 2, UUID: "secret"}},
	}}
	if err := ssCfg.validateStandalone(); err != nil {
		t.Fatalf("case-distinct non-UUID passwords must not be deduped: %v", err)
	}
}

// F-N-05-06: nil callbacks are rejected at construction.
func TestR2P3016WatcherRejectsNilCallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("kernel:\n  type: singbox\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WatchConfig(context.Background(), path, nil); err == nil {
		t.Fatal("WatchConfig(nil) expected error")
	}
	if _, err := WatchConfigRoot(context.Background(), path, nil); err == nil {
		t.Fatal("WatchConfigRoot(nil) expected error")
	}
}

// F-N-05-07: a burst of writes inside one debounce window coalesces to
// exactly one reload.
func TestR2P3016WatcherCoalescesBurst(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	content := []byte("panel:\n  url: \"https://example.com\"\n  token: \"tok\"\n  node_id: 1\nkernel:\n  type: \"singbox\"\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	w, err := WatchConfig(context.Background(), path, func(*Config) { calls.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(2500 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 coalesced reload, got %d", got)
	}
}
