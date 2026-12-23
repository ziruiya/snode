package controlplane

import (
	"context"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

func TestLocalControlPlaneInitial(t *testing.T) {
	cp := NewLocalControlPlane(&config.Config{
		Kernel: config.KernelConfig{Type: "singbox", LogLevel: "warn"},
		Standalone: &config.StandaloneConfig{
			Enabled: true,
			Node:    config.StandaloneNodeConfig{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "aes-128-gcm"},
			// F-N-05-09: use a canonical UUID, not an arbitrary string.
			// The old fixture ("secret") silently blessed validateStandalone
			// accepting any non-empty string as a user credential; a UUID
			// string is also a valid shadowsocks password, so the SS
			// happy path is unchanged.
			Users: []config.StandaloneUser{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}},
		},
	})
	bootstrap, err := cp.Initial(context.Background(), nil, nil, nil)
	if err != nil {
		t.Fatalf("Initial: %v", err)
	}
	if bootstrap.Push != nil {
		t.Fatal("local control plane should not create push client")
	}
	if bootstrap.Config == nil || bootstrap.Config.Protocol != "shadowsocks" {
		t.Fatalf("config: %#v", bootstrap.Config)
	}
	if len(bootstrap.Users) != 1 || bootstrap.Users[0].UUID != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("users: %#v", bootstrap.Users)
	}
}
