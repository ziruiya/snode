package xray

import (
	"context"
	"errors"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-18-06: force-close on a kernel whose Capabilities say it is
// unsupported must return an error, not a false success.
func TestR2P3029ForceCloseReturnsUnsupportedError(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	if err := x.CloseConnection(context.Background(), "conn-1"); !errors.Is(err, errForceCloseUnsupported) {
		t.Fatalf("CloseConnection error = %v, want errForceCloseUnsupported", err)
	}
	if err := x.CloseUserConnections(context.Background(), "uuid-1"); !errors.Is(err, errForceCloseUnsupported) {
		t.Fatalf("CloseUserConnections error = %v, want errForceCloseUnsupported", err)
	}
}

// F-N-18-09: an unknown shadowsocks cipher is a configuration error,
// not a silent default.
func TestR2P3029ParseCipherTypeUnknownFails(t *testing.T) {
	if _, err := parseCipherType("aes-999-gcm"); err == nil {
		t.Fatal("parseCipherType(unknown) returned nil error")
	}
	if _, err := parseCipherType("rot13"); err == nil {
		t.Fatal("parseCipherType(rot13) returned nil error")
	}
	for _, known := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"} {
		if _, err := parseCipherType(known); err != nil {
			t.Fatalf("parseCipherType(%q) error = %v, want nil", known, err)
		}
	}
	// End-to-end: building a MemoryUser with a bogus cipher fails.
	nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: "bogus-cipher"}
	if _, err := toMemoryUser("shadowsocks", nc, model.UserSpec{ID: 1, UUID: "uuid-1"}); err == nil {
		t.Fatal("toMemoryUser with unknown cipher returned nil error")
	}
}

// F-N-18-12: Protocols must mirror the inbound builders in
// config.go — hysteria v2 is served via the full-config path and
// socks/http inbounds exist there too.
func TestR2P3029ProtocolsMirrorConfigBuilders(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	got := x.Protocols()
	want := []string{"vmess", "vless", "trojan", "shadowsocks", "hysteria", "socks", "http"}
	if len(got) != len(want) {
		t.Fatalf("Protocols() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Protocols() = %v, want %v", got, want)
		}
	}
}
