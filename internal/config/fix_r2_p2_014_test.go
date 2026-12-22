package config

import "testing"

// F-N-05-03: UUID-format protocols must reject non-UUID credentials in
// standalone validation; password-credential protocols must not.
func TestFixR2P2014StandaloneUUIDFormat(t *testing.T) {
	mk := func(protocol, uuid string) *Config {
		return &Config{Standalone: &StandaloneConfig{
			Enabled: true,
			Node:    StandaloneNodeConfig{Protocol: protocol, ServerPort: 8443},
			Users:   []StandaloneUser{{ID: 1, UUID: uuid}},
		}}
	}
	for _, protocol := range []string{"vless", "vmess", "tuic"} {
		if err := mk(protocol, "secret").validateStandalone(); err == nil {
			t.Fatalf("%s: non-UUID credential accepted", protocol)
		}
		if err := mk(protocol, "11111111-1111-1111-1111-111111111111").validateStandalone(); err != nil {
			t.Fatalf("%s: valid UUID rejected: %v", protocol, err)
		}
		if err := mk(protocol, "11111111-1111-1111-1111-11111111111g").validateStandalone(); err == nil {
			t.Fatalf("%s: non-hex UUID accepted", protocol)
		}
		if err := mk(protocol, "11111111111111111111111111111111").validateStandalone(); err == nil {
			t.Fatalf("%s: unhyphenated UUID accepted", protocol)
		}
	}
	for _, protocol := range []string{"shadowsocks", "trojan"} {
		if err := mk(protocol, "secret").validateStandalone(); err != nil {
			t.Fatalf("%s: password credential rejected: %v", protocol, err)
		}
	}
}
