package model

import (
	"strings"
	"testing"
)

func socksOutbound(tag, proxyTag string) OutboundConfig {
	return OutboundConfig{Tag: tag, Protocol: "socks", ProxyTag: proxyTag, Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}
}

// F-N-22-13: proxy_tag cycles between custom outbounds must be rejected
// by the validator instead of passing through to kernel build time.
func TestValidateCustomOutboundsProxyTagCycles(t *testing.T) {
	t.Run("two node cycle", func(t *testing.T) {
		err := ValidateCustomOutbounds([]OutboundConfig{socksOutbound("a", "b"), socksOutbound("b", "a")})
		if err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("expected cycle error, got %v", err)
		}
		if !strings.Contains(err.Error(), "a") || !strings.Contains(err.Error(), "b") {
			t.Fatalf("cycle error should name the tags involved, got %v", err)
		}
	})
	t.Run("three node cycle", func(t *testing.T) {
		err := ValidateCustomOutbounds([]OutboundConfig{socksOutbound("a", "b"), socksOutbound("b", "c"), socksOutbound("c", "a")})
		if err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("expected cycle error, got %v", err)
		}
	})
	t.Run("cycle not containing the chain head", func(t *testing.T) {
		err := ValidateCustomOutbounds([]OutboundConfig{socksOutbound("head", "b"), socksOutbound("b", "c"), socksOutbound("c", "b")})
		if err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("expected cycle error, got %v", err)
		}
	})
	t.Run("case insensitive cycle", func(t *testing.T) {
		err := ValidateCustomOutbounds([]OutboundConfig{socksOutbound("Alpha", "BETA"), socksOutbound("Beta", "alpha")})
		if err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("expected cycle error, got %v", err)
		}
	})
	t.Run("long acyclic chain still valid", func(t *testing.T) {
		err := ValidateCustomOutbounds([]OutboundConfig{socksOutbound("a", "b"), socksOutbound("b", "c"), socksOutbound("c", "direct")})
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})
	t.Run("chain ending at additional tag still valid", func(t *testing.T) {
		err := ValidateCustomOutboundsForKernel([]OutboundConfig{socksOutbound("a", "b"), socksOutbound("b", "panel-extra")}, "", []string{"panel-extra"})
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})
}
