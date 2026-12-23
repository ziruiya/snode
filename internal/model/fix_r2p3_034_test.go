package model

import (
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-23-14: cloning must preserve the nil vs empty distinction of
// the source collections.
func TestClonePreservesEmptyNonNil(t *testing.T) {
	if got := cloneAnyMap(map[string]any{}); got == nil || len(got) != 0 {
		t.Fatalf("cloneAnyMap(empty) = %#v, want empty non-nil", got)
	}
	if got := cloneAnyMap(nil); got != nil {
		t.Fatalf("cloneAnyMap(nil) = %#v, want nil", got)
	}
	if got := cloneMapSlice([]map[string]any{}); got == nil || len(got) != 0 {
		t.Fatalf("cloneMapSlice(empty) = %#v, want empty non-nil", got)
	}
	if got := cloneMapSlice(nil); got != nil {
		t.Fatalf("cloneMapSlice(nil) = %#v, want nil", got)
	}
	if got := cloneStringSlice([]string{}); got == nil || len(got) != 0 {
		t.Fatalf("cloneStringSlice(empty) = %#v, want empty non-nil", got)
	}
	if got := cloneStringSlice(nil); got != nil {
		t.Fatalf("cloneStringSlice(nil) = %#v, want nil", got)
	}
	// A clone of an empty non-nil nested collection through the
	// NodeSpec conversion path keeps the distinction too.
	spec := NodeSpecFromStandalone(&config.Config{Standalone: &config.StandaloneConfig{
		Node: config.StandaloneNodeConfig{NetworkSettings: map[string]any{}},
	}})
	if spec == nil || spec.NetworkSettings == nil {
		t.Fatalf("empty NetworkSettings lost in conversion: %#v", spec)
	}
}

// F-N-23-17: the sing-box-unsupported-transport error must name the
// resolved fallback kernel, and when the fallback is unavailable the
// error must keep the transport context instead of surfacing only a
// bare kernel-enabled failure.
func TestValidateTransportKernelUsesResolvedFallback(t *testing.T) {
	// Determine xray availability in this environment via the same
	// check the resolver uses.
	_, resolveErr := ResolveKernelForTransport("xhttp", "singbox")
	err := validateTransportKernel("xhttp", "singbox")
	if err == nil {
		t.Fatal("expected error for xhttp on singbox, got nil")
	}
	if resolveErr == nil {
		if !strings.Contains(err.Error(), "use xray kernel instead") {
			t.Fatalf("error does not name resolved fallback kernel: %v", err)
		}
	} else {
		if !strings.Contains(err.Error(), "not supported by sing-box") ||
			!strings.Contains(err.Error(), "fallback kernel is unavailable") {
			t.Fatalf("error lost transport context when fallback unavailable: %v", err)
		}
	}
	if err := validateTransportKernel("tcp", "singbox"); err != nil {
		t.Fatalf("supported transport rejected: %v", err)
	}
}
