package model

import (
	"fmt"
	"net"
	"strings"

	"github.com/ziruiya/xboard-node/internal/config"
)

func ValidateNodeSpec(n *NodeSpec, kcfg config.KernelConfig) error {
	// F-N-23-15: a nil spec is a missing configuration, not a valid
	// one. Returning nil here made the *Validated constructors report
	// success with a nil spec (F-N-23-06 / F-N-23-10).
	if n == nil {
		return fmt.Errorf("node spec is nil")
	}
	// F-N-23-16: basic field sanity, so a spec with no protocol, an
	// out-of-range port, a malformed listen IP or negative bandwidth
	// cannot pass validation into the kernel startup path.
	if strings.TrimSpace(n.Protocol) == "" {
		return fmt.Errorf("protocol is required")
	}
	if n.ServerPort < 1 || n.ServerPort > 65535 {
		return fmt.Errorf("server_port %d is out of range (1-65535)", n.ServerPort)
	}
	if ip := strings.TrimSpace(n.ListenIP); ip != "" && net.ParseIP(ip) == nil {
		return fmt.Errorf("listen_ip %q is not a valid IP address", n.ListenIP)
	}
	if n.UpMbps < 0 {
		return fmt.Errorf("up_mbps must not be negative (got %d)", n.UpMbps)
	}
	if n.DownMbps < 0 {
		return fmt.Errorf("down_mbps must not be negative (got %d)", n.DownMbps)
	}

	effectiveKernelType := strings.TrimSpace(kcfg.Type)
	if effectiveKernelType == "" {
		effectiveKernelType = strings.TrimSpace(n.KernelType)
	}
	kernelType, err := normalizeKernelType(effectiveKernelType)
	if err != nil {
		return fmt.Errorf("normalize kernel type: %w", err)
	}

	additionalOutboundSources, err := collectAdditionalOutboundTagSources(kcfg.CustomConfig, kcfg.CustomOutbound)
	if err != nil {
		return fmt.Errorf("collect additional outbound tags: %w", err)
	}
	if err := validateOutboundTagCollisions(n.CustomOutbounds, additionalOutboundSources); err != nil {
		return fmt.Errorf("validate outbound tags: %w", err)
	}
	additionalTags := additionalTagNames(additionalOutboundSources)
	availableTags := buildAvailableOutboundTags(n.CustomOutbounds, additionalTags)
	if err := ValidateCustomOutboundsForKernel(n.CustomOutbounds, kernelType, additionalTags); err != nil {
		return fmt.Errorf("validate custom outbounds: %w", err)
	}
	if err := ValidateCustomRouteRules(n.CustomRouteRules, kernelType, availableTags); err != nil {
		return fmt.Errorf("validate custom route rules: %w", err)
	}
	if err := validateTransportKernel(n.Network, kernelType); err != nil {
		return err
	}
	return nil
}

// singboxUnsupportedTransports lists transport types that sing-box does not support.
var singboxUnsupportedTransports = map[string]bool{
	"xhttp":     true,
	"splithttp": true,
}

func validateTransportKernel(network, kernelType string) error {
	net := strings.ToLower(strings.TrimSpace(network))
	if kernelType == "singbox" && singboxUnsupportedTransports[net] {
		// F-N-23-17: use the resolved fallback kernel instead of
		// discarding it. If the fallback is unavailable, say so in
		// the context of the unsupported transport rather than
		// surfacing a bare kernel-enabled error that misleads
		// troubleshooting.
		resolved, err := ResolveKernelForTransport(net, kernelType)
		if err != nil {
			return fmt.Errorf("transport %q is not supported by sing-box kernel and fallback kernel is unavailable: %w", net, err)
		}
		return fmt.Errorf("transport %q is not supported by sing-box kernel; use %s kernel instead", net, resolved)
	}
	return nil
}

// ResolveKernelForTransport checks whether the kernel required by a transport can run.
func ResolveKernelForTransport(network, configuredKernel string) (string, error) {
	net := strings.ToLower(strings.TrimSpace(network))
	if configuredKernel == "singbox" && singboxUnsupportedTransports[net] {
		configuredKernel = "xray"
	}
	if err := config.CheckKernelEnabled(configuredKernel); err != nil {
		return "", fmt.Errorf("transport %q: %w", net, err)
	}
	return configuredKernel, nil
}

func normalizeKernelType(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "singbox", "sing-box":
		return "singbox", nil
	case "xray":
		return "xray", nil
	default:
		return "", fmt.Errorf("unsupported kernel type %q", value)
	}
}

func buildAvailableOutboundTags(structured []OutboundConfig, rawTags []string) map[string]struct{} {
	available := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, outbound := range structured {
		tag := strings.ToLower(strings.TrimSpace(outbound.Tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	for _, tag := range rawTags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	return available
}
