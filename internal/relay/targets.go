package relay

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/ziruiya/xboard-node/internal/panel"
)

func resolveRelayTargets(ctx context.Context, desired map[string]panel.RelayRule, running []panel.RelayRule, interfaceAddrs func() ([]net.Addr, error)) (map[string]string, error) {
	targets := make(map[string]string, len(desired))
	if len(desired) == 0 {
		return targets, nil
	}
	listeners := make([]panel.RelayRule, 0, len(desired)+len(running))
	for _, spec := range desired {
		listeners = append(listeners, spec)
	}
	listeners = append(listeners, running...)
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("enumerate relay interface addresses: %w", err)
	}
	local := make(map[netip.Addr]bool, len(addrs))
	for _, addr := range addrs {
		if ip, ok := interfaceAddrIP(addr); ok {
			local[ip] = true
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cache := make(map[string][]netip.Addr)
	for code, spec := range desired {
		ips := cache[spec.TargetHost]
		if len(ips) == 0 {
			if ip, err := netip.ParseAddr(spec.TargetHost); err == nil {
				ips = []netip.Addr{ip}
			} else {
				ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", spec.TargetHost)
				if err != nil {
					return nil, fmt.Errorf("rule %s resolve target %q: %w", code, spec.TargetHost, err)
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("rule %s target %q resolved to no addresses", code, spec.TargetHost)
				}
			}
			cache[spec.TargetHost] = ips
		}
		for _, ip := range ips {
			if err := checkRelayTarget(spec, ip, local, listeners); err != nil {
				return nil, err
			}
		}
		targets[code] = ips[0].Unmap().String()
	}
	return targets, nil
}

func checkRelayTarget(spec panel.RelayRule, ip netip.Addr, local map[netip.Addr]bool, listeners []panel.RelayRule) error {
	ip = ip.Unmap().WithZone("")
	if !local[ip] {
		return nil
	}
	transports := specTransports(spec)
	for _, listener := range listeners {
		if spec.TargetPort == 0 || spec.TargetPort != listener.ListenPort {
			continue
		}
		bind, err := netip.ParseAddr(listener.ListenIP)
		wildcard := listener.ListenIP == "" || (err == nil && bind.Unmap().IsUnspecified())
		if !wildcard && ip != bind.Unmap().WithZone("") {
			continue
		}
		for transport := range specTransports(listener) {
			if transports[transport] {
				return fmt.Errorf("rule %s target %s:%d loops to local %s listener of rule %s",
					spec.RuleCode, ip, spec.TargetPort, transport, listener.RuleCode)
			}
		}
	}
	return nil
}

// interfaceAddrIP extracts the IP from one address returned by
// net.InterfaceAddrs (or a test double for it). Those values come in
// two shapes: *net.IPNet, whose String carries a "/mask" suffix, and
// *net.IPAddr, whose String is the bare IP with no mask. The previous
// code only accepted the ParsePrefix form, so every *net.IPAddr entry
// was silently dropped from the local set, and checkRelayTarget then
// missed targets resolving to such an address — a relay rule could
// loop back into a local listener undetected (F-N-26-16). The zone is
// stripped so the result compares equal to the zone-stripped target
// IPs in checkRelayTarget.
func interfaceAddrIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	var ip net.IP
	switch a := addr.(type) {
	case *net.IPNet:
		if a == nil {
			return netip.Addr{}, false
		}
		ip = a.IP
	case *net.IPAddr:
		if a == nil {
			return netip.Addr{}, false
		}
		ip = a.IP
	default:
		text := addr.String()
		if i := strings.IndexByte(text, '/'); i >= 0 {
			text = text[:i]
		}
		if parsed, err := netip.ParseAddr(text); err == nil {
			return parsed.Unmap().WithZone(""), true
		}
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			return prefix.Addr().Unmap().WithZone(""), true
		}
		return netip.Addr{}, false
	}
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	parsed, err := netip.ParseAddr(ip.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return parsed.Unmap().WithZone(""), true
}
