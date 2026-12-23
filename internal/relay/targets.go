package relay

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/ziruiya/xboard-node/internal/panel"
)

// relayLookupNetIP resolves a target hostname. It is a package-level
// seam (defaulting to the system resolver) so tests can pin name
// resolution deterministically instead of depending on the host's
// /etc/hosts or DNS configuration (F-N-26-06).
var relayLookupNetIP = net.DefaultResolver.LookupNetIP

// relayResolveTimeout bounds ONE hostname lookup. Each distinct
// hostname gets its own budget (F-N-26-18): a single slow name must
// not consume the resolution budget of every other rule.
var relayResolveTimeout = 5 * time.Second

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
	cache := make(map[string][]netip.Addr)
	for code, spec := range desired {
		ips := cache[spec.TargetHost]
		if len(ips) == 0 {
			if ip, err := netip.ParseAddr(spec.TargetHost); err == nil {
				ips = []netip.Addr{ip}
			} else {
				// F-N-26-18: this hostname gets its own lookup
				// budget; the shared parent ctx only carries
				// caller cancellation.
				lookupCtx, cancel := context.WithTimeout(ctx, relayResolveTimeout)
				ips, err = relayLookupNetIP(lookupCtx, "ip", spec.TargetHost)
				cancel()
				if err != nil {
					// F-N-26-21: resolution errors cross the ACK
					// error surface to the panel; they must not
					// echo rule codes or target hostnames (the
					// resolver's own error text names the host,
					// so the cause is not wrapped either).
					return nil, fmt.Errorf("relay target resolution failed")
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("relay target resolved to no addresses")
				}
				// F-N-26-17: pin deterministically. DNS answer
				// order is not stable across lookups; sorting
				// makes the same hostname pin to the same
				// address on every round.
				sort.Slice(ips, func(i, j int) bool { return ips[i].Compare(ips[j]) < 0 })
			}
			cache[spec.TargetHost] = ips
		}
		for _, ip := range ips {
			if err := checkRelayTarget(spec, ip, local, listeners); err != nil {
				return nil, err
			}
		}
		// F-N-26-19: keep the zone of a link-local target. Unmap
		// drops the zone of an IPv4-mapped address, and a zone
		// cannot be re-attached to the unmapped IPv4 form
		// (netip zones exist only on IPv6 addresses), so a zoned
		// address is pinned in its original form.
		pinned := ips[0]
		if pinned.Zone() != "" {
			targets[code] = pinned.String()
		} else {
			targets[code] = pinned.Unmap().String()
		}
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
		// F-N-26-20: an unparseable ListenIP is treated as a
		// wildcard (fail-closed). Skipping the listener instead
		// would silently open a loop-detection gap for a
		// panel-supplied invalid listen address.
		wildcard := listener.ListenIP == "" || err != nil || bind.Unmap().IsUnspecified()
		if !wildcard && ip != bind.Unmap().WithZone("") {
			continue
		}
		for transport := range specTransports(listener) {
			if transports[transport] {
				// F-N-26-21: no rule codes, addresses or ports in
				// this message — it crosses the ACK error surface
				// to the panel and would leak the node's rule
				// topology.
				return fmt.Errorf("relay target loops to local listener")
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
