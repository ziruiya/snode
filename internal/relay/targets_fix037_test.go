package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/panel"
)

func fix037Addrs() ([]net.Addr, error) {
	return []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
	}, nil
}

func fix037Desired(host string, port int) map[string]panel.RelayRule {
	return map[string]panel.RelayRule{
		"FIX037": {RuleCode: "FIX037", Transport: "tcp", ListenIP: "127.0.0.1", ListenPort: 31001, TargetHost: host, TargetPort: port},
	}
}

// F-N-26-17: the pinned address must not depend on DNS answer order.
func TestFix037PinIsOrderIndependent(t *testing.T) {
	orig := relayLookupNetIP
	defer func() { relayLookupNetIP = orig }()
	orders := [][]netip.Addr{
		{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.7")},
		{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.3")},
	}
	call := 0
	relayLookupNetIP = func(_ context.Context, _ string, _ string) ([]netip.Addr, error) {
		ips := orders[call%len(orders)]
		call++
		return append([]netip.Addr(nil), ips...), nil
	}
	var pins []string
	for i := 0; i < 2; i++ {
		targets, err := resolveRelayTargets(context.Background(), fix037Desired("multi.example", 443), nil, fix037Addrs)
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, targets["FIX037"])
	}
	if pins[0] != "192.0.2.3" || pins[1] != pins[0] {
		t.Fatalf("pins = %v, want the deterministic lowest address 192.0.2.3 both rounds", pins)
	}
}

// F-N-26-18: each hostname gets its own lookup budget. Two lookups
// that each take 200ms must both succeed under a 300ms per-host
// budget; under the old single shared budget the second lookup
// would be killed by the first one's consumption.
func TestFix037PerHostnameLookupBudget(t *testing.T) {
	origLookup, origTimeout := relayLookupNetIP, relayResolveTimeout
	defer func() { relayLookupNetIP, relayResolveTimeout = origLookup, origTimeout }()
	relayResolveTimeout = 300 * time.Millisecond
	relayLookupNetIP = func(ctx context.Context, _ string, _ string) ([]netip.Addr, error) {
		select {
		case <-time.After(200 * time.Millisecond):
			return []netip.Addr{netip.MustParseAddr("192.0.2.44")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	desired := fix037Desired("a.example", 443)
	desired["FIX037B"] = panel.RelayRule{RuleCode: "FIX037B", Transport: "tcp", ListenIP: "127.0.0.1", ListenPort: 31002, TargetHost: "b.example", TargetPort: 443}
	targets, err := resolveRelayTargets(context.Background(), desired, nil, fix037Addrs)
	if err != nil {
		t.Fatalf("per-host budgets rejected a resolvable document: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("targets = %v, want both rules pinned", targets)
	}
}

// F-N-26-19: a pinned link-local address keeps its IPv6 zone, also
// in the IPv4-mapped form where Unmap alone would drop it.
func TestFix037PinPreservesZone(t *testing.T) {
	for host, want := range map[string]string{
		"fe80::1%eth0":            "fe80::1%eth0",
		"::ffff:192.168.0.1%eth0": "::ffff:192.168.0.1%eth0",
	} {
		targets, err := resolveRelayTargets(context.Background(), fix037Desired(host, 443), nil, fix037Addrs)
		if err != nil {
			t.Fatal(err)
		}
		if targets["FIX037"] != want {
			t.Fatalf("pin for %q = %q, want %q (zone preserved)", host, targets["FIX037"], want)
		}
	}
}

// F-N-26-20: an unparseable ListenIP must not skip the loop check.
func TestFix037UnparseableListenIPFailsClosed(t *testing.T) {
	spec := panel.RelayRule{RuleCode: "SRC", Transport: "tcp", TargetHost: "127.0.0.1", TargetPort: 10001}
	listener := panel.RelayRule{RuleCode: "LST", Transport: "tcp", ListenIP: "not-an-ip", ListenPort: 10001}
	local := map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true}
	err := checkRelayTarget(spec, netip.MustParseAddr("127.0.0.1"), local, []panel.RelayRule{listener})
	if err == nil || !strings.Contains(err.Error(), "loops to local") {
		t.Fatalf("unparseable ListenIP skipped the loop check, err = %v", err)
	}
}

// F-N-26-21: errors crossing the ACK surface carry no rule codes,
// hostnames or addresses.
func TestFix037ErrorsDoNotLeakTopology(t *testing.T) {
	orig := relayLookupNetIP
	defer func() { relayLookupNetIP = orig }()
	relayLookupNetIP = func(_ context.Context, _ string, name string) ([]netip.Addr, error) {
		return nil, errors.New("dns exploded for " + name)
	}
	_, err := resolveRelayTargets(context.Background(), fix037Desired("secret-host.example", 443), nil, fix037Addrs)
	if err == nil {
		t.Fatal("resolution failure expected")
	}
	for _, leak := range []string{"FIX037", "secret-host"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("resolution error %q leaks %q", err, leak)
		}
	}
	spec := panel.RelayRule{RuleCode: "SRCX", Transport: "tcp", TargetHost: "127.0.0.1", TargetPort: 10001}
	listener := panel.RelayRule{RuleCode: "LSTX", Transport: "tcp", ListenIP: "0.0.0.0", ListenPort: 10001}
	local := map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true}
	err = checkRelayTarget(spec, netip.MustParseAddr("127.0.0.1"), local, []panel.RelayRule{listener})
	if err == nil {
		t.Fatal("loop error expected")
	}
	for _, leak := range []string{"SRCX", "LSTX", "127.0.0.1"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("loop error %q leaks %q", err, leak)
		}
	}
}
