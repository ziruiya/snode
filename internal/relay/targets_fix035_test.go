package relay

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/panel"
)

// F-N-26-16 regression: net.InterfaceAddrs may return *net.IPAddr
// values, whose String has no "/mask" suffix. Those entries must land
// in the local set, or a target resolving to such an address escapes
// the loop check.
func TestFix035IPAddrFormLocalAddressBlocksLoop(t *testing.T) {
	listener := panel.RelayRule{RuleCode: "listener", Transport: "tcp", ListenIP: "0.0.0.0", ListenPort: 10001, TargetHost: "192.0.2.50", TargetPort: 443}
	source := panel.RelayRule{RuleCode: "source", Transport: "tcp", ListenIP: "127.0.0.1", ListenPort: 10002, TargetHost: "192.0.2.19", TargetPort: listener.ListenPort}
	desired := map[string]panel.RelayRule{"listener": listener, "source": source}
	interfaceAddrs := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPAddr{IP: net.ParseIP("192.0.2.19")},
			&net.IPAddr{IP: net.ParseIP("127.0.0.1")},
		}, nil
	}
	targets, err := resolveRelayTargets(context.Background(), desired, nil, interfaceAddrs)
	if err == nil || !strings.Contains(err.Error(), "loops to local") {
		t.Fatalf("expected loop rejection for IPAddr-form local address, got targets=%v err=%v", targets, err)
	}
}

func TestFix035IPAddrIPv4MappedAndZoneStripped(t *testing.T) {
	cases := []struct {
		addr net.Addr
		want string
	}{
		{&net.IPAddr{IP: net.ParseIP("192.0.2.19")}, "192.0.2.19"},
		{&net.IPAddr{IP: net.ParseIP("::ffff:192.0.2.19")}, "192.0.2.19"},
		{&net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "en0"}, "fe80::1"},
		{&net.IPNet{IP: net.ParseIP("192.0.2.19"), Mask: net.CIDRMask(24, 32)}, "192.0.2.19"},
		{&net.IPNet{IP: net.ParseIP("::ffff:192.0.2.19"), Mask: net.CIDRMask(120, 128)}, "192.0.2.19"},
	}
	for _, tc := range cases {
		got, ok := interfaceAddrIP(tc.addr)
		if !ok || got.String() != tc.want {
			t.Errorf("interfaceAddrIP(%v) = %v,%v want %s,true", tc.addr, got, ok, tc.want)
		}
	}
	if _, ok := interfaceAddrIP(nil); ok {
		t.Error("interfaceAddrIP(nil) = ok, want not ok")
	}
	if _, ok := interfaceAddrIP(&net.IPAddr{}); ok {
		t.Error("interfaceAddrIP(empty IPAddr) = ok, want not ok")
	}
}
