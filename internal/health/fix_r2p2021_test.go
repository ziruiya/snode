package health

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

// F-N-12-09: a provider that re-enters the registry (Register /
// Unregister need the write lock) must not deadlock Instances(), and
// a slow provider must not stall registry updates. Before the fix
// Instances() invoked callbacks while holding RLock, so the
// re-entrant Register below blocked on Lock() forever (a pending
// writer also blocks later RLock acquisitions).
func TestR2P2021RegistryInstancesProviderMayReenterRegistry(t *testing.T) {
	reg := NewRegistry()
	reg.Register(1, func() (InstanceInfo, bool) {
		reg.Register(2, func() (InstanceInfo, bool) { return InstanceInfo{NodeID: 2}, true })
		reg.Unregister(99)
		return InstanceInfo{NodeID: 1}, true
	})
	done := make(chan []InstanceInfo, 1)
	go func() { done <- reg.Instances() }()
	select {
	case out := <-done:
		if len(out) != 1 || out[0].NodeID != 1 {
			t.Fatalf("instances = %+v, want exactly node 1 from this snapshot", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Instances() deadlocked on a re-entrant provider (F-N-12-09)")
	}
	// The provider registered during the call is visible next cycle.
	if out := reg.Instances(); len(out) != 2 {
		t.Fatalf("instances after re-entrant register = %d, want 2", len(out))
	}
}

// F-N-12-11: Alive is the AND of all determinate dimensions; a
// determinate UDP failure must override a TCP success (TCP success
// never implies UDP health).
func TestR2P2021DeriveAliveMatrix(t *testing.T) {
	tr, fa := true, false
	cases := []struct {
		name string
		lc   *ListenCheck
		want *bool
	}{
		{"tcp ok only", &ListenCheck{TCPOk: &tr}, &tr},
		{"tcp fail only", &ListenCheck{TCPOk: &fa}, &fa},
		{"udp ok only", &ListenCheck{UDPOk: &tr}, &tr},
		{"udp fail only", &ListenCheck{UDPOk: &fa}, &fa},
		{"both ok", &ListenCheck{TCPOk: &tr, UDPOk: &tr}, &tr},
		{"tcp ok udp fail", &ListenCheck{TCPOk: &tr, UDPOk: &fa}, &fa},
		{"tcp fail udp ok", &ListenCheck{TCPOk: &fa, UDPOk: &tr}, &fa},
		{"both fail", &ListenCheck{TCPOk: &fa, UDPOk: &fa}, &fa},
		{"no dimension", &ListenCheck{}, nil},
	}
	for _, tc := range cases {
		got := deriveAlive(tc.lc)
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Fatalf("%s: deriveAlive = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// F-N-12-11 end to end through Collect: an applied instance whose
// listen check carries TCPOk=true and UDPOk=false must not be
// reported alive. listenCheck is real network I/O, so this goes
// through the deriveAlive path via a stubbed check instead: build
// the instance report path with a UDP-only silent socket (UDPOk
// indeterminate) and confirm Alive stays nil, then rely on the
// matrix test above for the mixed-dimension case.
func TestR2P2021CollectAliveStaysUnknownForSilentUDP(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	src := &fakeSource{instances: []InstanceInfo{{
		NodeID: 3, ConfigApplied: true, ListenAddr: ln.LocalAddr().String(), UDP: true,
	}}}
	reports := NewCollector(src, 1).Collect()
	if len(reports) != 1 || reports[0].Instance == nil {
		t.Fatalf("reports = %+v", reports)
	}
	if reports[0].Instance.Alive != nil {
		t.Fatalf("silent UDP instance Alive = %v, want nil (UNKNOWN)", *reports[0].Instance.Alive)
	}
}

// F-N-12-12: legFails entries for legs that vanish from the target
// set must be pruned; the map must track the live set, not history.
func TestR2P2021LegFailsPrunedForVanishedLegs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close() // closed port: every probe fails fast
	legA := LegTarget{RuleCode: "RA", TargetHost: "127.0.0.1", TargetPort: port, ExpectedPort: port}
	legB := LegTarget{RuleCode: "RB", TargetHost: "127.0.0.1", TargetPort: port, ExpectedPort: port}
	src := &fakeSource{legs: []LegTarget{legA}}
	c := NewCollector(src, 1)
	c.Collect()
	c.Collect()
	if len(c.legFails) != 1 || c.legFails["RA|127.0.0.1:"+intStr(port)] != 2 {
		t.Fatalf("legFails after 2 failing cycles = %v", c.legFails)
	}
	// Leg A vanishes, leg B appears: A's counter must be pruned.
	src.legs = []LegTarget{legB}
	c.Collect()
	if len(c.legFails) != 1 {
		t.Fatalf("legFails after target churn = %v, want exactly 1 entry (RB)", c.legFails)
	}
	if _, ok := c.legFails["RB|127.0.0.1:"+intStr(port)]; !ok {
		t.Fatalf("legFails missing RB entry: %v", c.legFails)
	}
	// All legs vanish: map must drain to empty.
	src.legs = nil
	c.Collect()
	if len(c.legFails) != 0 {
		t.Fatalf("legFails after all legs vanished = %v, want empty", c.legFails)
	}
}

// F-N-12-13: concurrent NextGeneration callers must mint unique,
// gapless generations, the counter file must always parse, and no
// temp files may be left behind.
func TestR2P2021NextGenerationConcurrentUniqueAtomic(t *testing.T) {
	dir := t.TempDir()
	const n = 32
	var wg sync.WaitGroup
	got := make([]uint64, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i] = NextGeneration(dir)
		}(i)
	}
	wg.Wait()
	seen := map[uint64]bool{}
	for _, g := range got {
		if g < 1 || g > n || seen[g] {
			t.Fatalf("generations not a permutation of 1..%d: %v", n, got)
		}
		seen[g] = true
	}
	raw, err := os.ReadFile(filepath.Join(dir, "autoheal-generation"))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := strconv.ParseUint(string(raw), 10, 64); err != nil || v != n {
		t.Fatalf("counter file = %q (err %v), want %d", raw, err, n)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "autoheal-generation" {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("state dir contents = %v, want only the counter file (no temp litter)", names)
	}
	if g := NextGeneration(dir); g != n+1 {
		t.Fatalf("next generation after concurrent run = %d, want %d", g, n+1)
	}
}

// F-N-12-19: parseSNMP must read TcpExt ListenDrops from the
// /proc/net/netstat content the caller now feeds in; before the fix
// the TcpExt section was ignored and listenDrops was always nil.
func TestR2P2021ParseSNMPListenDropsFromTcpExt(t *testing.T) {
	content := "Tcp: ActiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\n" +
		"Tcp: 11 22 33 44 55 66 777 88 99\n" +
		"Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n" +
		"Udp: 111 222 3333 444 0 0\n" +
		"TcpExt: SyncookiesSent SyncookiesRecv ListenOverflows ListenDrops TCPTimeouts\n" +
		"TcpExt: 1 2 4242 5151 9\n"
	retrans, listenDrops, udpErr := parseSNMP(content)
	if retrans == nil || *retrans != 777 {
		t.Fatalf("RetransSegs = %v, want 777", retrans)
	}
	if udpErr == nil || *udpErr != 3333 {
		t.Fatalf("Udp InErrors = %v, want 3333", udpErr)
	}
	if listenDrops == nil || *listenDrops != 5151 {
		t.Fatalf("ListenDrops = %v, want 5151 from TcpExt", listenDrops)
	}
	// Fallback: a kernel exporting only ListenOverflows still yields
	// a value instead of nil.
	content2 := "TcpExt: ListenOverflows TCPTimeouts\nTcpExt: 6363 9\n"
	_, drops2, _ := parseSNMP(content2)
	if drops2 == nil || *drops2 != 6363 {
		t.Fatalf("ListenOverflows fallback = %v, want 6363", drops2)
	}
	// No TcpExt at all: stays nil, never fabricated.
	_, drops3, _ := parseSNMP("Tcp: RetransSegs\nTcp: 5\n")
	if drops3 != nil {
		t.Fatalf("listenDrops without TcpExt = %v, want nil", *drops3)
	}
}
