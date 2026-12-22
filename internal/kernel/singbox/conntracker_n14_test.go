package singbox

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	singM "github.com/sagernet/sing/common/metadata"
	"golang.org/x/time/rate"
)

// F-N-14-05: RateLimitedReadCloser.Read dereferenced r.limiter before
// its nil check, so a nil limiter panicked instead of passing reads
// through (RateLimitedWriter.Write and trackedConn.Read already guard).
func TestRateLimitedReadCloserNilLimiterPassesThrough(t *testing.T) {
	r := &RateLimitedReadCloser{
		reader:  strings.NewReader("hello"),
		limiter: nil,
		ctx:     context.Background(),
	}
	buf := make([]byte, 16)
	n, err := r.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != 5 || string(buf[:n]) != "hello" {
		t.Fatalf("Read() = %d, %q; want 5, %q", n, buf[:n], "hello")
	}
}

// F-N-14-05 (positive control): a non-nil limiter still truncates the
// read buffer to its burst size.
func TestRateLimitedReadCloserWithLimiterTruncatesToBurst(t *testing.T) {
	r := &RateLimitedReadCloser{
		reader:  strings.NewReader("hello world"),
		limiter: rate.NewLimiter(rate.Inf, 4),
		ctx:     context.Background(),
	}
	buf := make([]byte, 16)
	n, err := r.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != 4 {
		t.Fatalf("Read() = %d bytes, want 4 (burst truncation)", n)
	}
}

// F-N-14-07: connections whose UUID is empty or absent from the user
// map must be rejected at admission — previously they fell through
// with uid 0 / nil stats, bypassing the device gate, traffic counting,
// and SetUserMap revocation.
func TestRoutedConnectionRejectsUnauthorizedUUID(t *testing.T) {
	for _, uuid := range []string{"", "ghost-uuid"} {
		t.Run(fmt.Sprintf("uuid=%q", uuid), func(t *testing.T) {
			tracker := NewConnTracker(0)
			tracker.SetUserMap(map[string]int{"uuid-1": 1})

			raw := &testConn{}
			got := tracker.RoutedConnection(context.Background(), raw, testInboundContext(uuid, "1.1.1.1"), nil, nil)
			if got != net.Conn(raw) {
				t.Fatalf("unauthorized connection was wrapped (%T), want raw conn returned", got)
			}
			if !raw.closed {
				t.Fatal("unauthorized connection was not closed")
			}
			if _, _, connCount := tracker.GetUserTraffic(); connCount != 0 {
				t.Fatalf("connCount = %d, want 0 (unauthorized conn must not be registered)", connCount)
			}
		})
	}
}

// F-N-14-07 (UDP path): same fail-closed admission for packet conns.
func TestRoutedPacketConnectionRejectsUnauthorizedUUID(t *testing.T) {
	for _, uuid := range []string{"", "ghost-uuid"} {
		t.Run(fmt.Sprintf("uuid=%q", uuid), func(t *testing.T) {
			tracker := NewConnTracker(0)
			tracker.SetUserMap(map[string]int{"uuid-1": 1})

			pipeConn, peer := net.Pipe()
			defer peer.Close()
			packetConn := bufio.NewUnbindPacketConnWithAddr(pipeConn, singM.ParseSocksaddr("9.9.9.9:53"))
			got := tracker.RoutedPacketConnection(context.Background(), packetConn, testInboundContext(uuid, "1.1.1.1"), nil, nil)
			if _, ok := got.(*trackedPacketConn); ok {
				t.Fatal("unauthorized UDP connection was wrapped in trackedPacketConn")
			}
			// The rejected packet conn must be closed: the pipe peer
			// observes the close instead of a live flow.
			_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			var b [1]byte
			if _, err := peer.Read(b[:]); err == nil {
				t.Fatal("unauthorized UDP connection still alive after rejection")
			}
			if _, _, connCount := tracker.GetUserTraffic(); connCount != 0 {
				t.Fatalf("connCount = %d, want 0", connCount)
			}
		})
	}
}

// F-N-14-06 (deterministic part): once the device limit is filled,
// concurrent candidates from lexicographically larger IPs must all be
// rejected — the gate decision and the IP reservation are one atomic
// step, so no candidate can slip through on a stale snapshot.
func TestDeviceGateConcurrentOverflowRejected(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 2, true })

	ctx := context.Background()
	var seeds []net.Conn
	for _, ip := range []string{"10.0.1.1", "10.0.1.2"} {
		wrapped := tracker.RoutedConnection(ctx, &testConn{}, testInboundContext("uuid-1", ip), nil, nil)
		if _, ok := wrapped.(*trackedConn); !ok {
			t.Fatalf("seed connection from %s was not admitted", ip)
		}
		seeds = append(seeds, wrapped)
	}
	defer func() {
		for _, c := range seeds {
			c.Close()
		}
	}()

	const candidates = 24
	results := make([]net.Conn, candidates)
	raws := make([]*testConn, candidates)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < candidates; i++ {
		raws[i] = &testConn{}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ip := fmt.Sprintf("10.0.2.%d", i+1)
			results[i] = tracker.RoutedConnection(ctx, raws[i], testInboundContext("uuid-1", ip), nil, nil)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < candidates; i++ {
		if _, ok := results[i].(*trackedConn); ok {
			t.Errorf("overflow candidate %d was admitted beyond the device limit", i)
		}
		if !raws[i].closed {
			t.Errorf("overflow candidate %d was not closed", i)
		}
	}
	if _, _, connCount := tracker.GetUserTraffic(); connCount != 2 {
		t.Fatalf("connCount = %d, want 2 (seeds only)", connCount)
	}
}

// F-N-14-06 (deterministic concurrent admission): many connections race
// from new IPs against a small limit. The original version of this test
// asserted an absolute bound (admitted <= 8 of 40 at limit 2); that bound
// is not provable — under the gate's lexicographic-priority semantics a
// candidate that sorts ahead of already-admitted IPs is admitted by
// displacement, so the admitted count depends on arrival order (a
// strictly decreasing arrival order admits every candidate). The
// assertions below are instead provable for EVERY serialization order
// that gateMu's atomic check-and-reserve produces:
//
// gateMu serializes admissions, so consider any racer in that order and
// let S be the set of IPs reserved before it (S only grows during the
// test; nothing is closed until all racers finish):
//
//  1. The two lexicographically smallest candidates are always
//     admitted. The smallest candidate, at its turn, either sees
//     |S| < limit, or ranks first in S ∪ {itself}; the second smallest
//     sees at most one smaller IP, so it either sees |S| < limit, or
//     ranks within the first `limit` entries of S ∪ {itself}.
//     checkDeviceGate admits in both cases.
//  2. Every rejected candidate y has at least `limit` admitted IPs
//     lexicographically smaller than y in the final reserved set.
//     Rejection requires |S| >= limit with y outside the first `limit`
//     entries of sorted(S ∪ {y}), i.e. at least `limit` members of S
//     are smaller than y; S ⊆ final set, so they are still present.
//  3. connCount and the reserved-IP set size both equal the number of
//     admitted connections (one reservation per admission; all
//     candidate IPs are distinct).
//
// Atomicity itself — no second admission may evaluate the gate while a
// first admission is between gate evaluation and reservation — is
// pinned deterministically by TestDeviceGateAdmissionAtomicityProbe.
func TestDeviceGateConcurrentAdmissionStaysBounded(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 2, true })

	const racers = 40
	ips := make([]string, racers)
	results := make([]net.Conn, racers)
	raws := make([]*testConn, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		// Equal-length suffixes 101..140: index order is lexicographic
		// order for these IPs.
		ips[i] = fmt.Sprintf("10.0.0.%d", 101+i)
		raws[i] = &testConn{}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = tracker.RoutedConnection(context.Background(), raws[i], testInboundContext("uuid-1", ips[i]), nil, nil)
		}(i)
	}
	close(start)
	wg.Wait()

	admitted := make(map[string]bool, racers)
	admittedCount := 0
	for i, c := range results {
		if _, ok := c.(*trackedConn); ok {
			admitted[ips[i]] = true
			admittedCount++
			defer c.Close()
		} else if !raws[i].closed {
			t.Errorf("rejected racer %s was not closed", ips[i])
		}
	}
	if admittedCount < 2 {
		t.Fatalf("admitted = %d, want at least the limit (2)", admittedCount)
	}
	// (1) The two smallest candidate IPs are admitted in every
	// serialization order.
	for _, ip := range ips[:2] {
		if !admitted[ip] {
			t.Errorf("smallest candidate %s was rejected; it must be admitted in every serialization order", ip)
		}
	}
	// (2) A rejected candidate must have at least `limit` admitted IPs
	// lexicographically smaller than itself in the final reserved set.
	for i, ip := range ips {
		if admitted[ip] {
			continue
		}
		smaller := 0
		for j := 0; j < i; j++ {
			if admitted[ips[j]] {
				smaller++
			}
		}
		if smaller < 2 {
			t.Errorf("candidate %s rejected with only %d admitted IPs smaller than it, want >= 2 (the limit)", ip, smaller)
		}
	}
	// (3) Accounting: exactly one reservation per admitted connection,
	// and the reserved-IP set holds exactly the admitted IPs.
	_, aliveIPs, connCount := tracker.GetUserTraffic()
	if connCount != admittedCount {
		t.Fatalf("connCount = %d, want %d (one reservation per admitted conn)", connCount, admittedCount)
	}
	if len(aliveIPs[1]) != admittedCount {
		t.Fatalf("reserved IP set size = %d, want %d (all candidate IPs are distinct)", len(aliveIPs[1]), admittedCount)
	}
}

// F-N-14-06 (deterministic atomicity probe): the device-limit callback
// runs inside admitConnection's gateMu critical section, between the
// authorization lookup and the IP reservation (us.addConn). Blocking
// the first admission inside that callback therefore freezes it
// mid-admission: a second admission must not be able to enter gate
// evaluation until the first one completes. If gate check and
// reservation are not atomic (gateMu removed, or the critical section
// split), the second admission enters the callback while the first is
// still blocked there and this test fails — deterministically, not by
// scheduling luck: under atomic admission the second callback
// invocation is impossible before the release, and under non-atomic
// admission it happens immediately.
func TestDeviceGateAdmissionAtomicityProbe(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	tracker.SetDeviceLimitFunc(func(string) (int, bool) {
		n := calls.Add(1)
		entered <- struct{}{}
		if n == 1 {
			<-release // freeze the first admission inside the gate
		}
		return 1, true
	})

	ctx := context.Background()
	aDone := make(chan net.Conn, 1)
	go func() {
		aDone <- tracker.RoutedConnection(ctx, &testConn{}, testInboundContext("uuid-1", "10.1.0.2"), nil, nil)
	}()
	<-entered // first admission is now blocked inside gate evaluation

	bRaw := &testConn{}
	bDone := make(chan net.Conn, 1)
	go func() {
		bDone <- tracker.RoutedConnection(ctx, bRaw, testInboundContext("uuid-1", "10.1.0.3"), nil, nil)
	}()
	select {
	case <-entered:
		t.Fatal("second admission entered device-gate evaluation while the first admission was still inside it: gate check and IP reservation are not atomic")
	case <-time.After(500 * time.Millisecond):
	}
	close(release)

	aConn := <-aDone
	tracked, ok := aConn.(*trackedConn)
	if !ok {
		t.Fatalf("first admission = %T, want *trackedConn (empty tracker, limit 1)", aConn)
	}
	defer tracked.Close()

	<-entered // the second admission may only evaluate the gate now
	bConn := <-bDone
	if _, ok := bConn.(*trackedConn); ok {
		t.Fatal("second admission was admitted beyond device limit 1 after the first admission completed")
	}
	if !bRaw.closed {
		t.Fatal("rejected second admission was not closed")
	}
	if _, _, connCount := tracker.GetUserTraffic(); connCount != 1 {
		t.Fatalf("connCount = %d, want 1 (only the first admission reserved an IP)", connCount)
	}
}

// F-N-14-06 (accounting integrity): with a limit that never binds,
// every concurrent admission is registered exactly once and drains
// back to zero on close — no lost or double reservations.
func TestDeviceGateConcurrentAccountingIntegrity(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 1000, true })

	const racers = 32
	results := make([]net.Conn, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ip := fmt.Sprintf("10.0.3.%d", i+1)
			results[i] = tracker.RoutedConnection(context.Background(), &testConn{}, testInboundContext("uuid-1", ip), nil, nil)
		}(i)
	}
	close(start)
	wg.Wait()

	for i, c := range results {
		if _, ok := c.(*trackedConn); !ok {
			t.Fatalf("racer %d was not admitted under a non-binding limit", i)
		}
	}
	if _, _, connCount := tracker.GetUserTraffic(); connCount != racers {
		t.Fatalf("connCount = %d, want %d", connCount, racers)
	}
	for _, c := range results {
		if err := c.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}
	if _, aliveIPs, connCount := tracker.GetUserTraffic(); connCount != 0 || aliveIPs[1] != nil {
		t.Fatalf("after close: connCount = %d, aliveIPs[1] = %v; want 0 and nil", connCount, aliveIPs[1])
	}
}
