package singbox

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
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

// F-N-14-06 (race regression): many connections racing from new IPs
// against a small limit. Before the fix, check and registration were
// separate steps, so most racers observed localCount < limit and were
// admitted (tens of connections against a limit of 2). With atomic
// admission, admissions stay at the limit plus at most a few
// lexicographic-priority displacements (a later candidate that sorts
// ahead of an already-admitted IP); the bound below sits far between
// the two behaviours.
func TestDeviceGateConcurrentAdmissionStaysBounded(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 2, true })

	const racers = 40
	results := make([]net.Conn, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ip := fmt.Sprintf("10.0.0.%d", 101+i)
			results[i] = tracker.RoutedConnection(context.Background(), &testConn{}, testInboundContext("uuid-1", ip), nil, nil)
		}(i)
	}
	close(start)
	wg.Wait()

	admitted := 0
	for _, c := range results {
		if _, ok := c.(*trackedConn); ok {
			admitted++
			defer c.Close()
		}
	}
	if admitted < 2 {
		t.Fatalf("admitted = %d, want at least the limit (2)", admitted)
	}
	if admitted > 8 {
		t.Fatalf("admitted = %d against device limit 2: gate check and registration are not atomic", admitted)
	}
	if _, _, connCount := tracker.GetUserTraffic(); connCount != admitted {
		t.Fatalf("connCount = %d, want %d (one reservation per admitted conn)", connCount, admitted)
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
