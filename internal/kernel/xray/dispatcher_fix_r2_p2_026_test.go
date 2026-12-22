package xray

// Regression tests for fix-round2 batch R2-P2-026 (audit N-17,
// F-N-17-04/05/06/07/08/10, all in dispatcher.go).

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

// F-N-17-04: a nil original factory must produce an error, not a panic.
func TestR2P2026FactoryNilOrigReturnsError(t *testing.T) {
	saved := origDispatcherFactory
	origDispatcherFactory = nil
	defer func() { origDispatcherFactory = saved }()

	if _, err := limitDispatcherFactory(context.Background(), nil); err == nil {
		t.Fatal("expected error when origDispatcherFactory is nil")
	}
}

func inboundCtx(email, addr string) context.Context {
	ib := &session.Inbound{User: &protocol.MemoryUser{Email: email}}
	if addr != "" {
		ib.Source = net.Destination{Address: net.ParseAddress(addr)}
	}
	return session.ContextWithInbound(context.Background(), ib)
}

// F-N-17-05: a session with a user but no source address must not panic
// and must pass through untracked.
func TestR2P2026IdentifyNilSourceAddress(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil, nil)

	gotEmail, gotIP, _, err := ld.identifyAndCheck(inboundCtx(email, ""), net.Destination{Network: net.Network_TCP})
	if err != nil {
		t.Fatalf("identifyAndCheck err = %v", err)
	}
	if gotEmail != "" || gotIP != "" {
		t.Fatalf("expected untracked pass-through, got email=%q ip=%q", gotEmail, gotIP)
	}
	if _, ok := ld.unlimitedIPs.Load(email); ok {
		t.Fatal("no-source session must not create a device-table entry")
	}
}

// F-N-17-05 (sibling): a domain source address has IP()==nil; the
// dispatcher must use the address string instead of "<nil>".
func TestR2P2026IdentifyDomainSourceAddress(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil, nil)

	_, gotIP, _, err := ld.identifyAndCheck(inboundCtx(email, "example.com"), net.Destination{Network: net.Network_TCP})
	if err != nil {
		t.Fatalf("identifyAndCheck err = %v", err)
	}
	if gotIP != "example.com" {
		t.Fatalf("sourceIP = %q, want example.com", gotIP)
	}
}

func closeTracked(t *testing.T, link *transport.Link) {
	t.Helper()
	cw, ok := link.Writer.(*closeTrackingWriter)
	if !ok {
		t.Fatalf("link.Writer is %T, want *closeTrackingWriter", link.Writer)
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("closeTrackingWriter.Close: %v", err)
	}
}

type fakeInnerDispatcher struct {
	dispatchLinkErr error
}

func (f *fakeInnerDispatcher) Type() interface{} { return nil }
func (f *fakeInnerDispatcher) Start() error      { return nil }
func (f *fakeInnerDispatcher) Close() error      { return nil }
func (f *fakeInnerDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	return nil, errors.New("unused")
}
func (f *fakeInnerDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return f.dispatchLinkErr
}

// F-N-17-06: DispatchLink's inner failure rolls the connection back
// exactly once; the caller's later Writer close must not release again
// (previously connCount went negative and a same-IP connection's entry
// was evicted).
func TestR2P2026DispatchLinkErrorRollbackExactlyOnce(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	const ip = "9.9.9.9"
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 5}, nil)
	ld.innerDisp = &fakeInnerDispatcher{dispatchLinkErr: errors.New("inner failed")}

	// Connection A: established and tracked for the same IP.
	if ld.checkDeviceLimit(email, ip, true) {
		t.Fatal("connection A should be admitted")
	}
	linkA := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLink(linkA, email, ip, true)

	// Connection B via DispatchLink: inner fails after tracking.
	linkB := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	err := ld.DispatchLink(inboundCtx(email, ip), net.Destination{Network: net.Network_TCP}, linkB)
	if err == nil {
		t.Fatal("DispatchLink should propagate the inner error")
	}
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("connCount after rollback = %d, want 1 (only A)", got)
	}

	// The caller now closes B's writer, as xray does after an error.
	closeTracked(t, linkB)
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("connCount after B writer close = %d, want 1 (no double release)", got)
	}
	ld.mu.RLock()
	n := ld.limitedIPs[email][ip]
	ld.mu.RUnlock()
	if n != 1 {
		t.Fatalf("limitedIPs[%s] = %d, want 1 (A's entry must survive)", ip, n)
	}

	// Closing A releases the last count exactly.
	closeTracked(t, linkA)
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after A close = %d, want 0", got)
	}
}

// F-N-17-07: context cancellation releases the connection even when
// the writer is never closed; a later writer close is a no-op.
func TestR2P2026ContextCancelReleasesConn(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	const ip = "8.8.8.8"
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 5}, nil)
	if ld.checkDeviceLimit(email, ip, true) {
		t.Fatal("connection should be admitted")
	}

	ctx, cancel := context.WithCancel(context.Background())
	link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLinkContext(ctx, link, email, ip, true)
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("connCount = %d, want 1", got)
	}

	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for ld.connCount.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after ctx cancel = %d, want 0 (released without writer close)", got)
	}
	ld.mu.RLock()
	_, stillThere := ld.limitedIPs[email]
	ld.mu.RUnlock()
	if stillThere {
		t.Fatal("device entry leaked after ctx cancel")
	}

	closeTracked(t, link)
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after late writer close = %d, want 0", got)
	}
}

// F-N-17-08 (deterministic part): unlimited->limited migration moves
// live counts, the limit then applies, and releases debit the table
// the connection actually lives in.
func TestR2P2026MigrationPreservesAndDebits(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil, nil)
	ld.checkDeviceLimit(email, "1.1.1.1", true)
	ld.checkDeviceLimit(email, "2.2.2.2", true)

	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 2}, nil)
	if !ld.checkDeviceLimit(email, "3.3.3.3", true) {
		t.Fatal("third IP should be rejected after migration to limit=2")
	}
	ld.delConn(email, "1.1.1.1")
	if ld.checkDeviceLimit(email, "3.3.3.3", true) {
		t.Fatal("third IP should be admitted after a migrated entry is released")
	}
	if _, ok := ld.unlimitedIPs.Load(email); ok {
		t.Fatal("unlimited entry should be gone after migration")
	}
}

// F-N-17-08 (race part): admissions/releases racing limit toggles must
// conserve counts exactly — every admitted connection's release finds
// its increment in exactly one table. Run with -race.
func TestR2P2026MigrationConcurrentConservation(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil, nil)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}[i%4]
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !ld.checkDeviceLimit(email, ip, true) {
					ld.delConn(email, ip)
				}
			}
		}(i)
	}
	for i := 0; i < 200; i++ {
		if i%2 == 0 {
			ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 10}, nil)
		} else {
			ld.UpdateLimits(map[string]int{email: 1}, nil, nil)
		}
	}
	close(stop)
	wg.Wait()

	alive, _ := ld.GetConnectionState()
	if n := len(alive[1]); n != 0 {
		t.Fatalf("alive IPs after all releases = %d, want 0 (counts not conserved)", n)
	}
}

// F-N-17-10 (deterministic part): a stale pre-reset close must not
// disturb a new-generation connection tracked after ResetConns.
func TestR2P2026ResetConnsNewGenerationSurvives(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	const ip = "7.7.7.7"
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 5}, nil)

	ld.checkDeviceLimit(email, ip, true)
	linkOld := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLink(linkOld, email, ip, true)

	ld.ResetConns()

	ld.checkDeviceLimit(email, ip, true)
	linkNew := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLink(linkNew, email, ip, true)
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("connCount = %d, want 1 (new generation only)", got)
	}

	closeTracked(t, linkOld)
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("connCount after stale close = %d, want 1", got)
	}
	ld.mu.RLock()
	n := ld.limitedIPs[email][ip]
	ld.mu.RUnlock()
	if n != 1 {
		t.Fatalf("new-generation entry = %d, want 1", n)
	}

	closeTracked(t, linkNew)
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after new close = %d, want 0", got)
	}
}

// F-N-17-10 (race part): resets racing tracking/closing must never
// drive connCount negative and must end at exactly 0 after a final
// reset once every writer is closed. Run with -race.
func TestR2P2026ResetConnsConcurrentNeverNegative(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil, nil)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				ld.checkDeviceLimit(email, "5.5.5.5", true)
				link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
				ld.trackLink(link, email, "5.5.5.5", true)
				if cw, ok := link.Writer.(*closeTrackingWriter); ok {
					_ = cw.Close()
				}
				if ld.connCount.Load() < 0 {
					t.Error("connCount went negative")
					return
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		ld.ResetConns()
	}
	wg.Wait()
	ld.ResetConns()
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after final reset = %d, want 0", got)
	}
}
