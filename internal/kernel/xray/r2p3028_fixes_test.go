package xray

// R2-P3-028 (N-17) regression tests.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

// fakeInnerDispatcher028 is a routing.Dispatcher stub so the F-N-17-19
// integration tests can drive LimitDispatcher.Dispatch / DispatchLink
// end to end instead of only the internal helpers.
type fakeInnerDispatcher028 struct {
	dispatchErr error
	linkErr     error
}

func (f *fakeInnerDispatcher028) Type() interface{} { return routing.DispatcherType() }
func (f *fakeInnerDispatcher028) Start() error      { return nil }
func (f *fakeInnerDispatcher028) Close() error      { return nil }
func (f *fakeInnerDispatcher028) Dispatch(_ context.Context, _ net.Destination) (*transport.Link, error) {
	if f.dispatchErr != nil {
		return nil, f.dispatchErr
	}
	return &transport.Link{Reader: nopReader{}, Writer: buf.Discard}, nil
}
func (f *fakeInnerDispatcher028) DispatchLink(_ context.Context, _ net.Destination, _ *transport.Link) error {
	return f.linkErr
}

func newIntegrationDispatcher(inner *fakeInnerDispatcher028) *LimitDispatcher {
	return &LimitDispatcher{
		inner:      inner,
		innerDisp:  inner,
		limitedIPs: make(map[string]map[string]int),
	}
}

func ctxForIP(email, ip string) context.Context {
	return session.ContextWithInbound(context.Background(), &session.Inbound{
		Source: net.TCPDestination(net.ParseAddress(ip), 12345),
		User:   &protocol.MemoryUser{Email: email},
	})
}

var testDest = net.TCPDestination(net.ParseAddress("8.8.8.8"), 443)

// F-N-17-19 + F-N-17-06: DispatchLink inner failure rolls back exactly
// once; closing the wrapped writer afterwards must not release again.
func TestR2P3028DispatchLinkFailureReleasesExactlyOnce(t *testing.T) {
	inner := &fakeInnerDispatcher028{linkErr: errors.New("inner link failure")}
	ld := newIntegrationDispatcher(inner)
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})

	link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	if err := ld.DispatchLink(ctxForIP(email, "1.1.1.1"), testDest, link); err == nil {
		t.Fatal("DispatchLink should propagate the inner error")
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after failed DispatchLink = %d, want 0", got)
	}
	// The caller now closes the (wrapped) writer, as real callers do.
	cw, ok := link.Writer.(*closeTrackingWriter)
	if !ok {
		t.Fatal("trackLink should have wrapped the writer")
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("writer close: %v", err)
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after writer close = %d, want 0 (double release)", got)
	}
	// Device slot was freed exactly once: a new IP is admitted.
	if ld.checkDeviceLimit(email, "2.2.2.2") {
		t.Fatal("new IP should be admitted after the single release")
	}
}

// F-N-17-19: Dispatch success path tracks, writer close releases, and
// the device limit is enforced through the production entry point.
func TestR2P3028DispatchIntegrationLifecycle(t *testing.T) {
	inner := &fakeInnerDispatcher028{}
	ld := newIntegrationDispatcher(inner)
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})

	link, err := ld.Dispatch(ctxForIP(email, "1.1.1.1"), testDest)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("connCount = %d, want 1", got)
	}
	if _, err := ld.Dispatch(ctxForIP(email, "2.2.2.2"), testDest); err == nil {
		t.Fatal("second IP over limit 1 should be rejected through Dispatch")
	}
	if err := link.Writer.(interface{ Close() error }).Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after close = %d, want 0", got)
	}
	if _, err := ld.Dispatch(ctxForIP(email, "2.2.2.2"), testDest); err != nil {
		t.Fatalf("after release the second IP should be admitted, got %v", err)
	}
}

// F-N-17-19: Dispatch inner error rolls back the device count.
func TestR2P3028DispatchInnerErrorRollsBack(t *testing.T) {
	inner := &fakeInnerDispatcher028{dispatchErr: errors.New("inner dispatch failure")}
	ld := newIntegrationDispatcher(inner)
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})
	if _, err := ld.Dispatch(ctxForIP(email, "1.1.1.1"), testDest); err == nil {
		t.Fatal("Dispatch should propagate the inner error")
	}
	inner.dispatchErr = nil
	if _, err := ld.Dispatch(ctxForIP(email, "2.2.2.2"), testDest); err != nil {
		t.Fatalf("device slot leaked by failed Dispatch: %v", err)
	}
}

// F-N-17-05: a session whose Source has no address must not panic.
func TestR2P3028IdentifyNoSourceAddress(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		User: &protocol.MemoryUser{Email: email},
	})
	// Merge ruling (R2-P3-028 review section 3): F-N-17-05 is taken
	// in R2-P2-026's form — a session without a source address passes
	// through untracked rather than being tracked under the empty
	// IP (026's TestR2P2026IdentifyNilSourceAddress pins the same
	// behaviour). This test keeps the no-panic assertion.
	gotEmail, gotIP, err := ld.identifyAndCheck(ctx, testDest)
	if err != nil {
		t.Fatalf("identifyAndCheck without source address: %v", err)
	}
	if gotEmail != "" || gotIP != "" {
		t.Fatalf("no-source session must pass untracked, got email=%q ip=%q", gotEmail, gotIP)
	}
	if _, ok := ld.unlimitedIPs.Load(email); ok {
		t.Fatal("no-source session must not create a device-table entry")
	}
}

// F-N-17-18: the rejection error must not embed the user identifier.
func TestR2P3028RejectionErrorHasNoEmail(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})
	if _, _, err := ld.identifyAndCheck(ctxForIP(email, "1.1.1.1"), testDest); err != nil {
		t.Fatalf("first conn: %v", err)
	}
	_, _, err := ld.identifyAndCheck(ctxForIP(email, "2.2.2.2"), testDest)
	if err == nil {
		t.Fatal("second IP should be rejected")
	}
	if strings.Contains(err.Error(), email) {
		t.Fatalf("rejection error leaks user identifier: %q", err.Error())
	}
}

// F-N-17-16: over-limit admission follows numeric, not lexicographic,
// IP order: with limit 1 and 10.0.0.1 connected, 2.0.0.1 must win the
// deterministic slot (lexicographic order would keep 10.0.0.1 first
// and reject 2.0.0.1 forever).
func TestR2P3028NumericIPAdmissionOrder(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1})
	if ld.checkDeviceLimit(email, "10.0.0.1") {
		t.Fatal("first IP should be admitted")
	}
	if ld.checkDeviceLimit(email, "2.0.0.1") {
		t.Fatal("2.0.0.1 should win the numeric-order slot over 10.0.0.1")
	}
	if !ipLess("2.0.0.1", "10.0.0.1") || ipLess("10.0.0.1", "2.0.0.1") {
		t.Fatal("ipLess does not order numerically")
	}
}

// F-N-17-17: a user mapped to UID 0 is reported, not silently skipped.
func TestR2P3028UIDZeroReported(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(9)
	ld.UpdateLimits(map[string]int{email: 0}, nil)
	if ld.checkDeviceLimit(email, "1.1.1.1") {
		t.Fatal("unlimited user should be admitted")
	}
	alive, _ := ld.GetConnectionState()
	if !alive[0]["1.1.1.1"] {
		t.Fatalf("UID 0 user's IPs missing from state: %v", alive)
	}
}

// F-N-17-11: delConn releases entries in BOTH tables when the same
// email/IP exists in both (migration coexistence).
func TestR2P3028DelConnReleasesBothTables(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 2})
	ic := &ipCounter{}
	cnt := &atomic.Int64{}
	cnt.Store(1)
	ic.ips.Store("1.1.1.1", cnt)
	ld.unlimitedIPs.Store(email, ic)
	ld.mu.Lock()
	ld.limitedIPs[email] = map[string]int{"1.1.1.1": 1}
	ld.mu.Unlock()

	ld.delConn(email, "1.1.1.1")

	if _, ok := ic.ips.Load("1.1.1.1"); ok {
		t.Fatal("unlimited entry not released")
	}
	ld.mu.RLock()
	_, leaked := ld.limitedIPs[email]
	ld.mu.RUnlock()
	if leaked {
		t.Fatal("limited entry leaked by unlimited-first delConn (F-N-17-11)")
	}
}

// F-N-17-09: limited -> unlimited migration merges into an existing
// unlimited counter instead of overwriting it.
func TestR2P3028MigrationMergesUnlimitedCounter(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 5})
	ic := &ipCounter{}
	cnt := &atomic.Int64{}
	cnt.Store(2)
	ic.ips.Store("1.1.1.1", cnt)
	ld.unlimitedIPs.Store(email, ic)
	ld.mu.Lock()
	ld.limitedIPs[email] = map[string]int{"1.1.1.1": 3}
	ld.mu.Unlock()

	ld.UpdateLimits(map[string]int{email: 1}, nil)

	v, ok := ld.unlimitedIPs.Load(email)
	if !ok {
		t.Fatal("unlimited counter missing after migration")
	}
	rv, _ := v.(*ipCounter).ips.Load("1.1.1.1")
	if got := rv.(*atomic.Int64).Load(); got != 5 {
		t.Fatalf("merged refcount = %d, want 5 (2 existing + 3 migrated, not overwritten)", got)
	}
}

// F-N-17-10: ResetConns must not wipe a new generation's increment,
// and a stale generation's close must not decrement the new one.
func TestR2P3028ResetConnsGenerationIsolation(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil)
	if ld.checkDeviceLimit(email, "1.1.1.1") {
		t.Fatal("admission should succeed")
	}
	oldLink := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLink(oldLink, email, "1.1.1.1")

	ld.ResetConns()
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after reset = %d, want 0", got)
	}
	if ld.checkDeviceLimit(email, "2.2.2.2") {
		t.Fatal("new-generation admission should succeed")
	}
	newLink := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLink(newLink, email, "2.2.2.2")
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("new-generation connCount = %d, want 1 (not wiped by reset)", got)
	}
	// Stale generation closes late: must be a no-op.
	if err := oldLink.Writer.(interface{ Close() error }).Close(); err != nil {
		t.Fatalf("old writer close: %v", err)
	}
	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("stale close drove connCount to %d, want 1", got)
	}
	if err := newLink.Writer.(interface{ Close() error }).Close(); err != nil {
		t.Fatalf("new writer close: %v", err)
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("connCount after new close = %d, want 0", got)
	}
}

// F-N-17-13: Close clears the global pointer if it references this
// dispatcher.
func TestR2P3028CloseClearsGlobalPointer(t *testing.T) {
	ld := newTestDispatcher()
	globalLimitDispatcher.Store(ld)
	t.Cleanup(func() { globalLimitDispatcher.Store(nil) })
	if err := ld.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := globalLimitDispatcher.Load(); got != nil {
		t.Fatal("global pointer still references the closed dispatcher")
	}
}

// F-N-17-04: the factory reports a missing original factory as an
// error instead of panicking on a nil call.
func TestR2P3028FactoryNilGuard(t *testing.T) {
	saved := origDispatcherFactory
	origDispatcherFactory = nil
	t.Cleanup(func() { origDispatcherFactory = saved })
	if _, err := limitDispatcherFactory(context.Background(), nil); err == nil {
		t.Fatal("factory with nil original must return an error")
	}
}

// F-N-17-08: stress the unlimited<->limited migration against
// concurrent check/delConn traffic; the structural invariants (no
// non-positive refcounts) must hold in the aftermath. Run under -race
// for the data-race oracle.
func TestR2P3028MigrationRaceStress(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, nil)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				ld.checkDeviceLimit(email, "1.1.1.1")
				ld.delConn(email, "1.1.1.1")
			}
		}()
	}
	for i := 0; i < 100; i++ {
		ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 3})
		ld.UpdateLimits(map[string]int{email: 1}, nil)
	}
	wg.Wait()
	ld.mu.RLock()
	for ip, n := range ld.limitedIPs[email] {
		if n <= 0 {
			t.Errorf("limited refcount for %s = %d, want > 0", ip, n)
		}
	}
	ld.mu.RUnlock()
	if v, ok := ld.unlimitedIPs.Load(email); ok {
		v.(*ipCounter).ips.Range(func(k, val interface{}) bool {
			if n := val.(*atomic.Int64).Load(); n < 0 {
				t.Errorf("unlimited refcount for %v = %d, want >= 0", k, n)
			}
			return true
		})
	}
}

// F-N-17-21: the fix2_n1 mirror evaluator must refuse (panic) on a
// rule carrying a field it does not model, instead of silently
// returning a verdict.
func TestR2P3028Fix2N1EvaluatorRejectsUnmodelledField(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("evaluator accepted a rule with an unmodelled domain field")
		}
	}()
	rule := M{"type": "field", "domain": []string{"example.com"}, "outboundTag": "direct"}
	_ = fix2N1IPMatches(rule, "1.1.1.1", 443)
}
