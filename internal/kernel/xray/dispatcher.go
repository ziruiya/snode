package xray

import (
	"context"
	"errors"
	"reflect"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	_ "unsafe"

	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"

	"github.com/ziruiya/xboard-node/internal/nlog"
)

// Access xray's internal config creator registry so we can replace the
// default dispatcher factory with ours. This runs AFTER xray's init()
// functions because our package imports xray (dependency order guarantee).
//
//go:linkname typeCreatorRegistry github.com/xtls/xray-core/common.typeCreatorRegistry
var typeCreatorRegistry map[reflect.Type]common.ConfigCreator

var origDispatcherFactory common.ConfigCreator

// globalLimitDispatcher is set when the factory creates a LimitDispatcher.
// The Xray kernel reads it to configure limits and get connections.
var globalLimitDispatcher atomic.Pointer[LimitDispatcher]

func init() {
	// F-N-17-04: the linknamed registry may be a nil map if upstream
	// registration changes; assigning into a nil map would panic during
	// package init and take the whole node down. Degrade to xray's
	// default dispatcher instead of crashing.
	if typeCreatorRegistry == nil {
		return
	}
	configType := reflect.TypeOf((*xrayDispatcher.Config)(nil))
	origDispatcherFactory = typeCreatorRegistry[configType]
	typeCreatorRegistry[configType] = limitDispatcherFactory
}

func limitDispatcherFactory(ctx context.Context, config interface{}) (interface{}, error) {
	// F-N-17-04: origDispatcherFactory is nil when the registry had no
	// dispatcher creator (or init above was skipped); calling a nil
	// function would panic. Fail the config creation instead.
	if origDispatcherFactory == nil {
		return nil, errors.New("xray: original dispatcher factory unavailable")
	}
	orig, err := origDispatcherFactory(ctx, config)
	if err != nil {
		return nil, err
	}
	inner, ok := orig.(routing.Dispatcher)
	if !ok {
		return orig, nil
	}
	ld := &LimitDispatcher{
		inner:      orig,
		innerDisp:  inner,
		limitedIPs: make(map[string]map[string]int),
	}
	globalLimitDispatcher.Store(ld)
	nlog.Core().Debug("xray: limit dispatcher installed")
	return ld, nil
}

// LimitDispatcher wraps xray's DefaultDispatcher to enforce per-user
// admission checks before a request is dispatched into xray-core.
//
// It wraps transport.Link.Writer with a close-tracking writer so
// connection release follows the writer lifecycle. It intentionally
// does NOT mutate transport.Link.Reader: xray's mux/XUDP close path
// requires the original concrete *pipe.Reader to remain intact (the
// mux client type-asserts it), so the Reader is left as-is.
type LimitDispatcher struct {
	inner     interface{}        // original DefaultDispatcher (Feature + Dispatcher)
	innerDisp routing.Dispatcher // same object, typed as Dispatcher

	// limitedUsers: users with device limit > 0, protected by mu.
	// Needs deterministic IP ordering for kick decisions.
	mu           sync.RWMutex
	limitedIPs   map[string]map[string]int // email → sourceIP → refcount
	deviceLimits map[string]int            // email → max devices
	emailToUID   map[string]int            // email → panel user ID

	// unlimitedIPs: users without device limit — sync.Map for lock-free access.
	// Each entry is *ipCounter{ips sync.Map}.
	unlimitedIPs sync.Map // email → *ipCounter

	connCount atomic.Int64 // total active connections tracked by dispatcher

	// gen identifies the current connection generation. ResetConns
	// bumps it; onClose callbacks captured under an older generation
	// must not decrement the new generation's counters (F-N-14-60).
	gen atomic.Uint64
}

// ipCounter tracks IPs for unlimited users. The per-IP refcount
// operations are serialised by mu: the LoadOrStore+Add pair in add
// and the Add+Delete-on-zero pair in remove are otherwise racy — a
// remove could delete the counter between another goroutine's
// LoadOrStore and its Add, orphaning the increment on a counter no
// longer in the map (and the matching release then debits the wrong
// table). This race pre-dates this batch on the fast path and is
// amplified by UpdateLimits migration toggling (F-N-17-08).
type ipCounter struct {
	mu  sync.Mutex
	ips sync.Map // sourceIP → *atomic.Int64 (refcount)
}

// add increments the refcount for ip.
func (ic *ipCounter) add(ip string) {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	rv, _ := ic.ips.LoadOrStore(ip, &atomic.Int64{})
	rv.(*atomic.Int64).Add(1)
}

// addN increments the refcount for ip by n (UpdateLimits migration
// merge, F-N-17-09): the counts of a migrated limited entry are added
// into the existing unlimited counter, never overwritten.
func (ic *ipCounter) addN(ip string, n int) {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	rv, _ := ic.ips.LoadOrStore(ip, &atomic.Int64{})
	rv.(*atomic.Int64).Add(int64(n))
}

// remove decrements the refcount for ip, deleting the entry at zero.
// It reports whether the IP was present.
func (ic *ipCounter) remove(ip string) bool {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	rv, ok := ic.ips.Load(ip)
	if !ok {
		return false
	}
	if rv.(*atomic.Int64).Add(-1) <= 0 {
		ic.ips.Delete(ip)
	}
	return true
}

// snapshot returns the positive refcounts (used by migration).
func (ic *ipCounter) snapshot() map[string]int {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	m := make(map[string]int)
	ic.ips.Range(func(k, v interface{}) bool {
		if cnt, ok := v.(*atomic.Int64); ok {
			if n := int(cnt.Load()); n > 0 {
				m[k.(string)] = n
			}
		}
		return true
	})
	return m
}

// aliveIPs returns a snapshot of distinct IPs.
func (ic *ipCounter) aliveIPs() map[string]bool {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	result := make(map[string]bool)
	ic.ips.Range(func(key, _ interface{}) bool {
		if rv, ok := ic.ips.Load(key); ok && rv.(*atomic.Int64).Load() > 0 {
			result[key.(string)] = true
		}
		return true
	})
	return result
}

// ─── routing.Dispatcher ──────────────────────────────────────────────────────

func (d *LimitDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	email, sourceIP, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return nil, err
	}

	link, err := d.innerDisp.Dispatch(ctx, dest)
	if err != nil {
		if email != "" {
			d.delConn(email, sourceIP)
		}
		return nil, err
	}

	if email != "" {
		d.trackLinkContext(ctx, link, email, sourceIP)
	}
	return link, nil
}

func (d *LimitDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	email, sourceIP, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return err
	}

	var release *connRelease
	if email != "" {
		release = d.trackLinkContext(ctx, link, email, sourceIP)
	}
	if err := d.innerDisp.DispatchLink(ctx, dest, link); err != nil {
		// F-N-14-53 / F-N-17-06: identifyAndCheck/trackLink already
		// registered the device and connection counts, so roll them
		// back on error. Go through the same idempotent release the
		// writer's Close/Interrupt uses: previously this path deleted
		// manually and the caller's later Writer close deleted a
		// second time, driving connCount negative and evicting a
		// later connection's per-IP entry for the same IP.
		if release != nil {
			release.release()
		}
		return err
	}
	return nil
}

// identifyAndCheck extracts user identity from the session context, enforces
// device limits, and returns the user's email and source IP. TCP and UDP
// sessions count identically (F-N-14-65), so no protocol flag is threaded
// through the limit chain (F-N-17-15).
// Returns a non-nil error only when the connection should be rejected.
func (d *LimitDispatcher) identifyAndCheck(ctx context.Context, dest net.Destination) (email, sourceIP string, err error) {
	si := session.InboundFromContext(ctx)
	if si == nil || si.User == nil || len(si.User.Email) == 0 {
		return "", "", nil
	}
	email = si.User.Email
	// F-N-17-05: si.Source.Address is an interface and may be nil for
	// sessions without a source address; calling .IP() on it panicked
	// and killed dispatch. Treat such sessions like unidentified ones:
	// pass through untracked rather than crash or pollute the device
	// tables with an empty IP.
	if si.Source.Address == nil {
		return "", "", nil
	}
	// NB: this fork's domainAddress.IP() panics rather than returning
	// nil, so the family must be checked before calling IP().
	if si.Source.Address.Family().IsIP() {
		sourceIP = si.Source.Address.IP().String()
	} else {
		sourceIP = si.Source.Address.String()
	}
	if d.checkDeviceLimit(email, sourceIP) {
		nlog.Core().Debug("xray: device limit exceeded", "email", email, "ip", sourceIP)
		// F-N-17-18: the propagated error must not embed the user
		// identifier; the email stays in the local debug log above.
		return "", "", errors.New("device limit exceeded")
	}
	return email, sourceIP, nil
}

// trackLink records connection lifecycle without mutating xray-core owned
// transport primitives. This keeps mux/XUDP compatible while still allowing
// the dispatcher to release device-limit state when the link closes.
// connRelease makes connection teardown exactly-once across every
// termination path (writer Close/Interrupt, context cancellation,
// DispatchLink error rollback). The first caller wins; later calls
// are no-ops (F-N-17-06/07).
type connRelease struct {
	once sync.Once
	done chan struct{}
	fn   func()
}

func (r *connRelease) release() {
	r.once.Do(func() {
		close(r.done)
		r.fn()
	})
}

func (d *LimitDispatcher) trackLink(link *transport.Link, email, sourceIP string) *connRelease {
	return d.trackLinkContext(context.Background(), link, email, sourceIP)
}

func (d *LimitDispatcher) trackLinkContext(ctx context.Context, link *transport.Link, email, sourceIP string) *connRelease {
	// F-N-17-10: the increment and the generation read are coupled
	// under RLock so ResetConns (write lock) cannot zero the counter
	// between them or capture a stale generation for a new connection.
	d.mu.RLock()
	d.connCount.Add(1)
	gen := d.gen.Load()
	d.mu.RUnlock()

	rel := &connRelease{done: make(chan struct{})}
	rel.fn = func() {
		// F-N-17-10: the generation check, the per-IP debit and the
		// connCount decrement run under the write lock, atomically
		// against ResetConns. Checking the generation lock-free and
		// decrementing afterwards raced ResetConns: the check could
		// pass for the old generation, ResetConns then zeroed the
		// counter, and the late decrement drove connCount negative.
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.gen.Load() != gen {
			// F-N-14-60: this connection belonged to a generation that
			// ResetConns already zeroed; a late close must not drive
			// the new generation's counters negative or delete its
			// fresh per-IP entries.
			return
		}
		d.delConnLocked(email, sourceIP)
		d.connCount.Add(-1)
	}

	link.Writer = &closeTrackingWriter{
		Writer:  link.Writer,
		onClose: rel.release,
	}

	// F-N-17-07: release was previously only reachable via the
	// writer's Close/Interrupt, so connections that ended without
	// closing the writer (context cancellation on session teardown;
	// a Reader EOF terminates the session and cancels its context
	// upstream) leaked their device entry and connCount until
	// ResetConns. Watch the dispatch context as a second trigger;
	// the watcher exits as soon as the connection releases through
	// any path. link.Reader is deliberately NOT wrapped: mux/XUDP
	// requires the original concrete *pipe.Reader (see
	// TestLimitDispatcher_TrackLinkPreservesReader).
	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				rel.release()
			case <-rel.done:
			}
		}()
	}
	return rel
}

// ─── features.Feature (delegated) ───────────────────────────────────────────

func (d *LimitDispatcher) Type() interface{} { return routing.DispatcherType() }

func (d *LimitDispatcher) Start() error {
	if s, ok := d.inner.(interface{ Start() error }); ok {
		return s.Start()
	}
	return nil
}

func (d *LimitDispatcher) Close() error {
	// F-N-17-13: a closed dispatcher must not stay reachable through
	// the global pointer the kernel reads; clear it if it is us. (The
	// factory's Store on creation is the matching write side.)
	globalLimitDispatcher.CompareAndSwap(d, nil)
	if c, ok := d.inner.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

// ─── Limit management (called by Xray kernel) ──────────────────────────────

func (d *LimitDispatcher) UpdateLimits(emailToUID map[string]int, deviceLimits map[string]int) {
	// Copy caller-owned maps: retaining the caller's references would let
	// later caller-side mutation race with dispatcher reads under mu
	// (FIX-N4, F-N-14-61/89 family).
	uidCopy := make(map[string]int, len(emailToUID))
	for k, v := range emailToUID {
		uidCopy[k] = v
	}
	limitCopy := make(map[string]int, len(deviceLimits))
	for k, v := range deviceLimits {
		limitCopy[k] = v
	}
	d.mu.Lock()
	oldLimits := d.deviceLimits
	d.emailToUID = uidCopy
	d.deviceLimits = limitCopy
	// F-N-14-58: migrate live connection state when a user's class
	// changes. Previously a user who gained a limit kept their live
	// connections in unlimitedIPs (invisible to the limit check), and
	// a user who lost a limit kept theirs in limitedIPs (invisible to
	// GetConnectionState's unlimited reporting and to delConn's
	// unlimited-first path).
	for email, ips := range d.limitedIPs {
		if _, stillLimited := limitCopy[email]; stillLimited {
			continue
		}
		if _, wasLimited := oldLimits[email]; !wasLimited {
			continue
		}
		// F-N-17-09: merge into any existing unlimited counter
		// per-IP instead of Storing a fresh counter over it — the
		// overwrite silently dropped live refcounts admitted on
		// the unlimited path in the same window.
		v, _ := d.unlimitedIPs.LoadOrStore(email, &ipCounter{})
		ic := v.(*ipCounter)
		for ip, n := range ips {
			ic.addN(ip, n)
		}
		delete(d.limitedIPs, email)
	}
	// F-N-17-08: this pass stays under the same write lock. It used to
	// run after d.mu.Unlock(), with a per-email re-lock around the
	// snapshot and the Delete outside it: a late checkDeviceLimit
	// taking the optimistic unlimited path in that window incremented
	// the old ipCounter, the increment vanished with the Delete, and
	// that connection's delConn then debited limitedIPs instead.
	// checkDeviceLimit/delConn now take mu.RLock on the unlimited
	// path, so holding the write lock here makes migration atomic
	// against admission and release.
	d.unlimitedIPs.Range(func(key, value interface{}) bool {
		email, _ := key.(string)
		if _, limited := limitCopy[email]; !limited {
			return true
		}
		if _, wasLimited := oldLimits[email]; wasLimited {
			return true
		}
		ic, _ := value.(*ipCounter)
		if ic == nil {
			return true
		}
		m := ic.snapshot()
		if len(m) > 0 {
			d.limitedIPs[email] = m
		}
		d.unlimitedIPs.Delete(email)
		return true
	})
	d.mu.Unlock()
}

func (d *LimitDispatcher) ResetConns() {
	// F-N-17-10: the whole reset runs under the write lock. Admission
	// (checkDeviceLimit), release (delConn) and trackLink take
	// mu.RLock on the paths that mutate unlimitedIPs/connCount, so
	// no new-generation increment or IP entry can interleave with
	// the generation bump, the table clears, or the counter zeroing.
	// Previously the bump/clear/zero ran unlocked in sequence: a
	// concurrent new-generation trackLink increment could be wiped
	// by connCount.Store(0), and the Range delete could remove
	// unlimited entries created mid-reset.
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gen.Add(1)
	d.limitedIPs = make(map[string]map[string]int)
	d.unlimitedIPs.Range(func(key, _ interface{}) bool {
		d.unlimitedIPs.Delete(key)
		return true
	})
	d.connCount.Store(0)
}

// GetConnectionState returns dispatcher-tracked alive IPs and connection count.
// Traffic bytes are intentionally left to xray's built-in stats pipeline.
func (d *LimitDispatcher) GetConnectionState() (aliveIPs map[int]map[string]bool, connCount int) {
	// FIX-N4 (F-N-14-61/89): deep-copy both maps while holding RLock.
	// Copying only the map references and iterating after RUnlock raced
	// with checkDeviceLimit/delConn writes under Lock and could panic
	// with "concurrent map iteration and map write".
	d.mu.RLock()
	emailToUID := make(map[string]int, len(d.emailToUID))
	for k, v := range d.emailToUID {
		emailToUID[k] = v
	}
	limitedIPs := make(map[string]map[string]int, len(d.limitedIPs))
	for email, ips := range d.limitedIPs {
		cp := make(map[string]int, len(ips))
		for ip, n := range ips {
			cp[ip] = n
		}
		limitedIPs[email] = cp
	}
	d.mu.RUnlock()

	aliveIPs = make(map[int]map[string]bool)

	// Collect IPs from limited users (under RLock snapshot).
	for email, ipsMap := range limitedIPs {
		uid, ok := emailToUID[email]
		if !ok {
			continue
		}
		ipSet := make(map[string]bool, len(ipsMap))
		for ip := range ipsMap {
			ipSet[ip] = true
		}
		if len(ipSet) > 0 {
			aliveIPs[uid] = ipSet
		}
	}

	// Collect IPs from unlimited users. RLock couples the scan with
	// UpdateLimits/ResetConns (F-N-17-08/10): entries cannot be
	// migrated or cleared mid-scan.
	d.mu.RLock()
	defer d.mu.RUnlock()
	d.unlimitedIPs.Range(func(key, value interface{}) bool {
		email := key.(string)
		uid, ok := emailToUID[email]
		if !ok {
			return true
		}
		ic := value.(*ipCounter)
		if ips := ic.aliveIPs(); len(ips) > 0 {
			// Merge with limited IPs if any
			if existing, ok := aliveIPs[uid]; ok {
				for ip := range ips {
					existing[ip] = true
				}
			} else {
				aliveIPs[uid] = ips
			}
		}
		return true
	})

	connCount = int(d.connCount.Load())
	return
}

// ─── Internal helpers ───────────────────────────────────────────────────────

// checkDeviceLimit enforces per-user device limits.
// Fast path: unlimited users use lock-free sync.Map.
// Slow path: limited users are decided entirely under the write lock so
// the limit and the IP set are always read from the same snapshot
// (F-N-14-62/64). TCP and UDP sessions both count as devices
// (F-N-14-65).
// Slow path: limited users use RWMutex with deterministic IP ordering.
//
// FIX-N4 (F-N-14-61/63/89/90): the limited path previously dropped the
// read lock and re-acquired the write lock before incrementing
// d.limitedIPs[email][sourceIP]. In that window delConn could delete
// the per-email map (last connection closing), so the increment hit a
// nil map and panicked; the re-check branches could likewise act on a
// stale limit / stale device count. The whole check-and-increment for
// limited users now runs under a single write lock, with the limit
// re-read under that lock. Admission semantics are unchanged.
func (d *LimitDispatcher) checkDeviceLimit(email, sourceIP string) bool {
	// F-N-17-08/10: the unlimited increment runs under RLock so it is
	// atomic against UpdateLimits migration and ResetConns, which
	// hold the write lock. RLock is shared, so unlimited admissions
	// still proceed concurrently with each other.
	d.mu.RLock()
	limit, hasLimit := d.deviceLimits[email]
	if !hasLimit || limit <= 0 {
		v, _ := d.unlimitedIPs.LoadOrStore(email, &ipCounter{})
		v.(*ipCounter).add(sourceIP)
		d.mu.RUnlock()
		return false
	}
	d.mu.RUnlock()

	// Slow path: one write lock for the whole decision.
	d.mu.Lock()

	// Re-read the limit under the write lock: UpdateLimits may have
	// changed it since the optimistic read above.
	limit, hasLimit = d.deviceLimits[email]
	if !hasLimit || limit <= 0 {
		d.mu.Unlock()
		// Became unlimited in the meantime — count on the fast table.
		v, _ := d.unlimitedIPs.LoadOrStore(email, &ipCounter{})
		v.(*ipCounter).add(sourceIP)
		return false
	}

	if d.limitedIPs == nil {
		d.limitedIPs = make(map[string]map[string]int)
	}
	ips := d.limitedIPs[email]
	if ips == nil {
		ips = make(map[string]int)
		d.limitedIPs[email] = ips
	}

	if ips[sourceIP] > 0 {
		ips[sourceIP]++
		d.mu.Unlock()
		return false
	}

	if len(ips) < limit {
		ips[sourceIP]++
		d.mu.Unlock()
		return false
	}

	// Over limit — deterministic: allow lowest IPs in numeric
	// order (F-N-17-16: lexicographic order permanently privileged
	// low-string IPs — "10.…" always beat "2.…" — regardless of
	// arrival order).
	ipList := make([]string, 0, len(ips)+1)
	for ip := range ips {
		ipList = append(ipList, ip)
	}
	ipList = append(ipList, sourceIP)
	sort.Slice(ipList, func(i, j int) bool { return ipLess(ipList[i], ipList[j]) })

	for i := 0; i < limit && i < len(ipList); i++ {
		if ipList[i] == sourceIP {
			ips[sourceIP]++
			d.mu.Unlock()
			return false
		}
	}
	d.mu.Unlock()
	return true
}

// ipLess orders IPs numerically (netip.Compare), falling back to
// string order when either side does not parse (F-N-17-16).
func ipLess(a, b string) bool {
	ai, errA := netip.ParseAddr(a)
	bi, errB := netip.ParseAddr(b)
	if errA == nil && errB == nil {
		return ai.Compare(bi) < 0
	}
	return a < b
}

// delConn decrements the IP refcount when a connection closes.
func (d *LimitDispatcher) delConn(email, sourceIP string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.delConnLocked(email, sourceIP)
}

// delConnLocked decrements the IP refcount when a connection closes.
// The caller must hold d.mu (write lock).
//
// F-N-17-08: the table decision and the debit happen under this
// single lock hold. This used to check the unlimited table under
// RLock, drop it, and then take the write lock for the limited
// table: an UpdateLimits migration landing between the two steps
// moved the connection's unit to the other table, so the release
// debited (or silently absorbed into) the wrong table and the real
// unit leaked. The lock also couples the decrement against
// migration and ResetConns (F-N-17-10).
func (d *LimitDispatcher) delConnLocked(email, sourceIP string) {
	if v, ok := d.unlimitedIPs.Load(email); ok {
		ic := v.(*ipCounter)
		ic.remove(sourceIP)
		// F-N-17-11 (with F-N-14-69): no early return after the
		// unlimited debit — the same IP may also hold a limitedIPs
		// entry belonging to a different connection across an
		// UpdateLimits transition (the tables can coexist), and
		// both tables must be debited. Previously a successful
		// unlimited remove returned unconditionally and leaked the
		// limited entry forever.
	}
	if ips, ok := d.limitedIPs[email]; ok {
		ips[sourceIP]--
		if ips[sourceIP] <= 0 {
			delete(ips, sourceIP)
		}
		if len(ips) == 0 {
			delete(d.limitedIPs, email)
		}
	}
}

type closeTrackingWriter struct {
	buf.Writer
	onClose func()
	closed  atomic.Bool
}

func (w *closeTrackingWriter) Close() error {
	if w.closed.CompareAndSwap(false, true) {
		w.onClose()
	}
	return common.Close(w.Writer)
}

func (w *closeTrackingWriter) Interrupt() {
	if w.closed.CompareAndSwap(false, true) {
		w.onClose()
	}
	common.Interrupt(w.Writer)
}
