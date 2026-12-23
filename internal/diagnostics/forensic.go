package diagnostics

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unsafe"
)

const (
	HLLPrecision               = 10
	HLLRegisters               = 1 << HLLPrecision
	SpaceSavingCapacity        = 64
	MaxForensicUsers           = 1024
	MaxForensicCountsOnlyUsers = 2048
	MaxForensicOverflowUsers   = 1024
	// ForensicShardMaxBytes is a fixed in-process shard ceiling (roughly
	// 256 KiB). It is the queue's and shard's single forensic row budget.
	ForensicShardMaxBytes = 256 << 10
)

type HyperLogLog struct {
	reg [HLLRegisters]uint8
}

func (h *HyperLogLog) Add(key []byte) {
	sum := sha256.Sum256(key)
	x := binary.LittleEndian.Uint64(sum[:8])
	idx := x >> (64 - HLLPrecision)
	w := x & ((uint64(1) << (64 - HLLPrecision)) - 1)
	rank := uint8(64 - HLLPrecision + 1)
	if w != 0 {
		rank = uint8(64 - HLLPrecision - bits.Len64(w) + 1)
	}
	if rank > h.reg[idx] {
		h.reg[idx] = rank
	}
}

// Estimate uses the classic small-range correction when its estimate is at
// most 2.5 times the register count, and the standard HLL estimate otherwise.
func (h *HyperLogLog) Estimate() uint64 {
	zero := 0
	sum := 0.0
	for _, r := range h.reg {
		if r == 0 {
			zero++
		}
		sum += math.Pow(2, -float64(r))
	}
	alpha := 0.7213 / (1 + 1.079/float64(HLLRegisters))
	estimate := alpha * float64(HLLRegisters) * float64(HLLRegisters) / sum
	if zero > 0 {
		linearCounting := float64(HLLRegisters) * math.Log(float64(HLLRegisters)/float64(zero))
		if linearCounting <= 2.5*float64(HLLRegisters) {
			estimate = linearCounting
		}
	}
	if estimate < 0 {
		estimate = 0
	}
	return uint64(math.Round(estimate))
}

type ssCounter struct {
	key      uint64
	count    uint64
	estimate uint64
}

type SpaceSaving struct {
	counters []ssCounter
}

func NewSpaceSaving() *SpaceSaving {
	return &SpaceSaving{counters: make([]ssCounter, 0, SpaceSavingCapacity)}
}

func (s *SpaceSaving) Add(key uint64) {
	for i := range s.counters {
		if s.counters[i].key == key {
			s.counters[i].count++
			return
		}
	}
	if len(s.counters) < SpaceSavingCapacity {
		s.counters = append(s.counters, ssCounter{key: key, count: 1})
		return
	}
	// Evict the minimum counter. A linear scan finds it without
	// re-sorting the whole slice on every eviction.
	victim := &s.counters[0]
	for i := range s.counters {
		if s.counters[i].count+s.counters[i].estimate < victim.count+victim.estimate {
			victim = &s.counters[i]
		}
	}
	victim.key = key
	victim.estimate = victim.count + victim.estimate
	victim.count = 1
}

type ssSort struct{ key, count, estimate uint64 }

func (s *SpaceSaving) Top(n int) []ssSort {
	values := make([]ssSort, len(s.counters))
	for i, c := range s.counters {
		values[i] = ssSort{key: c.key, count: c.count, estimate: c.estimate}
	}
	sort.Slice(values, func(i, j int) bool {
		return values[i].count+values[i].estimate > values[j].count+values[j].estimate
	})
	if n < 0 {
		n = 0
	}
	if n > len(values) {
		n = len(values)
	}
	return values[:n]
}

type forensicUserWindow struct {
	budgetHandle                            uint64
	ip4, ip6, prefix4, prefix6, ports       HyperLogLog
	top                                     *SpaceSaving
	histogram                               PortCategoryCounts
	dialFail, policyClose, establishedClose uint64
	observed, initial                       uint64
	ip4Observed, ip6Observed                bool
	portObserved                            bool
	domainTargetSessions                    uint64
}

func newForensicUserWindow() *forensicUserWindow {
	return &forensicUserWindow{top: NewSpaceSaving()}
}

type forensicCountsOnlyUser struct {
	budgetHandle                            uint64
	histogram                               PortCategoryCounts
	dialFail, policyClose, establishedClose uint64
	observed, initial                       uint64
	domainTargetSessions                    uint64
}

type forensicSessionState struct {
	retiredNext    *forensicSessionState
	budgetHandle   uint64
	targetKey      uint64
	domainIdentity [8]byte
	domainSession  bool
	targetKeyValid bool
	hasPort        bool
	port           uint16
	portSeed       uint64
}

func forensicSketchCharge() int {
	return int(unsafe.Sizeof(forensicUserWindow{})) +
		int(unsafe.Sizeof(SpaceSaving{})) +
		SpaceSavingCapacity*int(unsafe.Sizeof(ssCounter{}))
}

func forensicCountsCharge() int {
	return int(unsafe.Sizeof(forensicCountsOnlyUser{}))
}

func forensicSessionCharge() int {
	return int(unsafe.Sizeof(forensicSessionState{}))
}

func (c *Collector) installForensicSessionTable(capacity int) bool {
	charge := sessionOpenTableCost[*forensicSessionState](capacity)
	handle, ok := agentForensicBudget.reserveHandle(forensicSessionClass, charge)
	if !ok {
		return false
	}
	c.forensicSessions = newSessionOpenTable[*forensicSessionState](capacity)
	c.forensicSessionCapacity = capacity
	c.forensicSessionMapCharge = charge
	c.forensicSessionMapHandle = handle
	agentForensicBudget.commitHandle(handle)
	return true
}

func (c *Collector) addForensicSession(s *Session) *forensicSessionState {
	if c.forensicSessions == nil && !c.installForensicSessionTable(8) {
		return nil
	}
	if c.forensicSessions.Len() == c.forensicSessionCapacity {
		c.forensicUntrackedDegraded = true
		c.forensicOverflowSaturated = true
		return nil
	}
	handle, ok := agentForensicBudget.reserveHandle(forensicSessionClass, forensicSessionCharge())
	if !ok {
		if c.forensicSessions.Len() == 0 {
			agentForensicBudget.releaseHandle(c.forensicSessionMapHandle)
			c.forensicSessionMapHandle = 0
			c.forensicSessionMapCharge = 0
			c.forensicSessions = nil
			c.forensicSessionCapacity = 0
		}
		return nil
	}
	state := &forensicSessionState{budgetHandle: handle}
	agentForensicBudget.commitHandle(handle)
	if !c.forensicSessions.Set(s, state) {
		// Table full: the session is NOT registered. Release the entry
		// reservation and surface real degradation to the caller; never
		// hand back an unregistered state as if registration succeeded.
		agentForensicBudget.releaseHandle(handle)
		c.forensicUntrackedDegraded = true
		c.forensicOverflowSaturated = true
		return nil
	}
	c.forensicSessionEntryCharge += forensicSessionCharge()
	return state
}

func (c *Collector) releaseForensicSession(s *Session) {
	state, ok := c.forensicSessions.Get(s)
	if !ok {
		return
	}
	c.forensicSessions.Delete(s)
	// Retain the sidecar until compaction to preserve high-water ownership.
	state.retiredNext = c.forensicRetiredSessions
	c.forensicRetiredSessions = state
}

func (c *Collector) releaseRetiredForensicSessions() {
	for c.forensicRetiredSessions != nil {
		state := c.forensicRetiredSessions
		c.forensicRetiredSessions = state.retiredNext
		agentForensicBudget.releaseHandle(state.budgetHandle)
		c.forensicSessionEntryCharge -= forensicSessionCharge()
	}
}

func (c *Collector) releaseForensicSessions() {
	c.releaseForensicSessionLedger()
	c.forensicSessions = nil
}

func (c *Collector) releaseForensicSessionLedger() {
	c.releaseRetiredForensicSessions()
	c.forensicSessions.Range(func(_ *Session, state *forensicSessionState) bool {
		if state.budgetHandle != 0 {
			agentForensicBudget.releaseHandle(state.budgetHandle)
			state.budgetHandle = 0
		}
		return true
	})
	c.forensicSessionEntryCharge = 0
	if c.forensicSessionMapHandle != 0 {
		agentForensicBudget.releaseHandle(c.forensicSessionMapHandle)
		c.forensicSessionMapHandle = 0
		c.forensicSessionMapCharge = 0
	}
}

// forensicCompactionHook observes rollover ownership transitions in tests.
//
// FROZEN (R2-P3-020 / F-N-09-10): the hook stays a package-level variable in
// the production binary because the frozen RD acceptance suites
// (redesign_rd2_a3_test.go, redesign_rd_rework_test.go) store into it
// directly; moving it behind a Collector field or a build tag would break
// those suites' assignment sites. It is unexported, so only code in this
// package can set it, production code never does, and it is nil in every
// production run - the two nil checks in compactForensicSessions are the
// entire production footprint. Same disposition as the F-N-07-02 hooks.
var forensicCompactionHook func(stage string)

// compactForensicSessions executes capacity ownership migration at rollover:
// RESERVE the new capacity first, migrate live objects, and only then
// release the old capacity ownership. Entry charges belong to the same
// live state objects before and after migration, so they are neither
// released nor re-charged: coverage never lapses (RD-05).
func (c *Collector) compactForensicSessions() bool {
	if c.forensicSessions == nil {
		return true
	}
	live := c.forensicSessions.Len()
	floor := 8
	if c.forensicSessionCapacity <= live || c.forensicSessionCapacity <= max(8, 2*live) {
		// No migration this rollover, but retired sidecars are not
		// part of the table: release their budget handles now
		// instead of letting them accumulate until a migration
		// happens to run.
		c.releaseRetiredForensicSessions()
		return true
	}
	next := floor
	for next <= live {
		// Strictly greater than live: landing exactly on live would
		// leave the migrated table instantly full, degrading the
		// next new session.
		next *= 2
	}
	oldHandle := c.forensicSessionMapHandle
	newCharge := sessionOpenTableCost[*forensicSessionState](next)
	handle, ok := agentForensicBudget.reserveHandle(forensicSessionClass, newCharge)
	if !ok {
		// Migration is off this rollover, but retired sidecars are
		// not part of the table: release them anyway so a persistent
		// reserve failure cannot pin their budget indefinitely.
		c.releaseRetiredForensicSessions()
		return false
	}
	if forensicCompactionHook != nil {
		forensicCompactionHook("reserved")
	}
	migrated := c.forensicSessions.Repack(next)
	c.forensicSessions = migrated
	c.forensicSessionCapacity = next
	agentForensicBudget.commitHandle(handle)
	if forensicCompactionHook != nil {
		forensicCompactionHook("migrated")
	}
	agentForensicBudget.releaseHandle(oldHandle)
	c.forensicSessionMapCharge = newCharge
	c.forensicSessionMapHandle = handle
	c.releaseRetiredForensicSessions()
	return true
}

// incrementTaxonomy counts one close in the forensic taxonomy. Only the
// three named reasons have a bucket: an unknown or corrupt reason is NOT
// silently folded into establishedClose (that systematically polluted the
// taxonomy with no signal). It returns false instead, and the caller marks
// the window untracked-degraded so the misclassification is visible.
func incrementTaxonomy(dialFail, policyClose, establishedClose *uint64, reason CloseReason) bool {
	switch reason {
	case ReasonDialFail:
		*dialFail++
	case ReasonPolicy:
		*policyClose++
	case ReasonEstablished:
		*establishedClose++
	default:
		return false
	}
	return true
}

type CloseReason uint8

const (
	ReasonEstablished CloseReason = iota
	ReasonDialFail
	ReasonPolicy
)

func randomSalt() [16]byte {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		// A failed CSPRNG read would leave a predictable (zero) salt
		// and silently defeat per-window identity salting. Fail loud
		// instead, like maphash.MakeSeed does.
		panic("diagnostics: crypto/rand failed for forensic salt: " + err.Error())
	}
	return salt
}

type clockSample struct {
	offset int64
	at     time.Time
}

const maxClockSampleRTT = 2 * time.Second

// sampleClock is called only after an accepted HTTP status and verified ACK.
// HTTP Date has one-second granularity, so even a zero-RTT sample has roughly
// +/-500ms of timestamp quantization error; RTT is capped at two seconds.
func (c *Channel) sampleClock(date time.Time, rtt time.Duration, received time.Time) {
	if rtt < 0 || rtt > maxClockSampleRTT {
		return
	}
	// offset = Date + RTT/2 - local receive time.
	offset := date.Add(rtt / 2).Sub(received).Milliseconds()
	c.clockMu.Lock()
	defer c.clockMu.Unlock()
	c.clockSamples = append(c.clockSamples, clockSample{offset: offset, at: received})
	if len(c.clockSamples) > 8 {
		copy(c.clockSamples, c.clockSamples[len(c.clockSamples)-8:])
		c.clockSamples = c.clockSamples[:8]
	}
}

func (c *Channel) clockState(windowStart, windowEnd time.Time) (int64, string, bool) {
	c.clockMu.Lock()
	defer c.clockMu.Unlock()
	values := make([]int64, 0, len(c.clockSamples))
	for _, sample := range c.clockSamples {
		if !sample.at.Before(windowStart) && sample.at.Before(windowEnd) {
			values = append(values, sample.offset)
		}
	}
	n := len(values)
	if n == 0 {
		return 0, "", false
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	offset := values[n/2]
	if n%2 == 0 {
		// True median for an even sample count: the upper-middle
		// element alone is biased high by half the middle gap.
		offset = (values[n/2-1] + values[n/2]) / 2
	}
	abs := offset
	if abs < 0 {
		abs = -abs
	}
	state := "synced"
	if n < 3 {
		state = "uncertain"
	} else if abs > 5000 {
		state = "degraded"
	} else if abs > 2000 {
		state = "uncertain"
	}
	return offset, state, true
}

func (c *Collector) saltKey(parts ...[]byte) uint64 {
	h := sha256.New()
	h.Write(c.forensicSalt[:])
	for _, p := range parts {
		h.Write(p)
	}
	sum := h.Sum(nil)
	return binary.LittleEndian.Uint64(sum[:8])
}

// DestKey returns the 64-bit salted target identity for an IP address.
// The full address is never retained or emitted.
//
// The invalid-address result 0 is a sentinel, not an identity: validity is
// carried separately (Session.targetValid at capture, and
// forensicSessionState.targetKeyValid at aggregation), and every in-tree
// call site assigns DestKey's result only when the address is valid, so an
// invalid address never enters the SpaceSaving aggregation. A valid address
// whose salted hash happens to be 0 is still aggregated under key 0 with
// targetKeyValid set - key 0 is an ordinary SpaceSaving key, distinct from
// the not-valid state by the flag, not by the key value.
func (c *Collector) DestKey(addr netip.Addr) uint64 {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return 0
	}
	b := addr.As16()
	return c.saltKey(b[:])
}

// DomainKey returns the 64-bit salted target identity for a domain name.
// The plaintext domain is intentionally used only at this call boundary.
// Names are canonicalized (DNS names are case-insensitive and a trailing
// root dot is not significant) so the same name always maps to the same
// identity, and the key is derived in a tagged key space so a domain can
// never collide with a raw address key by construction.
func (c *Collector) DomainKey(fqdn string) uint64 {
	normalized := strings.TrimSuffix(strings.ToLower(fqdn), ".")
	return c.saltKey([]byte("domain\x00"), []byte(normalized))
}

func ClassifyPortCategory(port uint16, udp bool) string {
	switch port {
	case 80, 443:
		return "web"
	case 53:
		return "dns"
	case 25, 465, 587, 993, 995:
		return "mail"
	}
	if udp {
		return "udp_other"
	}
	if port < 1024 {
		return "other_low"
	}
	return "high"
}

func (h *PortCategoryCounts) Add(port uint16, udp bool) {
	switch ClassifyPortCategory(port, udp) {
	case "web":
		h.Web++
	case "dns":
		h.DNS++
	case "mail":
		h.Mail++
	case "other_low":
		h.OtherLow++
	case "high":
		h.High++
	case "udp_other":
		h.UDPOther++
	}
}

func (c *Collector) ensureForensicUser(id int) (*forensicUserWindow, *forensicCountsOnlyUser) {
	if c.forensicUntrackedDegraded {
		return nil, c.ensureCountsOnlyStorage(id)
	}
	if c.forensicOverflowUsers != nil {
		if _, degraded := c.forensicOverflowUsers.Get(id); degraded {
			return nil, c.ensureCountsOnlyUser(id)
		}
	}
	u, _ := c.forensicUsers.Get(id)
	if u != nil {
		return u, nil
	}
	if c.forensicCounts != nil {
		if counts, exists := c.forensicCounts.Get(id); exists && counts != nil {
			return nil, counts
		}
	}
	// Once an identity cannot be tracked conservatively, no new full sketch
	// may be created in this window, even if budget later becomes available.
	if c.forensicUntrackedDegraded {
		return nil, c.ensureCountsOnlyUser(id)
	}
	if c.forensicUsers.Len() < MaxForensicUsers {
		if handle, ok := agentForensicBudget.reserveHandle(forensicSketchClass, forensicSketchCharge()); ok {
			if c.forensicUsers == nil && !c.reserveForensicUserMapBase() {
				agentForensicBudget.abortHandle(handle)
				return nil, c.ensureCountsOnlyUser(id)
			}
			if c.forensicUsers == nil {
				c.forensicUsers = newIntOpenTable[*forensicUserWindow](MaxForensicUsers)
				agentForensicBudget.commitHandle(c.forensicUserMapBaseHandle)
			}
			u = newForensicUserWindow()
			u.budgetHandle = handle
			agentForensicBudget.commitHandle(handle)
			if !c.forensicUsers.Set(id, u) {
				// Table full: the sketch is NOT registered. Release its
				// budget handle and degrade to counts-only, exactly as
				// addForensicSession does on Set failure; never hand back
				// an unregistered sketch whose observations would write
				// into a floating object and whose handle no Range-based
				// release path could ever settle (F-N-09-02).
				agentForensicBudget.releaseHandle(handle)
				return nil, c.ensureCountsOnlyUser(id)
			}
			return u, nil
		}
	}
	if counts := c.ensureCountsOnlyUser(id); counts != nil {
		return nil, counts
	}
	c.markForensicDegraded(id)
	return nil, nil
}

func (c *Collector) ensureCountsOnlyUser(id int) *forensicCountsOnlyUser {
	c.markForensicDegraded(id)
	counts, _ := c.forensicCounts.Get(id)
	return counts
}

// markForensicDegraded is the single monotonic degradation registry for a window.
// Once a user is marked, all later sessions are counts-only and the full sketch
// is never re-enabled for that user.
func (c *Collector) markForensicDegraded(id int) {
	if c.forensicOverflowUsers != nil {
		if _, exists := c.forensicOverflowUsers.Get(id); exists {
			counts, _ := c.forensicCounts.Get(id)
			if counts != nil {
				return
			}
			if c.ensureCountsOnlyStorage(id) == nil {
				c.forensicUntrackedDegraded = true
				c.forensicOverflowSaturated = true
			}
			return
		}
	}
	counts := c.ensureCountsOnlyStorage(id)
	if counts == nil {
		c.forensicUntrackedDegraded = true
		c.forensicOverflowSaturated = true
	}

	if c.forensicOverflowUsers != nil && c.forensicOverflowUsers.Len() >= MaxForensicOverflowUsers {
		c.forensicUntrackedDegraded = true
		c.forensicOverflowSaturated = true
		return
	}
	if c.forensicOverflowUsers == nil {
		if c.forensicOverflowMapBaseCharge == 0 && !c.reserveForensicOverflowMapBase() {
			c.forensicUntrackedDegraded = true
			c.forensicOverflowSaturated = true
			return
		}
		c.forensicOverflowUsers = newIntOpenTable[struct{}](MaxForensicOverflowUsers)
		agentForensicBudget.commitHandle(c.forensicOverflowMapBaseHandle)
	}
	c.forensicOverflowUsers.Set(id, struct{}{})
	c.sketchOverflowUsers = uint64(c.forensicOverflowUsers.Len())
	_ = counts
}

func (c *Collector) ensureCountsOnlyStorage(id int) *forensicCountsOnlyUser {
	if counts, exists := c.forensicCounts.Get(id); exists && counts != nil {
		return counts
	}
	if c.forensicCounts.Len() >= MaxForensicCountsOnlyUsers {
		c.forensicOverflowSaturated = true
		c.forensicUntrackedDegraded = true
		return nil
	}
	handle, ok := agentForensicBudget.reserveHandle(forensicCountsClass, forensicCountsCharge())
	if !ok {
		c.forensicOverflowSaturated = true
		c.forensicUntrackedDegraded = true
		return nil
	}
	if c.forensicCounts == nil {
		if c.forensicCountsMapBaseCharge == 0 && !c.reserveForensicCountsMapBase() {
			agentForensicBudget.abortHandle(handle)
			c.forensicOverflowSaturated = true
			c.forensicUntrackedDegraded = true
			return nil
		}
		c.forensicCounts = newIntOpenTable[*forensicCountsOnlyUser](MaxForensicCountsOnlyUsers)
		agentForensicBudget.commitHandle(c.forensicCountsMapBaseHandle)
	}
	counts := &forensicCountsOnlyUser{budgetHandle: handle}
	agentForensicBudget.commitHandle(handle)
	if u, exists := c.forensicUsers.Get(id); exists && u != nil {
		counts.histogram, counts.dialFail = u.histogram, u.dialFail
		counts.policyClose, counts.establishedClose = u.policyClose, u.establishedClose
		counts.observed, counts.initial = u.observed, u.initial
		counts.domainTargetSessions = u.domainTargetSessions
		c.forensicUsers.Delete(id)
		agentForensicBudget.releaseHandle(u.budgetHandle)
	}
	if !c.forensicCounts.Set(id, counts) {
		// Table full: the counts object is NOT registered. Release its
		// budget handle (it would otherwise never be reached by the
		// Range-based release in releaseForensicUsers) and degrade,
		// mirroring the Set-failure handling in addForensicSession; never
		// hand back an unregistered object as if registration succeeded.
		agentForensicBudget.releaseHandle(handle)
		c.forensicOverflowSaturated = true
		c.forensicUntrackedDegraded = true
		return nil
	}
	return counts
}

func (c *Collector) recordForensicOverflow(id int) {
	c.markForensicDegraded(id)
}

func (c *Collector) reserveForensicCountsMapBase() bool {
	charge := intOpenTableCost[*forensicCountsOnlyUser](MaxForensicCountsOnlyUsers)
	handle, ok := agentForensicBudget.reserveHandle(forensicCountsClass, charge)
	if !ok {
		return false
	}
	c.forensicCountsMapBaseCharge = charge
	c.forensicCountsMapBaseHandle = handle
	return true
}

func (c *Collector) reserveForensicOverflowMapBase() bool {
	charge := intOpenTableCost[struct{}](MaxForensicOverflowUsers)
	handle, ok := agentForensicBudget.reserveHandle(forensicCountsClass, charge)
	if !ok {
		return false
	}
	c.forensicOverflowMapBaseCharge = charge
	c.forensicOverflowMapBaseHandle = handle
	return true
}

func (c *Collector) reserveForensicUserMapBase() bool {
	charge := intOpenTableCost[*forensicUserWindow](MaxForensicUsers)
	handle, ok := agentForensicBudget.reserveHandle(forensicSketchClass, charge)
	if !ok {
		return false
	}
	c.forensicUserMapBaseCharge = charge
	c.forensicUserMapBaseHandle = handle
	return true
}

func (c *Collector) releaseForensicUsers() {
	c.forensicUsers.Range(func(_ int, user *forensicUserWindow) bool {
		if user.budgetHandle != 0 {
			agentForensicBudget.releaseHandle(user.budgetHandle)
		}
		return true
	})
	c.forensicCounts.Range(func(_ int, user *forensicCountsOnlyUser) bool {
		if user.budgetHandle != 0 {
			agentForensicBudget.releaseHandle(user.budgetHandle)
		}
		return true
	})
	if c.forensicCountsMapBaseHandle != 0 {
		if c.forensicCounts == nil {
			agentForensicBudget.abortHandle(c.forensicCountsMapBaseHandle)
		} else {
			agentForensicBudget.releaseHandle(c.forensicCountsMapBaseHandle)
		}
	}
	if c.forensicOverflowMapBaseHandle != 0 {
		if c.forensicOverflowUsers == nil {
			agentForensicBudget.abortHandle(c.forensicOverflowMapBaseHandle)
		} else {
			agentForensicBudget.releaseHandle(c.forensicOverflowMapBaseHandle)
		}
	}
	if c.forensicUserMapBaseHandle != 0 {
		if c.forensicUsers == nil {
			agentForensicBudget.abortHandle(c.forensicUserMapBaseHandle)
		} else {
			agentForensicBudget.releaseHandle(c.forensicUserMapBaseHandle)
		}
	}
	c.forensicUsers = nil
	c.forensicCounts = nil
	c.forensicOverflowUsers = nil
	c.forensicCountsMapBaseCharge = 0
	c.forensicCountsMapBaseHandle = 0
	c.forensicOverflowMapBaseCharge = 0
	c.forensicOverflowMapBaseHandle = 0
	c.forensicUserMapBaseCharge = 0
	c.forensicUserMapBaseHandle = 0
	c.sketchOverflowUsers = 0
	c.forensicOverflowSaturated = false
	// The two degradation flags are a pair: every call site of this
	// release is a window/lifecycle boundary, so both reset together
	// instead of leaving untracked-degraded stuck across a release.
	c.forensicUntrackedDegraded = false
}

func (c *Collector) addSaltedSketchKey(h *HyperLogLog, raw []byte) {
	var key [8]byte
	binary.LittleEndian.PutUint64(key[:], c.saltKey(raw))
	h.Add(key[:])
}

// forensicObserveTarget resolves the session's forensic target and applies
// the accounting shared by both observe paths: the observed counter and the
// port histogram land on the full sketch when one exists, otherwise on the
// counts-only record. It returns u == nil when the caller must stop (no
// forensic session state, no trackable target, or the counts-only path was
// already accounted here).
func (c *Collector) forensicObserveTarget(s *Session) (*forensicSessionState, *forensicUserWindow) {
	forensic, _ := c.forensicSessions.Get(s)
	if forensic == nil {
		return nil, nil
	}
	u, counts := c.ensureForensicUser(s.user)
	if u == nil && counts == nil {
		return forensic, nil
	}
	if u != nil {
		u.observed++
		if forensic.hasPort {
			u.histogram.Add(forensic.port, s.shape.udp)
		}
	} else {
		counts.observed++
		if forensic.hasPort {
			counts.histogram.Add(forensic.port, s.shape.udp)
		}
	}
	return forensic, u
}

// addForensicIPSketches folds a target address into the per-user address
// and prefix HyperLogLogs (shared by both observe paths).
func (c *Collector) addForensicIPSketches(u *forensicUserWindow, target netip.Addr) {
	addr := target.Unmap()
	if addr.Is4() {
		a := addr.As4()
		c.addSaltedSketchKey(&u.ip4, a[:])
		u.ip4Observed = true
		// /24 prefix
		a24 := netip.PrefixFrom(addr, 24).Masked().Addr().As4()
		c.addSaltedSketchKey(&u.prefix4, a24[:])
	} else if addr.Is6() {
		a := addr.As16()
		c.addSaltedSketchKey(&u.ip6, a[:])
		u.ip6Observed = true
		a64 := netip.PrefixFrom(addr, 64).Masked().Addr().As16()
		c.addSaltedSketchKey(&u.prefix6, a64[:])
	}
}

func addForensicPortSketch(u *forensicUserWindow, forensic *forensicSessionState) {
	var portKey [8]byte
	binary.LittleEndian.PutUint64(portKey[:], forensic.portSeed)
	u.ports.Add(portKey[:])
	u.portObserved = true
}

// observeForensic and observeDomainForensic share every step through the
// helpers above; they differ only in application order, preserved exactly:
// the plain path folds target sketches (address, prefix, top) before the
// port sketch, the domain path folds the port sketch first and applies the
// top counter unconditionally on targetKeyValid. The two orders were the
// sole difference between the previously duplicated bodies (F-N-09-09).
func (c *Collector) observeForensic(s *Session) {
	forensic, u := c.forensicObserveTarget(s)
	if u == nil {
		return
	}
	if s.targetValid {
		c.addForensicIPSketches(u, s.target)
		if forensic.targetKeyValid {
			u.top.Add(forensic.targetKey)
		}
	}
	if forensic.hasPort {
		addForensicPortSketch(u, forensic)
	}
}

func (c *Collector) observeDomainForensic(s *Session) {
	forensic, u := c.forensicObserveTarget(s)
	if u == nil {
		return
	}
	if forensic.hasPort {
		addForensicPortSketch(u, forensic)
	}
	if s.targetValid {
		c.addForensicIPSketches(u, s.target)
	}
	if forensic.targetKeyValid {
		u.top.Add(forensic.targetKey)
	}
}

func estimatedShares(u *forensicUserWindow) (float64, float64, bool) {
	if u.observed == 0 || len(u.top.counters) == 0 {
		return 0, 0, false
	}
	top := u.top.Top(5)
	var top1, top5 uint64
	for i, v := range top {
		count := v.count + v.estimate
		if i == 0 {
			top1 = count
		}
		top5 += count
	}
	if len(top) > 0 && top1 > u.observed {
		top1 = u.observed
	}
	if top5 > u.observed {
		top5 = u.observed
	}
	return float64(top1) / float64(u.observed), float64(top5) / float64(u.observed), true
}

func forensicRow(user int, u *forensicUserWindow) ForensicRow {
	row := ForensicRow{UserID: user,
		DomainTargetSessions: u.domainTargetSessions,
		PortWeb:              u.histogram.Web, PortDNS: u.histogram.DNS,
		PortMail: u.histogram.Mail, PortOtherLow: u.histogram.OtherLow,
		PortHigh: u.histogram.High, PortUDPOther: u.histogram.UDPOther,
		TaxonomyDialFail: u.dialFail, TaxonomyPolicyClose: u.policyClose,
		TaxonomyEstablishedClose: u.establishedClose}
	if top1, top5, ok := estimatedShares(u); ok {
		row.DestTop1Share, row.DestTop5Share = &top1, &top5
	}
	if u.ip4Observed {
		ip4, p4 := u.ip4.Estimate(), u.prefix4.Estimate()
		row.DestIPEstV4, row.DestPrefixEstV4 = &ip4, &p4
	}
	if u.ip6Observed {
		ip6, p6 := u.ip6.Estimate(), u.prefix6.Estimate()
		row.DestIPEstV6, row.DestPrefixEstV6 = &ip6, &p6
	}
	if u.portObserved {
		ports := u.ports.Estimate()
		row.DestPortEst = &ports
	}
	return row
}

func forensicCountsRow(user int, u *forensicCountsOnlyUser) ForensicRow {
	return ForensicRow{UserID: user,
		DomainTargetSessions: u.domainTargetSessions,
		PortWeb:              u.histogram.Web, PortDNS: u.histogram.DNS,
		PortMail: u.histogram.Mail, PortOtherLow: u.histogram.OtherLow,
		PortHigh: u.histogram.High, PortUDPOther: u.histogram.UDPOther,
		TaxonomyDialFail: u.dialFail, TaxonomyPolicyClose: u.policyClose,
		TaxonomyEstablishedClose: u.establishedClose}
}

func suppressForensicSketchFields(row *ForensicRow) {
	row.DestIPEstV4 = nil
	row.DestIPEstV6 = nil
	row.DestPrefixEstV4 = nil
	row.DestPrefixEstV6 = nil
	row.DestPortEst = nil
	row.DestTop1Share = nil
	row.DestTop5Share = nil
}

func forensicRowJSONSize(row ForensicRow) int {
	body, err := json.Marshal(row)
	if err != nil {
		// An unmarshalable row must never be treated as tiny: report
		// it as oversized so it can only ever form its own shard,
		// which the queue's hard cap then rejects and counts.
		return ForensicShardMaxBytes + 1
	}
	return len(body)
}

func shardForensicRows(rows []ForensicRow) [][]ForensicRow {
	if len(rows) == 0 {
		return [][]ForensicRow{make([]ForensicRow, 0)}
	}
	const envelopeReserve = 1024
	maxRowsBytes := ForensicShardMaxBytes - envelopeReserve
	type rowRange struct{ start, end int }
	ranges := make([]rowRange, 0, (len(rows)+511)/512)
	start := 0
	currentBytes := 2
	for i, row := range rows {
		rowBytes := forensicRowJSONSize(row)
		addedBytes := rowBytes
		if i > start {
			addedBytes++
		}
		if i > start && (i-start >= 512 || currentBytes+addedBytes > maxRowsBytes) {
			ranges = append(ranges, rowRange{start: start, end: i})
			start = i
			currentBytes = 2 + rowBytes
			continue
		}
		currentBytes += addedBytes
	}
	ranges = append(ranges, rowRange{start: start, end: len(rows)})
	chunks := make([][]ForensicRow, 0, len(ranges))
	for _, current := range ranges {
		chunk := make([]ForensicRow, current.end-current.start)
		copy(chunk, rows[current.start:current.end])
		chunks = append(chunks, chunk)
	}
	return chunks
}
