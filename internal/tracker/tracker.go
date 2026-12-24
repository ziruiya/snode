package tracker

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ziruiya/xboard-node/internal/nlog"
)

// Batch is one sampling window of per-user traffic deltas carrying a
// persistent, unique batch ID (agent side).
//
// Protocol: a batch is flushed once with its ID; until the panel
// acknowledges it (the report call succeeds), the SAME batch — same
// ID, same content — is re-sent verbatim. New traffic sampled in the
// meantime accumulates into the next batch and is never merged into
// an unacknowledged one. The panel dedups on (node, batch ID), so a
// retry cannot double-count old deltas (001) and two independent
// samples with identical content still count separately (002).
type Batch struct {
	ID            string
	CollectedFrom int64 // unix seconds: first delta of the window
	CollectedTo   int64 // unix seconds: flush time
	Data          map[int][2]int64
}

// snapshot is an immutable point-in-time view of tracker state.
// It is swapped atomically so readers never block writers.
type snapshot struct {
	aliveIPs  map[int]map[string]bool // userID → set of source IPs
	online    map[int]int             // userID → distinct IP count
	connCount int
	inSpeed   int64 // bytes/second, computed by Process over the actual elapsed interval
	outSpeed  int64 // bytes/second, computed by Process over the actual elapsed interval
}

// Tracker computes per-user traffic deltas from cumulative counters
// provided by the kernel, and accumulates totals for panel reporting.
//
// Architecture: the kernel maintains per-user atomic counters and IP sets.
// Each tick, the service calls Process() with cumulative per-user traffic.
// Tracker computes deltas against the previous cycle's values — O(users),
// not O(connections).
//
// Thread safety: Process() acquires mu to update internal state, then
// atomically publishes a new snapshot. Observability reads use that
// snapshot lock-free. Traffic enqueue and acknowledgement use mu.
type Tracker struct {
	mu sync.Mutex

	// lastSeen stores the cumulative traffic from the previous Process() call.
	// Protected by mu — only written by Process.
	lastSeen map[int][2]int64 // userID → [upload, download] cumulative

	// pending accumulates deltas between flushes.
	// Protected by mu — written by Process, drained by FlushTraffic.
	pendingTraffic map[int][2]int64

	// pendingFrom is the unix time the first delta of the current
	// pending window landed (collection window).
	// Protected by mu.
	pendingFrom int64

	// queue holds immutable batches in send order. Protected by mu.
	queue     []*Batch
	storePath string

	// persistenceLoaded is set once storePath's contents were restored.
	// Protected by mu.
	persistenceLoaded bool

	// batchSeq disambiguates batch IDs generated in the same process;
	// idPrefix is a per-process random component. Protected by mu.
	batchSeq uint64
	idPrefix string

	// live holds the current snapshot, swapped atomically.
	// Readers load this pointer without any lock.
	live atomic.Pointer[snapshot]

	lastAliveIPsHash string

	// lastProcessAt is the wall-clock time of the previous Process call.
	// Process converts per-cycle byte deltas into bytes/second using the
	// actually elapsed interval, because the call interval is configurable
	// (TrackInterval) and jittered. Zero until the first Process call.
	// Protected by mu.
	lastProcessAt time.Time

	// now is the clock read by Process; a field so tests can substitute
	// a deterministic clock.
	now func() time.Time
}

// randRead is the entropy source for batch ID prefixes; a package
// variable so tests can simulate entropy failure.
var randRead = rand.Read

func New() *Tracker {
	// The batch ID prefix must be unpredictable: the panel dedups on
	// (node, batch ID), so a predictable prefix (e.g. a bare timestamp)
	// risks collisions that silently swallow real batches. If the
	// system entropy source fails, retry briefly and then fail closed
	// (panic) rather than silently degrading to a predictable prefix.
	var rb [8]byte
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if _, err = randRead(rb[:]); err == nil {
			break
		}
	}
	if err != nil {
		panic(fmt.Sprintf("tracker: cannot read randomness for batch ID prefix: %v", err))
	}
	idPrefix := hex.EncodeToString(rb[:])
	t := &Tracker{
		lastSeen:       make(map[int][2]int64),
		pendingTraffic: make(map[int][2]int64),
		idPrefix:       idPrefix,
		now:            time.Now,
	}
	// Publish initial empty snapshot.
	t.live.Store(&snapshot{
		aliveIPs: make(map[int]map[string]bool),
		online:   make(map[int]int),
	})
	return t
}

// Process computes per-user traffic deltas from cumulative kernel counters.
// Also stores alive IPs and connection count. O(users).
//
// This is the only writer to lastSeen and pendingTraffic.
// After computing deltas, it publishes a new snapshot for lock-free reads.
func (t *Tracker) Process(
	cumTraffic map[int][2]int64,
	kernelAliveIPs map[int]map[string]bool,
	connCount int,
) {
	t.mu.Lock()
	defer t.mu.Unlock()

	// Measure the actual interval since the previous Process call; the
	// caller drives Process on a configurable, jittered ticker, so the
	// interval is whatever elapsed — never an assumed constant.
	now := t.now()
	var interval time.Duration
	if !t.lastProcessAt.IsZero() {
		interval = now.Sub(t.lastProcessAt)
	}
	t.lastProcessAt = now

	var cycleIn, cycleOut int64

	for uid, cum := range cumTraffic {
		prev := t.lastSeen[uid]
		deltaUp := cum[0] - prev[0]
		deltaDown := cum[1] - prev[1]

		// Guard against counter resets. A kernel restart resets BOTH
		// counters together: when both went backwards, count the new
		// cumulative values in full (the traffic since the restart).
		// When only ONE counter went backwards while the other held or
		// advanced, this is a partial rollback / kernel-side clipping,
		// not a restart: counting the full cumulative value would bill
		// already-reported bytes a second time. Count zero for the
		// rolled-back counter and adopt the new value as its baseline,
		// so later deltas are measured from the rolled-back value.
		upReset, downReset := deltaUp < 0, deltaDown < 0
		switch {
		case upReset && downReset:
			deltaUp, deltaDown = cum[0], cum[1]
		case upReset:
			deltaUp = 0
		case downReset:
			deltaDown = 0
		}

		t.lastSeen[uid] = cum

		if deltaUp > 0 || deltaDown > 0 {
			if len(t.pendingTraffic) == 0 && t.pendingFrom == 0 {
				t.pendingFrom = now.Unix()
			}
			cur := t.pendingTraffic[uid]
			cur[0] += deltaUp
			cur[1] += deltaDown
			t.pendingTraffic[uid] = cur

			cycleOut += deltaUp
			cycleIn += deltaDown
		}
	}

	// Prune baselines of users absent from this cycle: a removed
	// user's cumulative baseline must not linger (unbounded growth on
	// long-running nodes), and a user who later reappears starts from
	// a zero baseline, so its full counters count as new traffic.
	for uid := range t.lastSeen {
		if _, ok := cumTraffic[uid]; !ok {
			delete(t.lastSeen, uid)
		}
	}

	// Defensively deep-copy the kernel's alive-IP map before publishing:
	// snapshot readers (AliveSnapshot, CurrentOnline) iterate it without
	// holding mu, so the snapshot must never alias a map the kernel could
	// reuse or mutate after Process returns — that would race with (and
	// can panic) the lock-free readers.
	aliveCopy := copyAliveIPs(kernelAliveIPs)

	// Compute online from alive IPs.
	online := make(map[int]int, len(aliveCopy))
	for uid, ips := range aliveCopy {
		online[uid] = len(ips)
	}

	// Convert this cycle's byte deltas to bytes/second over the actual
	// elapsed interval. The first sample has no predecessor interval —
	// and its deltas span everything since the counters started — so it
	// reports 0 rather than a fabricated rate.
	var inRate, outRate int64
	if interval > 0 {
		secs := interval.Seconds()
		inRate = int64(float64(cycleIn) / secs)
		outRate = int64(float64(cycleOut) / secs)
	}

	// Publish new snapshot (readers will see this atomically).
	t.live.Store(&snapshot{
		aliveIPs:  aliveCopy,
		online:    online,
		connCount: connCount,
		inSpeed:   inRate,
		outSpeed:  outRate,
	})
}

// FlushTraffic returns accumulated per-user traffic and resets the pending buffer.
// It acquires mu and drains pendingTraffic directly; it does not read
// the published snapshot.
func (t *Tracker) FlushTraffic() map[int][2]int64 {
	t.mu.Lock()
	data := t.pendingTraffic
	t.pendingTraffic = make(map[int][2]int64, len(data))
	t.pendingFrom = 0
	t.mu.Unlock()
	return data
}

// FlushBatch drains the pending window into a new Batch with a fresh
// persistent ID. Returns nil when nothing accumulated.
// The caller is expected to SetUnacked the batch and re-send it
// verbatim until the panel acknowledges it.
func (t *Tracker) FlushBatch() *Batch {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.flushBatchLocked()
}

func (t *Tracker) flushBatchLocked() *Batch {
	if len(t.pendingTraffic) == 0 {
		return nil
	}
	data := t.pendingTraffic
	t.pendingTraffic = make(map[int][2]int64, len(data))
	from := t.pendingFrom
	t.pendingFrom = 0
	if from == 0 {
		from = time.Now().Unix()
	}
	t.batchSeq++
	return &Batch{
		ID:            fmt.Sprintf("%s-%d", t.idPrefix, t.batchSeq),
		CollectedFrom: from,
		CollectedTo:   time.Now().Unix(),
		Data:          data,
	}
}

// maxQueuedBatches bounds the unacknowledged queue (and therefore the
// persisted queue file). Without a bound, a panel that never acks would
// grow the queue and its on-disk image without limit.
const maxQueuedBatches = 1000

// enqueueLocked appends b unless an entry with the same ID is already
// queued (a duplicate would be re-sent verbatim after the head is acked)
// or the queue is at its bound.
func (t *Tracker) enqueueLocked(b *Batch) error {
	for _, q := range t.queue {
		if q.ID == b.ID {
			return fmt.Errorf("tracker: batch %q is already queued", b.ID)
		}
	}
	if len(t.queue) >= maxQueuedBatches {
		return fmt.Errorf("tracker: unacknowledged queue is full (%d batches)", maxQueuedBatches)
	}
	t.queue = append(t.queue, b)
	return nil
}

// QueuePending seals and persists the current sampling window before sending.
func (t *Tracker) QueuePending() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if batch := t.flushBatchLocked(); batch != nil {
		if err := t.enqueueLocked(batch); err != nil {
			// Keep the window pending rather than dropping its traffic.
			for uid, d := range batch.Data {
				cur := t.pendingTraffic[uid]
				cur[0] += d[0]
				cur[1] += d[1]
				t.pendingTraffic[uid] = cur
			}
			if t.pendingFrom == 0 {
				t.pendingFrom = batch.CollectedFrom
			}
			return err
		}
	}
	if len(t.queue) == 0 {
		return nil
	}
	return t.persistQueueLocked()
}

// SetUnacked records a batch awaiting panel acknowledgement. It returns
// the persistence error (and any queueing rejection) so the caller can
// tell the batch was not durably recorded instead of losing the window
// silently on restart.
func (t *Tracker) SetUnacked(b *Batch) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if b != nil {
		if err := t.enqueueLocked(b); err != nil {
			return err
		}
	}
	if err := t.persistQueueLocked(); err != nil {
		nlog.Core().Warn("tracker: failed to persist traffic queue", "error", err)
		return err
	}
	return nil
}

func (t *Tracker) Unacked() *Batch {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.queue) == 0 {
		return nil
	}
	return t.queue[0]
}

// AckBatch removes only the head, after persisting the remaining queue.
func (t *Tracker) AckBatch(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.queue) == 0 || t.queue[0].ID != id {
		return false
	}
	previous := t.queue
	t.queue = t.queue[1:]
	if err := t.persistQueueLocked(); err != nil {
		t.queue = previous
		nlog.Core().Warn("tracker: failed to persist traffic acknowledgement", "error", err)
		return false
	}
	return true
}

type batchStore struct {
	ID            string           `json:"id"`
	CollectedFrom int64            `json:"collected_from"`
	CollectedTo   int64            `json:"collected_to"`
	Data          map[int][2]int64 `json:"data"`
}

type queueStore struct {
	batchStore
	Following []batchStore `json:"following,omitempty"`
	Checksum  string       `json:"checksum,omitempty"`
}

// maxQueueFileSize bounds the persisted queue file EnablePersistence
// will load; anything larger is treated as corrupt and ignored rather
// than loaded into memory.
const maxQueueFileSize = 64 << 20 // 64 MiB

// loadedPath records the store path whose contents have already been
// restored into the queue, so a repeated EnablePersistence call for the
// same path cannot append the same batches a second time.
// Protected by mu.
func (t *Tracker) EnablePersistence(path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.storePath == path && t.persistenceLoaded {
		return
	}
	t.storePath = path
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		nlog.Core().Warn("tracker: failed to create traffic queue directory", "path", path, "error", err)
	}
	raw, err := readQueueFile(path)
	if os.IsNotExist(err) {
		t.persistenceLoaded = true
		return
	}
	if err != nil {
		nlog.Core().Warn("tracker: failed to read traffic queue", "path", path, "error", err)
		return
	}
	if int64(len(raw)) > maxQueueFileSize {
		nlog.Core().Warn("tracker: ignoring oversized persisted traffic queue", "path", path, "size", len(raw))
		return
	}
	var stored queueStore
	if err := json.Unmarshal(raw, &stored); err != nil {
		nlog.Core().Warn("tracker: ignoring unreadable persisted traffic queue", "path", path)
		return
	}
	if stored.Checksum != "" && stored.Checksum != queueChecksum(stored.batchStore, stored.Following) {
		nlog.Core().Warn("tracker: ignoring persisted traffic queue with bad checksum", "path", path)
		return
	}
	// Validate EVERY entry, not just the head: a corrupt tail batch
	// (empty ID, empty data, negative deltas, inverted window) must be
	// skipped individually instead of being re-sent as genuine usage,
	// and a valid head must not be held hostage by a corrupt tail.
	seen := make(map[string]bool, len(t.queue))
	for _, q := range t.queue {
		seen[q.ID] = true
	}
	for _, bs := range append([]batchStore{stored.batchStore}, stored.Following...) {
		if !validBatchStore(bs) {
			nlog.Core().Warn("tracker: skipping invalid persisted traffic batch", "path", path, "id", bs.ID)
			continue
		}
		if seen[bs.ID] {
			continue
		}
		seen[bs.ID] = true
		t.queue = append(t.queue, &Batch{bs.ID, bs.CollectedFrom, bs.CollectedTo, bs.Data})
	}
	t.persistenceLoaded = true
}

func readQueueFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxQueueFileSize+1))
}

func validBatchStore(bs batchStore) bool {
	if bs.ID == "" || len(bs.Data) == 0 {
		return false
	}
	if bs.CollectedFrom < 0 || bs.CollectedTo < bs.CollectedFrom {
		return false
	}
	for _, d := range bs.Data {
		if d[0] < 0 || d[1] < 0 {
			return false
		}
	}
	return true
}

// queueChecksum is a SHA-256 over the canonical JSON of the queue's
// batches, stored alongside them so tampering with (or truncation of)
// the persisted file is detected on load. Files written before the
// checksum existed carry no checksum and are accepted after per-batch
// validation; they gain a checksum on the next persist.
func queueChecksum(head batchStore, following []batchStore) string {
	raw, err := json.Marshal(append([]batchStore{head}, following...))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (t *Tracker) persistQueueLocked() error {
	if t.storePath == "" {
		return nil
	}
	dir := filepath.Dir(t.storePath)
	if len(t.queue) == 0 {
		if err := os.Remove(t.storePath); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		stored := make([]batchStore, 0, len(t.queue))
		for _, b := range t.queue {
			stored = append(stored, batchStore{b.ID, b.CollectedFrom, b.CollectedTo, b.Data})
		}
		raw, err := json.Marshal(queueStore{stored[0], stored[1:], queueChecksum(stored[0], stored[1:])})
		if err != nil {
			return err
		}
		f, err := os.CreateTemp(dir, ".traffic-batch-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, writeErr := f.Write(raw)
		if writeErr == nil {
			writeErr = f.Sync()
		}
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
		if err := os.Rename(f.Name(), t.storePath); err != nil {
			return err
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// RestoreTraffic adds traffic back (used when push to panel fails).
// The original collection window is unknown to this entry point, so a
// previously empty pending window is stamped as starting now; callers
// that know the window must use RestoreTrafficFrom so the restored
// batch keeps its true CollectedFrom instead of the flush time.
func (t *Tracker) RestoreTraffic(data map[int][2]int64) {
	t.RestoreTrafficFrom(data, 0)
}

// RestoreTrafficFrom adds traffic back and records collectedFrom (unix
// seconds) as the start of the pending window when it is earlier than
// any start already recorded, so FlushBatch reports the window the
// traffic was actually collected in.
func (t *Tracker) RestoreTrafficFrom(data map[int][2]int64, collectedFrom int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(data) == 0 {
		return
	}
	wasEmpty := len(t.pendingTraffic) == 0
	for uid, d := range data {
		cur := t.pendingTraffic[uid]
		cur[0] += d[0]
		cur[1] += d[1]
		t.pendingTraffic[uid] = cur
	}
	switch {
	case collectedFrom > 0 && (t.pendingFrom == 0 || collectedFrom < t.pendingFrom):
		t.pendingFrom = collectedFrom
	case wasEmpty && t.pendingFrom == 0:
		t.pendingFrom = time.Now().Unix()
	}
}

// HasTraffic returns true if there is accumulated traffic to report.
func (t *Tracker) HasTraffic() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pendingTraffic) > 0
}

// FlushAliveIPs returns an independent snapshot if the legacy cursor changed.
func (t *Tracker) FlushAliveIPs() map[int][]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	devices, hash := t.AliveIPs()
	if hash == t.lastAliveIPsHash {
		return nil
	}
	t.lastAliveIPsHash = hash
	return devices
}

// AliveIPs returns an independently owned full snapshot and its content hash.
func (t *Tracker) AliveIPs() (map[int][]string, string) {
	devices, hash, _ := t.AliveSnapshot()
	return devices, hash
}

// AliveSnapshot pairs the device set with its sample's live connection count.
func (t *Tracker) AliveSnapshot() (map[int][]string, string, int) {
	snapshot := t.live.Load()
	alive := snapshot.aliveIPs
	devices := make(map[int][]string, len(alive))
	if len(alive) == 0 {
		return devices, "", snapshot.connCount
	}
	userIDs := make([]int, 0, len(alive))
	for uid := range alive {
		userIDs = append(userIDs, uid)
	}
	sort.Ints(userIDs)
	h := sha256.New()
	var number [8]byte
	for _, uid := range userIDs {
		ips := make([]string, 0, len(alive[uid]))
		for ip := range alive[uid] {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		devices[uid] = ips
		binary.LittleEndian.PutUint64(number[:], uint64(uid))
		h.Write(number[:])
		binary.LittleEndian.PutUint64(number[:], uint64(len(ips)))
		h.Write(number[:])
		for _, ip := range ips {
			io.WriteString(h, ip)
			h.Write([]byte{0})
		}
	}
	return devices, hex.EncodeToString(h.Sum(nil)), snapshot.connCount
}

// CurrentOnline returns a snapshot copy of user_id → device count (distinct IPs).
// Lock-free: reads from live snapshot.
func (t *Tracker) CurrentOnline() map[int]int {
	s := t.live.Load()
	cp := make(map[int]int, len(s.online))
	for k, v := range s.online {
		cp[k] = v
	}
	return cp
}

// LogStats logs current tracking statistics.
// Lock-free: reads from live snapshot.
func (t *Tracker) LogStats() {
	s := t.live.Load()
	nlog.TrackerStats(s.connCount, len(s.online))
}

// ActiveConnections returns the last observed active connection count.
// Lock-free: reads from live snapshot.
func (t *Tracker) ActiveConnections() int {
	return t.live.Load().connCount
}

// TotalConnections is a legacy alias kept for the metrics payload.
// Per-connection totals are no longer tracked; it reports the last
// observed active connection count (the same value as
// ActiveConnections) instead of a fabricated zero.
func (t *Tracker) TotalConnections() int64 {
	return int64(t.live.Load().connCount)
}

// InboundSpeed returns the last observed inbound (download) speed in bytes/second,
// computed by Process over the actual interval between Process calls.
// Lock-free: reads from live snapshot.
func (t *Tracker) InboundSpeed() int64 {
	return t.live.Load().inSpeed
}

// OutboundSpeed returns the last observed outbound (upload) speed in bytes/second,
// computed by Process over the actual interval between Process calls.
// Lock-free: reads from live snapshot.
func (t *Tracker) OutboundSpeed() int64 {
	return t.live.Load().outSpeed
}

// copyAliveIPs deep-copies the kernel's userID → source-IP set map,
// including every inner set, so the tracker owns the result outright.
func copyAliveIPs(src map[int]map[string]bool) map[int]map[string]bool {
	dst := make(map[int]map[string]bool, len(src))
	for uid, ips := range src {
		set := make(map[string]bool, len(ips))
		for ip, alive := range ips {
			set[ip] = alive
		}
		dst[uid] = set
	}
	return dst
}
