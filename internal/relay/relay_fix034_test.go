package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	connlimiter "github.com/go-gost/core/limiter/conn"

	"github.com/ziruiya/xboard-node/internal/panel"
)

// ─── F-N-25-14: ack POST must not run under m.mu, and must time out ───

type fix034AckPanel struct {
	post func(ctx context.Context) error
}

func (p fix034AckPanel) FetchRelayConfigContext(context.Context) (*panel.RelayConfigResponse, error) {
	return nil, errors.New("unused")
}

func (p fix034AckPanel) PostRelayAckContext(ctx context.Context, _ int, _ string, _ bool, _ string) error {
	return p.post(ctx)
}

func (p fix034AckPanel) PostRelayTrafficContext(context.Context, []panel.RelayTrafficBatch) (*panel.RelayTrafficResult, error) {
	return &panel.RelayTrafficResult{}, nil
}

func TestFix034AckReleasesManagerLockDuringPost(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	m := &Manager{client: fix034AckPanel{post: func(context.Context) error {
		close(started)
		<-release
		return nil
	}}}
	result := make(chan bool, 1)
	go func() {
		m.mu.Lock()
		ok := m.ackLocked(3, "hash-3", true, "")
		m.mu.Unlock()
		result <- ok
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("ack POST never started")
	}
	// While the POST is blocked, the manager lock must be acquirable:
	// with the pre-fix code the POST ran under m.mu and this TryLock
	// could not succeed until the panel answered.
	if !m.mu.TryLock() {
		close(release)
		<-result
		t.Fatal("manager lock still held while ack POST in flight")
	}
	m.mu.Unlock()
	close(release)
	if ok := <-result; !ok {
		t.Fatal("ack reported failure after successful POST")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ackedVersion != 3 || m.ackedHash != "hash-3" {
		t.Fatalf("acked bookkeeping not updated: %d %q", m.ackedVersion, m.ackedHash)
	}
}

func TestFix034AckHasIndependentTimeout(t *testing.T) {
	m := &Manager{client: fix034AckPanel{post: func(ctx context.Context) error {
		<-ctx.Done() // a hung panel: only the ack's own deadline can end this
		return ctx.Err()
	}}}
	m.mu.Lock()
	start := time.Now()
	ok := m.ackLocked(4, "hash-4", true, "")
	elapsed := time.Since(start)
	m.mu.Unlock()
	if ok {
		t.Fatal("ack against hung panel reported success")
	}
	if elapsed > ackTimeout+5*time.Second {
		t.Fatalf("ack not bounded by its own timeout: %v", elapsed)
	}
	if m.ackedVersion == 4 {
		t.Fatal("timed-out ack advanced ackedVersion")
	}
}

// ─── F-N-25-15: serve probe must not sleep under m.mu ───

type fix034Service struct {
	serve func() error
	addr  net.Addr
}

func (s fix034Service) Serve() error {
	if s.serve != nil {
		return s.serve()
	}
	return nil
}
func (s fix034Service) Addr() net.Addr { return s.addr }
func (s fix034Service) Close() error   { return nil }

func TestFix034ServeProbeReleasesManagerLock(t *testing.T) {
	serving := make(chan struct{})
	stop := make(chan struct{})
	svc := fix034Service{serve: func() error {
		close(serving)
		<-stop
		return nil
	}}
	rt := &ruleRuntime{
		spec:     panel.RelayRule{RuleCode: "probe"},
		services: []*svcRef{{name: "probe-tcp", svc: svc}},
	}
	m := &Manager{zombies: make(map[string][]*ruleRuntime), now: time.Now}
	result := make(chan error, 1)
	go func() {
		m.mu.Lock()
		err := m.serveRuntimeLocked(rt)
		m.mu.Unlock()
		result <- err
	}()
	select {
	case <-serving:
	case <-time.After(5 * time.Second):
		t.Fatal("service never started")
	}
	// During the probe window the lock must be free (pre-fix code slept
	// 250ms under m.mu). Poll briefly: the fixed code drops the lock
	// for essentially the whole window.
	deadline := time.Now().Add(150 * time.Millisecond)
	acquired := false
	for time.Now().Before(deadline) {
		if m.mu.TryLock() {
			acquired = true
			m.mu.Unlock()
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !acquired {
		close(stop)
		<-result
		t.Fatal("manager lock held for the whole serve probe window")
	}
	if err := <-result; err != nil {
		t.Fatalf("healthy service failed its probe: %v", err)
	}
	close(stop)
}

func TestFix034ServeProbeSurfacesFastFailureEarly(t *testing.T) {
	svc := fix034Service{serve: func() error {
		time.Sleep(20 * time.Millisecond)
		return errors.New("bind race lost")
	}}
	rt := &ruleRuntime{
		spec:     panel.RelayRule{RuleCode: "fastfail"},
		services: []*svcRef{{name: "fastfail-tcp", svc: svc}},
	}
	m := &Manager{zombies: make(map[string][]*ruleRuntime), now: time.Now}
	m.mu.Lock()
	start := time.Now()
	err := m.serveRuntimeLocked(rt)
	elapsed := time.Since(start)
	m.mu.Unlock()
	if err == nil {
		t.Fatal("immediate serve failure was not surfaced")
	}
	if elapsed >= serveProbeWindow {
		t.Fatalf("fast failure only surfaced after the full probe window: %v", elapsed)
	}
}

// ─── F-N-25-16: conn limiter readiness wait must not spin under m.mu ───

type fix034Limiter struct{}

func (fix034Limiter) Allow(int) bool { return true }
func (fix034Limiter) Limit() int     { return 1 }

// fix034ConnLimiter serves no limiter until readyAt, mimicking gost's
// asynchronous limiter generator initialization. The first Limiter
// call is signalled so tests can probe the manager lock only once the
// readiness wait has actually begun.
type fix034ConnLimiter struct {
	readyAt time.Time
	called  chan struct{}
	once    sync.Once
}

func (f *fix034ConnLimiter) Limiter(string) connlimiter.Limiter {
	f.once.Do(func() { close(f.called) })
	if time.Now().Before(f.readyAt) {
		return nil
	}
	return fix034Limiter{}
}

type fix034NeverLimiter struct{}

func (fix034NeverLimiter) Limiter(string) connlimiter.Limiter { return nil }

func TestFix034LimiterWaitReleasesManagerLock(t *testing.T) {
	m := &Manager{}
	lim := &fix034ConnLimiter{readyAt: time.Now().Add(600 * time.Millisecond), called: make(chan struct{})}
	result := make(chan bool, 1)
	go func() {
		m.mu.Lock()
		ok := m.waitConnLimiterLocked(lim, "203.0.113.7", 10*time.Second)
		m.mu.Unlock()
		result <- ok
	}()
	// Probe only once the wait has actually begun (first Limiter
	// call), so an unscheduled goroutine cannot fake a free lock.
	select {
	case <-lim.called:
	case <-time.After(5 * time.Second):
		t.Fatal("limiter readiness wait never probed the limiter")
	}
	// While the wait is in progress the manager lock must be
	// acquirable: pre-fix the wait busy-spun on runtime.Gosched with
	// m.mu held for the entire readiness window (up to 10s).
	deadline := time.Now().Add(250 * time.Millisecond)
	acquired := false
	for time.Now().Before(deadline) {
		if m.mu.TryLock() {
			acquired = true
			m.mu.Unlock()
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !acquired {
		t.Fatal("manager lock held throughout the limiter readiness wait")
	}
	if ok := <-result; !ok {
		t.Fatal("limiter wait reported not-ready for a limiter that came up")
	}
}

func TestFix034LimiterWaitTimesOutWithLockHeld(t *testing.T) {
	m := &Manager{}
	m.mu.Lock()
	start := time.Now()
	ok := m.waitConnLimiterLocked(fix034NeverLimiter{}, "203.0.113.7", 100*time.Millisecond)
	elapsed := time.Since(start)
	// The caller contract is that m.mu is held again on return; a
	// second acquisition attempt must therefore fail.
	stillHeld := !m.mu.TryLock()
	m.mu.Unlock()
	if ok {
		t.Fatal("never-ready limiter reported ready")
	}
	if !stillHeld {
		t.Fatal("limiter wait returned without re-acquiring the manager lock")
	}
	if elapsed < 100*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("limiter wait ignored its timeout: %v", elapsed)
	}
}

func TestFix034BuildWithConnLimiterStillWorks(t *testing.T) {
	client := &batch5Panel{doc: &panel.RelayDocument{Version: 1, RelayEnabled: true}}
	m := batch5Manager(t.TempDir(), client)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	spec := panel.RelayRule{
		RuleCode:       "limprobe",
		Transport:      "tcp",
		ListenIP:       "127.0.0.1",
		ListenPort:     port,
		TargetHost:     "127.0.0.1",
		TargetPort:     9,
		MaxConnections: 5,
	}
	m.mu.Lock()
	rt, err := m.buildRuntimeLocked(spec)
	found := false
	if err == nil {
		for _, c := range rt.components {
			if c.kind == "clim" {
				found = true
			}
		}
		m.closeRuntimeLocked(rt)
	}
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("build with conn limiter failed: %v", err)
	}
	if !found {
		t.Fatal("conn limiter component missing from built runtime")
	}
}
