//go:build linux

package diagnostics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

type gatePResult struct {
	Opened, ReportedObserved, TailOpened      uint64
	TailState                                 WindowState
	TailShards                                int
	Dropped                                   uint64
	CPUOneCore, CPU8Thread, LoadSeconds, Rate float64
	PeakHeap, PeakLedger                      uint64
	PeakRSSKiB                                int64
}

func gatePCPU() float64 {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		panic(err)
	}
	return float64(usage.Utime.Nano()+usage.Stime.Nano()) / float64(time.Second)
}

func gatePRun(t *testing.T, on bool, duration, firstBoundary time.Duration) gatePResult {
	t.Helper()
	resetA3TestLedger(t)
	var mu sync.Mutex
	windows := make(map[time.Time]ForensicReport)
	var dropped uint64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var report ForensicReport
		if err := json.NewDecoder(req.Body).Decode(&report); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if report.Type == "diag.forensic.v1" {
			mu.Lock()
			if previous, exists := windows[report.Start]; exists && previous.ObservedConnections != report.ObservedConnections {
				t.Errorf("inconsistent observed counts for window %s", report.Start)
			}
			windows[report.Start] = report
			dropped = max(dropped, report.Dropped)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`)
	}))
	defer server.Close()
	ch := rd2ActiveChannel(t, t.TempDir(), 602)
	rd2UseReceiver(ch, server)
	stopChannel, channelDone := rdRunChannel(t, ch)
	defer stopChannel()
	c := rd2Collector(t, ch, 42)
	if !on {
		c.SetForensicEnabled(false)
	}
	now := time.Now().UTC()
	c.mu.Lock()
	c.start, c.since, c.last = now.Add(firstBoundary-windowSize), now, now
	c.mu.Unlock()
	stopCollector, collectorDone := rd2RunCollector(t, c)
	defer stopCollector()

	var result gatePResult
	stopSample, sampleDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampleDone)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			result.PeakHeap = max(result.PeakHeap, mem.HeapInuse)
			ledger, _ := agentForensicBudget.snapshot()
			result.PeakLedger = max(result.PeakLedger, uint64(ledger))
			select {
			case <-stopSample:
				return
			case <-ticker.C:
			}
		}
	}()
	// F-N-10-04: delivery is burst-paced and the rate is computed
	// from the measured delivery time only. The previous
	// wall-clock pacing (one open per millisecond via sleep,
	// judged against a 990/s bar with 1% headroom) failed on
	// scheduler jitter alone under shared CPU. Bursting can only
	// meet or exceed the paced rate, so the 990/s threshold in
	// the budget check below keeps its full strength: a collector
	// that cannot sustain 990 opens/s even when unpaced fails.
	cpu := gatePCPU()
	total := int(duration / time.Millisecond)
	var active time.Duration
	burst := func(n int) {
		start := time.Now()
		for i := 0; i < n; i++ {
			s := c.Open(1+int(result.Opened)%900, rd2A2Source, rd2A2Target, false, 443)
			if s == nil {
				t.Error("collector rejected an open")
				break
			}
			result.Opened++
			s.CloseWithReason(ReasonEstablished)
		}
		active += time.Since(start)
	}
	// Phase 1 fills the first window. Wait — condition-based and
	// excluded from the measured rate — until that window has
	// been sealed and reported, so the tail accounting below has
	// a delivered window to reconcile against. Phase 2 then
	// lands in the following window as the unreported tail.
	burst(total / 2)
	if on {
		deadline := time.Now().Add(firstBoundary + 30*time.Second)
		for {
			mu.Lock()
			reported := len(windows)
			mu.Unlock()
			if reported > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("first Gate-P window was never reported")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	burst(total - total/2)
	result.LoadSeconds = active.Seconds()
	result.Rate = float64(result.Opened) / result.LoadSeconds
	result.CPUOneCore = 100 * (gatePCPU() - cpu) / result.LoadSeconds
	result.CPU8Thread = result.CPUOneCore / 8
	stopCollector()
	rd2Await(t, collectorDone, 3*time.Second, "collector shutdown")
	c.mu.Lock()
	tailStart := c.start
	result.TailOpened, result.TailState = c.observed, c.windowState
	c.mu.Unlock()
	rdWaitFor(t, "drain delivered forensic windows", func() bool {
		return ch.forensicQueue.len() == 0 && !ch.forensicPending.Load()
	})
	stopChannel()
	rd2Await(t, channelDone, 3*time.Second, "channel shutdown")
	close(stopSample)
	<-sampleDone
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	result.PeakRSSKiB = usage.Maxrss
	mu.Lock()
	for start, report := range windows {
		result.ReportedObserved += report.ObservedConnections
		if start.Equal(tailStart) {
			result.TailShards++
		}
	}
	result.Dropped = max(dropped, ch.forensicDrops.Load())
	mu.Unlock()
	if result.PeakLedger > ForensicMemoryBudget || result.Dropped != 0 || result.Rate < 990 {
		t.Fatalf("Gate-P budget, loss or load failure: %+v", result)
	}
	if on && (result.TailState != WindowAbandoned || result.TailShards != 0 ||
		result.ReportedObserved == 0 || result.TailOpened == 0 || result.Opened != result.ReportedObserved+result.TailOpened) {
		t.Fatalf("Gate-P tail accounting failure: %+v", result)
	}
	return result
}

func TestRD2GatePTailWindowExact(t *testing.T) {
	t.Logf("Gate-P tail smoke %+v", gatePRun(t, true, 4*time.Second, time.Second))
}

// FROZEN (F-N-10-05): TestRD2GateP600s is an operator-run 600-second
// measurement harness, not a default-suite assertion test, and stays
// env-gated (RD2_GATEP=on|off) by design. The default suite already
// exercises the identical gatePRun path - budget, loss, rate and
// tail-accounting assertions included - on every linux run via
// TestRD2GatePTailWindowExact (4-second smoke). Forcing a 600-second
// measurement into every default run would more than double the
// diagnostics package's already ~300s runtime for no additional
// assertion coverage. Do not ungate this test without replacing the
// smoke coverage and re-baselining the package time budget.
func TestRD2GateP600s(t *testing.T) {
	mode := os.Getenv("RD2_GATEP")
	if mode == "" {
		t.Skip("set RD2_GATEP=off or on for an isolated 600-second measurement")
	}
	if mode != "off" && mode != "on" {
		t.Fatalf("invalid RD2_GATEP mode %q", mode)
	}
	result := gatePRun(t, mode == "on", 600*time.Second, 15*time.Second)
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Gate-P %s %s", mode, data)
}
