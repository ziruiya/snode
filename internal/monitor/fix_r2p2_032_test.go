package monitor

import (
	"runtime"
	"testing"
	"time"
)

// F-N-23-18: Collect must report a per-core slice from a single
// sampling source, with the total consistent with the per-core mean.
func TestFix032CollectCPUConsistent(t *testing.T) {
	// Let the sampler accumulate a real interval since init.
	time.Sleep(50 * time.Millisecond)
	s := Collect()
	if len(s.CPUPerCore) == 0 {
		t.Skip("per-core CPU sampling unavailable on this host")
	}
	if len(s.CPUPerCore) != runtime.NumCPU() {
		t.Errorf("CPUPerCore len = %d, want NumCPU %d", len(s.CPUPerCore), runtime.NumCPU())
	}
	var total float64
	for _, v := range s.CPUPerCore {
		if v < 0 || v > 100 {
			t.Errorf("per-core value %v out of [0,100]", v)
		}
		total += v
	}
	mean := total / float64(len(s.CPUPerCore))
	if s.CPU < mean-0.01 || s.CPU > mean+0.01 {
		t.Errorf("CPU total %v is not the per-core mean %v", s.CPU, mean)
	}
}
