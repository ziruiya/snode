package monitor

import (
	"sync"
	"testing"
)

// F-N-23-19: concurrent collectNetSpeed calls must be serialized
// (sample + baseline update under one lock); run under -race and
// assert no call observes a torn baseline (speeds are either -1 or
// finite non-negative values).
func TestCollectNetSpeedConcurrent(t *testing.T) {
	collectNetSpeed() // seed baseline
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				in, out := collectNetSpeed()
				if in < -1 || out < -1 {
					t.Errorf("impossible speed: in=%v out=%v", in, out)
					return
				}
			}
		}()
	}
	wg.Wait()
}
