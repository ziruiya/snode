package jitter

import (
	"sync"
	"testing"
	"time"
)

// F-N-13-01: concurrent Stop calls must not race or panic on a
// double close of the stop channel.
func TestTickerConcurrentStop(t *testing.T) {
	for iter := 0; iter < 20; iter++ {
		tk := NewTicker(10 * time.Millisecond)
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tk.Stop()
			}()
		}
		wg.Wait()
		// Repeated serial Stop after concurrent stops must also
		// return promptly.
		tk.Stop()
	}
}
