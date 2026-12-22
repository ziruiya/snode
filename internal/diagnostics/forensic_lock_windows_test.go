//go:build windows

package diagnostics

import (
	"path/filepath"
	"testing"
)

// F-N-09-13: on Windows the state-file lock must be a real exclusive
// lock (LockFileEx), not a no-op: a second holder is refused, and the
// lock becomes available again once the first holder closes the file.
func TestR2P2018WindowsForensicLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diag-forensic-dropped-1")
	first, err := lockForensicStateFile(path)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	if first == nil {
		t.Fatal("first lock returned a nil file on Windows (no-op lock)")
	}
	if _, err := lockForensicStateFile(path); err == nil {
		_ = first.Close()
		t.Fatal("second lock on the same state file succeeded on Windows")
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first lock: %v", err)
	}
	third, err := lockForensicStateFile(path)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	_ = third.Close()
}
