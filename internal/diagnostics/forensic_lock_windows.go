//go:build windows

package diagnostics

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// lockForensicStateFile takes an exclusive, non-blocking byte-range
// lock (LockFileEx with LOCKFILE_EXCLUSIVE_LOCK|
// LOCKFILE_FAIL_IMMEDIATELY) on a lock sibling of the forensic state
// file and returns the open file: the lock is held until the file is
// closed. It fails when another process already holds the lock.
//
// This mirrors the unix flock implementation (F-N-09-13): before this
// fix the Windows version was a silent no-op, so two node instances
// could interleave writes to the same state file with the caller
// unable to tell the file was never locked.
func lockForensicStateFile(statePath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	overlapped := &windows.Overlapped{}
	if err := windows.LockFileEx(windows.Handle(file.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, overlapped); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
