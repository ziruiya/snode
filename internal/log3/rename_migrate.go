package log3

import (
	"os"
	"path/filepath"

	"github.com/ziruiya/xboard-node/internal/nlog"
)

// migrateLegacyStateFile renames a pre-rename state file to its
// neutral name when only the legacy file exists, so no durable
// state is lost across the rename (FP-N-30).
func migrateLegacyStateFile(dir, newName, legacyName string) {
	migrateLegacyStateFileHook(dir, newName, legacyName, nil)
}

// migrateLegacyStateFileHook is migrateLegacyStateFile with a test
// seam (afterCheck, may be nil) invoked between the existence
// checks and the migration step.
//
// F-N-22-05: the migration step must never overwrite a new file
// that a concurrent creator placed after the existence checks. It
// therefore links the legacy file to the new name — link(2) fails
// with EEXIST instead of replacing an existing file — and only
// then removes the legacy name. Any other link failure is logged
// and leaves the legacy file in place for the next load to retry,
// rather than silently dropping the durable state.
func migrateLegacyStateFileHook(dir, newName, legacyName string, afterCheck func()) {
	if newName == legacyName {
		return
	}
	newPath := filepath.Join(dir, newName)
	if _, err := os.Stat(newPath); err == nil {
		return
	}
	legacyPath := filepath.Join(dir, legacyName)
	if _, err := os.Stat(legacyPath); err != nil {
		return
	}
	if afterCheck != nil {
		afterCheck()
	}
	if err := os.Link(legacyPath, newPath); err != nil {
		if os.IsExist(err) {
			// A new file appeared concurrently; it wins. The
			// legacy file is left in place (never overwritten
			// into, never deleted unread by this path beyond
			// what the pre-existing new file already decided).
			return
		}
		nlog.Core().Warn("legacy state file migration failed; legacy file left in place for the next load",
			"legacy", legacyPath, "new", newPath, "error", err.Error())
		return
	}
	if err := os.Remove(legacyPath); err != nil {
		nlog.Core().Warn("legacy state file migrated but legacy name could not be removed",
			"legacy", legacyPath, "new", newPath, "error", err.Error())
	}
}
