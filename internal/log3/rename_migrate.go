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
	if err := os.Rename(legacyPath, newPath); err != nil {
		// F-N-22-04: a failed rename must not be silently treated as
		// "no legacy state": the caller goes on to load a fresh state,
		// which would hide the loss. Surface the failure in the node
		// log; the legacy file is left in place so the next load
		// retries the migration instead of losing the state for good.
		nlog.Core().Warn("legacy state file migration failed; legacy file left in place and state load continues without it",
			"legacy", legacyPath, "new", newPath, "error", err.Error())
	}
}
