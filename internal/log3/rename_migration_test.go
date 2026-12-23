package log3

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// FP-N-30: legacy browse offsets (.browseoff-*.json) migrate to the
// neutral name (.off-*.json) on load without losing entries.
func TestBrowseOffsetsLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	hour := int64(1700000000)
	legacy := legacyBrowseOffsetsPath(dir, hour)
	if err := os.WriteFile(legacy, []byte(`{"k":[3,9]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadBrowseOffsets(dir, hour)
	if got["k"] != [2]int{3, 9} {
		t.Fatalf("offsets = %v", got)
	}
	if _, err := os.Stat(browseOffsetsPath(dir, hour)); err != nil {
		t.Fatalf("new offsets file not created by migration: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy offsets file still exists: %v", err)
	}
}

// FP-N-30: legacy browse exporter state (.browse-state.json) is
// picked up under the neutral name (.state.json).
func TestBrowseStateLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	hour := time.Now().Unix()
	st := &browseState{Version: browseStateVersion, StartedAt: 42, Exported: map[string]string{strconv.FormatInt(hour, 10): "fp"}, Disputed: map[string]string{}}
	legacyPath := filepath.Join(dir, legacyBrowseStateFile)
	if err := st.save(legacyPath); err != nil {
		t.Fatal(err)
	}
	loaded := loadBrowseState(filepath.Join(dir, browseStateFile), time.Now())
	if loaded.StartedAt != 42 || loaded.Exported[strconv.FormatInt(hour, 10)] != "fp" {
		t.Fatalf("migrated state = %+v", loaded)
	}
	if _, err := os.Stat(filepath.Join(dir, browseStateFile)); err != nil {
		t.Fatalf("new state file missing after migration: %v", err)
	}
}

// FP-N-30: the spill log uses the neutral name.
func TestFoldedSpillNeutralName(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.foldedLogName(groupKey{spill: true}); got != ".spill.log" {
		t.Fatalf("spill name = %q", got)
	}
}

// F-N-22-05: a new file created concurrently after the existence
// checks must never be overwritten by the legacy migration, and the
// legacy file must survive (its state is not silently destroyed).
func TestLegacyMigrationDoesNotOverwriteConcurrentNewFile(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, ".legacy-state.json")
	newPath := filepath.Join(dir, ".state.json")
	if err := os.WriteFile(legacy, []byte(`{"legacy":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hook := func() {
		if err := os.WriteFile(newPath, []byte(`{"fresh":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	migrateLegacyStateFileHook(dir, ".state.json", ".legacy-state.json", hook)
	got, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"fresh":true}` {
		t.Fatalf("concurrent new file was overwritten by migration: %s", got)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("legacy file lost after lost race: %v", err)
	}
}

// F-N-22-05: the plain path still migrates (link + remove legacy).
func TestLegacyMigrationMovesFile(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, ".legacy-state.json")
	if err := os.WriteFile(legacy, []byte(`{"k":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	migrateLegacyStateFile(dir, ".state.json", ".legacy-state.json")
	got, err := os.ReadFile(filepath.Join(dir, ".state.json"))
	if err != nil || string(got) != `{"k":1}` {
		t.Fatalf("migrated file = %q, %v", got, err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy file still exists after migration: %v", err)
	}
}
