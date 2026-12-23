package relay

import (
	"os"
	"path/filepath"
	"testing"
)

// FP-N-30: a legacy relay-state.json is migrated to state.json on
// load and its contents survive (F-N-26-14: every content field is
// asserted, not just NextSeq — Banked verbatim, Pending verbatim,
// and Reported rebased onto Banked by loadState's NODE-001 rule).
func TestRelayStateLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyStateFile)
	content := `{"next_seq":{"a":7,"b":3},` +
		`"banked":{"a":{"in":11,"out":22,"conns":2}},` +
		`"reported":{"a":{"in":999,"out":999,"conns":9}},` +
		`"pending":[{"rule_code":"a","boot_id":"boot-1","seq":5,"period_start":1000,"period_end":2000,"bytes_in":10,"bytes_out":20,"connections":1}]}`
	if err := os.WriteFile(legacy, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{stateDir: dir}
	m.loadState()
	if m.state == nil {
		t.Fatal("state is nil after migration")
	}
	if m.state.NextSeq["a"] != 7 || m.state.NextSeq["b"] != 3 {
		t.Fatalf("NextSeq = %v, want both migrated entries {a:7 b:3}", m.state.NextSeq)
	}
	if got := m.state.Banked["a"]; got != (counters{In: 11, Out: 22, Conns: 2}) {
		t.Fatalf("Banked[a] = %+v, want the migrated {11 22 2}", got)
	}
	if got := m.state.Reported["a"]; got != (counters{In: 11, Out: 22, Conns: 2}) {
		t.Fatalf("Reported[a] = %+v, want rebased onto Banked {11 22 2}", got)
	}
	if len(m.state.Pending) != 1 {
		t.Fatalf("Pending = %+v, want the one migrated batch", m.state.Pending)
	}
	b := m.state.Pending[0]
	if b.RuleCode != "a" || b.BootID != "boot-1" || b.Seq != 5 || b.BytesIn != 10 || b.BytesOut != 20 || b.Connections != 1 || b.PeriodStart != 1000 || b.PeriodEnd != 2000 {
		t.Fatalf("migrated pending batch = %+v, want the legacy batch verbatim", b)
	}
	if _, err := os.Stat(filepath.Join(dir, stateFileName)); err != nil {
		t.Fatalf("new state file missing after migration: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy state file still exists: %v", err)
	}
}

// F-N-26-15: a corrupt legacy file must not crash the load or lose
// the file silently — loadState starts fresh and the corrupt bytes
// stay on disk under the new name for diagnosis.
func TestRelayStateLegacyMigrationCorruptJSON(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyStateFile)
	if err := os.WriteFile(legacy, []byte(`{"next_seq": {"a": `), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{stateDir: dir}
	m.loadState()
	if m.state == nil || len(m.state.NextSeq) != 0 || len(m.state.Banked) != 0 || len(m.state.Pending) != 0 {
		t.Fatalf("corrupt legacy state = %+v, want a fresh empty state", m.state)
	}
	raw, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil || string(raw) != `{"next_seq": {"a": ` {
		t.Fatalf("migrated corrupt file = %q, %v; want the bytes preserved under the new name", raw, err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy file still exists after migration: %v", err)
	}
}

// F-N-26-15: when both files exist the current state.json wins and
// the legacy file is left untouched (no migration, no deletion).
func TestRelayStateMigrationNewFileWinsOverLegacy(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyStateFile)
	if err := os.WriteFile(legacy, []byte(`{"next_seq":{"a":1},"banked":{},"reported":{},"pending":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, stateFileName)
	if err := os.WriteFile(current, []byte(`{"next_seq":{"a":42},"banked":{},"reported":{},"pending":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{stateDir: dir}
	m.loadState()
	if m.state == nil || m.state.NextSeq["a"] != 42 {
		t.Fatalf("state = %+v, want the current file's NextSeq 42 to win", m.state)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("legacy file must be left untouched when state.json exists: %v", err)
	}
}

// F-N-26-15: a migration whose rename cannot produce a readable
// state file (here the "legacy file" is a directory, so the rename
// moves a directory into place) must degrade to a fresh state, not
// crash the load.
func TestRelayStateMigrationUnusableLegacyDegradesFresh(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, legacyStateFile), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &Manager{stateDir: dir}
	m.loadState()
	if m.state == nil || len(m.state.NextSeq) != 0 {
		t.Fatalf("state = %+v, want a fresh empty state", m.state)
	}
}
