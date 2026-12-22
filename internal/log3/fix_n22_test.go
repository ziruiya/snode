package log3

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ziruiya/xboard-node/internal/nlog"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// F-N-22-04: a failed legacy rename must be visible in the node log and
// must leave the legacy file in place for a later retry, instead of
// being silently treated as "no legacy state".
func TestMigrateLegacyStateFileRenameFailureIsLogged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can rename inside a read-only directory")
	}
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, ".legacy-state.json")
	if err := os.WriteFile(legacyPath, []byte(`{"k":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)

	out := &lockedBuffer{}
	nlog.Init(out, slog.LevelWarn, false)
	defer nlog.Init(os.Stdout, slog.LevelInfo, true)

	migrateLegacyStateFile(dir, ".state.json", ".legacy-state.json")

	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy file must be left in place after a failed rename: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".state.json")); !os.IsNotExist(err) {
		t.Fatalf("new file must not appear after a failed rename: %v", err)
	}
	logged := out.String()
	if !strings.Contains(logged, "legacy state file migration failed") {
		t.Fatalf("rename failure was not logged; captured log = %q", logged)
	}
	if !strings.Contains(logged, ".legacy-state.json") {
		t.Fatalf("log line does not name the legacy file; captured log = %q", logged)
	}
}

// F-N-22-04 (success path): a successful migration renames the file and
// stays quiet.
func TestMigrateLegacyStateFileSuccessStaysQuiet(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, ".legacy-state.json")
	if err := os.WriteFile(legacyPath, []byte(`{"k":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := &lockedBuffer{}
	nlog.Init(out, slog.LevelWarn, false)
	defer nlog.Init(os.Stdout, slog.LevelInfo, true)

	migrateLegacyStateFile(dir, ".state.json", ".legacy-state.json")

	if _, err := os.Stat(filepath.Join(dir, ".state.json")); err != nil {
		t.Fatalf("new file missing after migration: %v", err)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy file still exists after migration: %v", err)
	}
	if strings.Contains(out.String(), "migration failed") {
		t.Fatalf("successful migration logged a failure: %q", out.String())
	}
}
